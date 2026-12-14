//! Keeps the firewall's upstream DNS servers current: the servers entered by
//! the administrator plus, when allowed, those the ISP hands out over
//! DHCP/DHCPv6/router advertisements on the WAN interfaces (as reported by
//! systemd-networkd). Runs as the vsfw-dnswatch service.
//!
//! Input: the policy file written by the generator (so apply and rollback
//! cover it). Output: the resolver file for dnsmasq (or /etc/resolv.conf when
//! the DNS forwarder is off), and a status file the web UI reads.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;

pub const POLICY: &str = "/etc/vsfw/generated/dns-policy.json";
pub const STATUS: &str = "/run/vsfw/dns-status.json";
pub const UPSTREAM: &str = "/run/vsfw/resolv.dnsmasq";

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    /// Administrator-entered servers that are switched on, in order.
    pub manual: Vec<String>,
    /// Use servers learned from the ISP.
    pub use_isp: bool,
    /// ISP-learned servers switched off individually.
    pub off: Vec<String>,
    /// WAN devices to learn servers from.
    pub wan_devices: Vec<String>,
    /// File to write ("nameserver" lines).
    pub target: String,
    /// Extra lines for the target (e.g. "search home.example.com").
    pub extra: Vec<String>,
    /// nftables sets to fill with a WAN's IPv4 address (set name, device), for NAT reflection.
    pub wan_addr_sets: Vec<(String, String)>,
    /// LAN devices that send router advertisements (crate::renumber).
    pub lan6_devices: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Learned {
    pub address: String,
    /// DHCPv4, DHCPv6 or NDisc (router advertisement).
    pub source: String,
    pub device: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub updated: u64,
    pub learned: Vec<Learned>,
    pub active: Vec<String>,
}

/// Status written by the running service; empty when it is not running.
pub fn status() -> Status {
    std::fs::read_to_string(STATUS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// DNS servers in one interface's `networkctl --json=short status` output, other than static ones.
pub fn parse_networkd(json: &str, device: &str) -> Vec<Learned> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return vec![] };
    let Some(list) = v.get("DNS").and_then(|d| d.as_array()) else { return vec![] };
    let mut out = vec![];
    for e in list {
        let source = e.get("ConfigSource").and_then(|s| s.as_str()).unwrap_or("").to_string();
        if source.is_empty() || source == "static" {
            continue;
        }
        let bytes: Vec<u8> = e.get("Address").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect()).unwrap_or_default();
        let ip: Option<IpAddr> = match bytes.len() {
            4 => Some(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))),
            16 => <[u8; 16]>::try_from(bytes.as_slice()).ok().map(|b| IpAddr::V6(Ipv6Addr::from(b))),
            _ => None,
        };
        let Some(ip) = ip else { continue };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let address = match ip {
            IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80 => format!("{a}%{device}"),
            a => a.to_string(),
        };
        if !out.iter().any(|l: &Learned| l.address == address) {
            out.push(Learned { address, source, device: device.to_string() });
        }
    }
    out
}

/// The servers to use, in order: manual first, then the ISP's that are switched on.
pub fn effective(p: &Policy, learned: &[Learned]) -> Vec<String> {
    let mut out: Vec<String> = p.manual.clone();
    if p.use_isp {
        for l in learned {
            if !p.off.contains(&l.address) && !out.contains(&l.address) {
                out.push(l.address.clone());
            }
        }
    }
    out
}

pub fn render(p: &Policy, servers: &[String]) -> String {
    let mut s = format!("# {}\n# Maintained by vsfw-dnswatch.\n", crate::confgen::HEADER);
    for a in servers {
        s.push_str(&format!("nameserver {a}\n"));
    }
    for e in &p.extra {
        s.push_str(e);
        s.push('\n');
    }
    s
}

/// Global IPv4 addresses of a device from `ip -j addr show` output.
pub fn parse_addrs4(json: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return vec![] };
    let mut out = vec![];
    for l in v.as_array().into_iter().flatten() {
        for a in l["addr_info"].as_array().into_iter().flatten() {
            if a["family"] == "inet" && a["scope"] == "global" {
                if let Some(ip) = a["local"].as_str() {
                    out.push(ip.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

/// Make an nftables set hold exactly the device's IPv4 addresses (DHCP WANs change).
fn sync_addr_set(set: &str, dev: &str) {
    let Ok(o) = Command::new("ip").args(["-j", "-4", "addr", "show", "dev", dev]).output() else { return };
    let want = parse_addrs4(&String::from_utf8_lossy(&o.stdout));
    let Ok(cur) = Command::new("nft").args(["-j", "list", "set", "inet", "vsfw", set]).output() else { return };
    if !cur.status.success() {
        return; // table not loaded
    }
    let v: serde_json::Value = serde_json::from_slice(&cur.stdout).unwrap_or_default();
    let mut have: Vec<String> = v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["set"]["elem"].as_array())
        .flatten()
        .filter_map(|e| e.as_str().map(String::from))
        .collect();
    have.sort();
    if have == want {
        return;
    }
    let mut script = format!("flush set inet vsfw {set}\n");
    if !want.is_empty() {
        script.push_str(&format!("add element inet vsfw {set} {{ {} }}\n", want.join(", ")));
    }
    let ok = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut ch| {
            use std::io::Write;
            ch.stdin.take().unwrap().write_all(script.as_bytes())?;
            ch.wait()
        })
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        eprintln!("WAN address set {set} ({dev}): {}", if want.is_empty() { "empty".into() } else { want.join(", ") });
    }
}

fn learn(devices: &[String]) -> Vec<Learned> {
    let mut out = vec![];
    for d in devices {
        if let Ok(o) = Command::new("networkctl").args(["--json=short", "status", d]).output() {
            if o.status.success() {
                for l in parse_networkd(&String::from_utf8_lossy(&o.stdout), d) {
                    if !out.iter().any(|x: &Learned| x.address == l.address) {
                        out.push(l);
                    }
                }
            }
        }
    }
    out
}

/// One pass: learn, write the target if it changed, write the status.
pub fn sync(policy_path: &Path) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy_path).with_context(|| format!("reading {}", policy_path.display()))?)?;
    let learned = learn(&p.wan_devices);
    let active = effective(&p, &learned);
    let text = render(&p, &active);
    if !p.target.is_empty() && std::fs::read_to_string(&p.target).ok().as_deref() != Some(text.as_str()) {
        crate::write_file(Path::new(&p.target), &text, 0o644)?;
    }
    for (set, dev) in &p.wan_addr_sets {
        sync_addr_set(set, dev);
    }
    let st = Status { updated: crate::apply::now(), learned, active };
    crate::write_file(Path::new(STATUS), &serde_json::to_string_pretty(&st)?, 0o644)?;
    Ok(())
}

/// Run forever, syncing every `secs` seconds.
pub fn watch(policy_path: &Path, secs: u64) -> Result<()> {
    loop {
        if let Err(e) = sync(policy_path) {
            eprintln!("vsfw-dnswatch: {e:#}");
        }
        if let Some(p) = std::fs::read_to_string(policy_path).ok().and_then(|s| serde_json::from_str::<Policy>(&s).ok()) {
            crate::renumber::check(&p.lan6_devices);
        }
        std::thread::sleep(std::time::Duration::from_secs(secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"Name":"ens18","DNS":[
        {"Family":2,"Address":[9,9,9,9],"ConfigSource":"static"},
        {"Family":2,"Address":[203,0,113,53],"ConfigSource":"DHCPv4","ConfigProvider":[203,0,113,1]},
        {"Family":10,"Address":[32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,83],"ConfigSource":"DHCPv6"},
        {"Family":10,"Address":[254,128,0,0,0,0,0,0,0,0,0,0,0,0,0,1],"ConfigSource":"NDisc"},
        {"Family":2,"Address":[203,0,113,53],"ConfigSource":"DHCPv4"}]}"#;

    #[test]
    fn parses_learned_servers() {
        let l = parse_networkd(JSON, "ens18");
        let a: Vec<&str> = l.iter().map(|x| x.address.as_str()).collect();
        assert_eq!(a, vec!["203.0.113.53", "2001:db8::53", "fe80::1%ens18"]);
        assert_eq!(l[0].source, "DHCPv4");
        assert_eq!(l[2].source, "NDisc");
        assert!(parse_networkd("{}", "x").is_empty());
    }

    #[test]
    fn effective_order_and_switches() {
        let learned = parse_networkd(JSON, "ens18");
        let mut p = Policy { manual: vec!["9.9.9.9".into()], use_isp: true, off: vec!["2001:db8::53".into()], ..Default::default() };
        assert_eq!(effective(&p, &learned), vec!["9.9.9.9", "203.0.113.53", "fe80::1%ens18"]);
        p.use_isp = false;
        assert_eq!(effective(&p, &learned), vec!["9.9.9.9"]);
    }

    #[test]
    fn parses_wan_addresses() {
        let j = r#"[{"ifname":"ens18","addr_info":[{"family":"inet","local":"203.0.113.7","prefixlen":24,"scope":"global"},{"family":"inet","local":"169.254.1.1","scope":"link"}]}]"#;
        assert_eq!(parse_addrs4(j), vec!["203.0.113.7"]);
    }
}
