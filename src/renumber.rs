//! IPv6 renumbering on the LAN side. When a LAN interface's prefix changes (a
//! new delegated prefix from the ISP, or an edited static address), the old
//! address is removed from the interface and the router advertisements simply
//! stop naming the old prefix, so clients keep preferring their old addresses
//! for hours. Following RFC 7084 (L-13), the old prefix is advertised for 2
//! more hours with a preferred lifetime of 0 (a dnsmasq range with the lease
//! time "deprecated", in /run/vsfw/dnsmasq.d), so clients move to the new one.
//! The old address is kept on the interface, deprecated, for that time:
//! dnsmasq advertises a range only for a network the interface is on.
//!
//! Called from the vsfw-dnswatch loop; the addresses seen are kept in /run so
//! the restart at apply does not lose them.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Command;

const SEEN: &str = "/run/vsfw/lan6-seen.json";
pub const DNSMASQ_DIR: &str = "/run/vsfw/dnsmasq.d";
const DNSMASQ_FILE: &str = "/run/vsfw/dnsmasq.d/renumber.conf";
/// How long the old prefix is advertised as deprecated after the change.
const OLD_SECS: u64 = 7200;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Seen {
    /// Preferred global addresses ("addr/len") of each device at the last check.
    current: BTreeMap<String, Vec<String>>,
    /// Replaced addresses still advertised as deprecated: device, address, until (unix time).
    old: Vec<(String, String, u64)>,
}

/// Global addresses ("addr/len") of a device, and whether each is preferred (not deprecated).
fn addresses(json: &str) -> Vec<(String, bool)> {
    let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    let mut out = vec![];
    for link in v.as_array().into_iter().flatten() {
        for a in link["addr_info"].as_array().into_iter().flatten() {
            if a["family"] != "inet6" || a["scope"] != "global" {
                continue;
            }
            let (Some(ip), Some(len)) = (a["local"].as_str(), a["prefixlen"].as_u64()) else { continue };
            let preferred = a["preferred_life_time"].as_u64() != Some(0) && a["deprecated"] != true;
            out.push((format!("{ip}/{len}"), preferred));
        }
    }
    out
}

/// Addresses that were preferred and are now gone from the device, while
/// another preferred address exists (the prefix was replaced, not removed).
pub fn vanished(before: &[String], now: &[(String, bool)]) -> Vec<String> {
    if !now.iter().any(|(_, p)| *p) {
        return vec![];
    }
    before.iter().filter(|a| !now.iter().any(|(n, _)| n == *a)).cloned().collect()
}

/// "fd99:98::1/64" -> "fd99:98::" for a /64 (SLAAC needs one); None otherwise.
fn prefix64(addr: &str) -> Option<String> {
    let (ip, len) = addr.split_once('/')?;
    if len != "64" {
        return None;
    }
    let mut seg = ip.parse::<std::net::Ipv6Addr>().ok()?.segments();
    seg[4..].fill(0);
    Some(std::net::Ipv6Addr::from(seg).to_string())
}

/// The dnsmasq ranges for the old prefixes.
fn dnsmasq_conf(old: &[(String, String, u64)]) -> String {
    let mut s = String::from("# Written by vsfw-dnswatch: prefixes replaced on a LAN, advertised with preferred lifetime 0.\n");
    for (dev, addr, _) in old {
        if let Some(p) = prefix64(addr) {
            s.push_str(&format!("dhcp-range=set:renumber,{p},ra-only,64,deprecated\n# {dev}\n"));
        }
    }
    s
}

/// One pass over the LAN devices that send router advertisements.
pub fn check(devices: &[String]) {
    let mut seen: Seen = std::fs::read_to_string(SEEN).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let now_t = crate::apply::now();
    seen.current.retain(|d, _| devices.contains(d));
    seen.old.retain(|(d, _, until)| devices.contains(d) && *until > now_t);
    for dev in devices {
        let Ok(o) = Command::new("ip").args(["-j", "-6", "addr", "show", "dev", dev, "scope", "global"]).output() else { continue };
        if !o.status.success() {
            continue;
        }
        let now = addresses(&String::from_utf8_lossy(&o.stdout));
        let before = seen.current.get(dev).cloned().unwrap_or_default();
        for a in vanished(&before, &now) {
            // dnsmasq advertises a range only for a network the interface has an address in.
            let r = Command::new("ip").args(["-6", "addr", "add", &a, "dev", dev, "preferred_lft", "0", "valid_lft", &OLD_SECS.to_string()]).output();
            if let Ok(r) = &r
                && !r.status.success()
            {
                eprintln!("{dev}: could not keep {a} as deprecated: {}", String::from_utf8_lossy(&r.stderr).trim());
            }
            eprintln!("{dev}: the prefix of {a} was replaced; it is advertised as deprecated for {} hours so clients move to the new prefix.", OLD_SECS / 3600);
            seen.old.retain(|(d, x, _)| !(d == dev && *x == a));
            seen.old.push((dev.clone(), a, now_t + OLD_SECS));
        }
        // A prefix that comes back is current again, not old.
        seen.old.retain(|(d, x, _)| d != dev || !now.iter().any(|(n, p)| n == x && *p));
        seen.current.insert(dev.clone(), now.into_iter().filter(|(_, p)| *p).map(|(a, _)| a).collect());
    }
    let conf = dnsmasq_conf(&seen.old);
    let have = std::fs::read_to_string(DNSMASQ_FILE).unwrap_or_default();
    // No file and nothing old: nothing to do; otherwise keep the file current.
    if conf != have && !(have.is_empty() && seen.old.is_empty()) {
        let _ = std::fs::create_dir_all(DNSMASQ_DIR);
        if std::fs::write(DNSMASQ_FILE, &conf).is_ok() {
            // dnsmasq reads ranges only at start.
            let _ = Command::new("systemctl").args(["try-restart", "vsfw-dnsmasq.service"]).output();
        }
    }
    if let Ok(s) = serde_json::to_string(&seen) {
        let _ = std::fs::create_dir_all("/run/vsfw");
        if std::fs::read_to_string(SEEN).ok().as_deref() != Some(s.as_str()) {
            let _ = std::fs::write(SEEN, s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_replaced_prefixes() {
        let j = r#"[{"ifname":"ens19","addr_info":[
            {"family":"inet6","local":"2001:db8:2::1","prefixlen":64,"scope":"global","valid_life_time":4294967295,"preferred_life_time":4294967295},
            {"family":"inet6","local":"2001:db8:1::1","prefixlen":64,"scope":"global","deprecated":true,"valid_life_time":7000,"preferred_life_time":0},
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]"#;
        let now = addresses(j);
        assert_eq!(now, [("2001:db8:2::1/64".to_string(), true), ("2001:db8:1::1/64".to_string(), false)]);
        let before = vec!["2001:db8:1::1/64".to_string(), "2001:db8:0::1/64".to_string()];
        assert_eq!(vanished(&before, &now), ["2001:db8:0::1/64"], "the deprecated one is still there");
        assert!(vanished(&before, &[]).is_empty(), "IPv6 removed: nothing to deprecate");
        assert!(vanished(&before, &[("2001:db8:1::1/64".into(), false)]).is_empty());
        assert_eq!(prefix64("2001:db8:1:2:3::1/64").as_deref(), Some("2001:db8:1:2::"));
        assert_eq!(prefix64("2001:db8::1/56"), None);
        assert!(dnsmasq_conf(&[("ens19".into(), "fd99:98::1/64".into(), 0)]).contains("dhcp-range=set:renumber,fd99:98::,ra-only,64,deprecated\n"));
    }
}
