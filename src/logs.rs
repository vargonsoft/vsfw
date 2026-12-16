//! Log reading from the systemd journal, for the web UI.
//!
//! `vsfw logs` runs as root (the web UI calls it through sudo) and prints the
//! selected log as text. Firewall entries are kernel messages whose prefix the
//! nftables generator writes as "vsfw <kind>[ <n>]: ".

use anyhow::{Result, bail};
use std::process::Command;

/// Log sources: id, title, description, journalctl selection.
pub struct Source {
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    pub args: &'static [&'static str],
}

pub const SOURCES: &[Source] = &[
    Source { id: "firewall", title: "Firewall", about: "Packets logged by firewall rules: default deny, blocked private and bogon networks, and rules with Log set.", args: &["-k", "--grep", "vsfw [a-z]+( [0-9]+)?: "] },
    Source { id: "dhcp", title: "DHCP & DNS", about: "DHCP leases and DNS forwarder messages (dnsmasq).", args: &["-u", "vsfw-dnsmasq"] },
    Source { id: "ddns", title: "Dynamic DNS", about: "Dynamic DNS updates.", args: &["-u", "vsfw-ddns", "-u", "vsfw-ddclient"] },
    Source { id: "upnp", title: "UPnP", about: "UPnP and NAT-PMP port mappings (miniupnpd).", args: &["-u", "vsfw-miniupnpd"] },
    Source { id: "network", title: "Network", about: "Interface, address and route changes (systemd-networkd), delegated prefixes requested per network (vsfw-pd), gateway status changes and upstream DNS server changes.", args: &["-u", "systemd-networkd", "-u", "vsfw-pd", "-u", "vsfw-gwmon", "-u", "vsfw-dnswatch"] },
    Source { id: "services", title: "Services", about: "Starts, stops, restarts and failures of the vsfw services and the web interface.", args: &["-u", "vsfw*", "-u", "nftables", "-u", "systemd-networkd"] },
    Source { id: "wifi", title: "WiFi", about: "WiFi access points (hostapd) and WiFi clients (wpa_supplicant): starts, failures, devices joining and leaving.", args: &["-u", "vsfw-hostapd", "-u", "vsfw-wpa-supplicant"] },
    Source { id: "updates", title: "Updates", about: "Package updates: checks, automatic and manual installs, and optional packages.", args: &["-u", "vsfw-updates", "-u", "vsfw-upgrade-now", "-u", "vsfw-packages"] },
    Source { id: "auth", title: "Logins", about: "SSH and web interface logins, successful and failed.", args: &["--grep", "^(Accepted |Failed (password|publickey|none) |Invalid user |vsfw-auth: )"] },
    Source { id: "system", title: "System", about: "All messages from all programs and the kernel.", args: &[] },
];

pub fn source(id: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.id == id)
}

/// The last `lines` entries of a source, newest first, optionally only those containing `filter`.
pub fn read(id: &str, lines: usize, filter: &str) -> Result<String> {
    let Some(src) = source(id) else { bail!("Unknown log '{id}'.") };
    let lines = lines.clamp(1, 20000);
    let mut cmd = Command::new("journalctl");
    // Newest first: journalctl's order with -n and --grep differs between versions otherwise.
    cmd.args(["--no-pager", "-q", "-r", "-o", "short-iso"]).args(src.args);
    if !filter.is_empty() {
        if src.args.contains(&"--grep") {
            // One --grep only: the firewall source filters in Rust below.
        } else {
            cmd.args(["--grep", &regex_escape(filter), "--case-sensitive=false"]);
        }
    }
    // Ask for more when filtering in Rust, then trim.
    let want = if !filter.is_empty() && src.args.contains(&"--grep") { lines * 20 } else { lines };
    cmd.args(["-n", &want.to_string()]);
    let out = cmd.output()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() && text.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        // journalctl --grep exits 1 when nothing matches.
        if err.trim().is_empty() {
            return Ok(String::new());
        }
        bail!("journalctl: {}", err.trim());
    }
    if !filter.is_empty() && src.args.contains(&"--grep") {
        let f = filter.to_lowercase();
        let v: Vec<&str> = text.lines().filter(|l| l.to_lowercase().contains(&f)).collect();
        return Ok(v.into_iter().take(lines).collect::<Vec<_>>().join("\n") + "\n");
    }
    Ok(text)
}

fn regex_escape(s: &str) -> String {
    let mut o = String::new();
    for ch in s.chars() {
        if "\\.^$|?*+()[]{}".contains(ch) {
            o.push('\\');
        }
        o.push(ch);
    }
    o
}

/// One firewall log entry.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct FwEntry {
    pub time: String,
    /// "deny", "private", "bogon" or "rule".
    pub kind: String,
    /// Rule number (1-based) for kind "rule".
    pub rule: usize,
    pub in_dev: String,
    pub out_dev: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub sport: String,
    pub dport: String,
    /// ICMP type, TCP flags or similar.
    pub detail: String,
}

/// Parse a "short-iso" kernel log line written by an nftables `log prefix "vsfw ...: "` statement.
pub fn parse_fw(line: &str) -> Option<FwEntry> {
    let at = line.find("vsfw ")?;
    let time = line.split_whitespace().next().unwrap_or("").to_string();
    let rest = &line[at + 5..];
    let (tag, body) = rest.split_once(": ")?;
    let mut e = FwEntry { time, ..Default::default() };
    let mut t = tag.split_whitespace();
    e.kind = t.next()?.to_string();
    if let Some(n) = t.next() {
        e.rule = n.parse().ok()?;
    }
    let mut flags = vec![];
    for w in body.split_whitespace() {
        match w.split_once('=') {
            Some(("IN", v)) => e.in_dev = v.into(),
            Some(("OUT", v)) => e.out_dev = v.into(),
            Some(("SRC", v)) => e.src = v.into(),
            Some(("DST", v)) => e.dst = v.into(),
            Some(("PROTO", v)) => e.proto = v.into(),
            Some(("SPT", v)) => e.sport = v.into(),
            Some(("DPT", v)) => e.dport = v.into(),
            Some(("TYPE", v)) if e.proto.starts_with("ICMP") => flags.push(format!("type {v}")),
            None if ["SYN", "ACK", "FIN", "RST", "PSH", "URG"].contains(&w) => flags.push(w.to_string()),
            _ => {}
        }
    }
    e.detail = flags.join(" ");
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_lines() {
        let l = "2026-12-12T19:30:01-08:00 fwdev kernel: vsfw deny: IN=ens18 OUT= MAC=02:00:5e:bf:b9:ba:00:11:22:33:44:55:08:00 SRC=192.168.50.10 DST=192.168.50.131 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=51515 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0";
        let e = parse_fw(l).unwrap();
        assert_eq!(e.kind, "deny");
        assert_eq!((e.in_dev.as_str(), e.out_dev.as_str()), ("ens18", ""));
        assert_eq!((e.src.as_str(), e.dst.as_str(), e.proto.as_str(), e.dport.as_str()), ("192.168.50.10", "192.168.50.131", "TCP", "23"));
        assert_eq!(e.detail, "SYN");
        let r = parse_fw("2026-12-12T19:30:01-08:00 fwdev kernel: vsfw rule 12: IN=ens19 OUT=ens18 SRC=10.99.0.116 DST=1.1.1.1 PROTO=ICMP TYPE=8 CODE=0").unwrap();
        assert_eq!((r.kind.as_str(), r.rule), ("rule", 12));
        assert_eq!(r.detail, "type 8");
        assert!(parse_fw("2026-12-12T19:30:01 fwdev kernel: something else").is_none());
    }

    #[test]
    fn escapes_filters() {
        assert_eq!(regex_escape("10.0.0.1"), "10\\.0\\.0\\.1");
    }
}
