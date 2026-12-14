//! Smart queue management: CAKE on WAN links (the vsfw-sqm service).
//!
//! Upload: CAKE as the WAN device's root queue. Download: the WAN's incoming
//! traffic is redirected to an IFB device ("vsfwq0", ...) that has CAKE as its
//! root queue, in ingress mode. Both use per-host fairness behind NAT
//! (dual-srchost / dual-dsthost with nat), so one busy host does not starve
//! the others.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

pub const POLICY: &str = "/etc/vsfw/generated/sqm.json";
/// The devices set up by the last start, for stop.
const STATE: &str = "/run/vsfw/sqm.json";
const IFB_PREFIX: &str = "vsfwq";

/// Link types: CAKE's overhead keyword, and the label shown.
pub const LINKS: &[(&str, &str)] = &[
    ("", "None (shaper below the line rate; no overhead compensation)"),
    ("ethernet", "Ethernet or fibre (38 bytes)"),
    ("docsis", "Cable (DOCSIS)"),
    ("bridged-ptm", "VDSL2"),
    ("pppoe-ptm", "VDSL2 with PPPoE"),
    ("bridged-llcsnap", "ADSL (bridged, LLC)"),
    ("pppoe-llcsnap", "ADSL with PPPoE (LLC)"),
    ("pppoa-vcmux", "ADSL with PPPoA (VC-mux)"),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Link {
    pub dev: String,
    /// kbit/s; 0 = not shaped in this direction.
    pub upload_kbit: u32,
    pub download_kbit: u32,
    /// A LINKS keyword.
    pub link: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub links: Vec<Link>,
}

/// The tc commands for a policy (without the ifb creation, which uses ip).
pub fn commands(p: &Policy) -> Vec<Vec<String>> {
    let mut out = vec![];
    let v = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    for (n, l) in p.links.iter().enumerate() {
        let link = if l.link.is_empty() { String::new() } else { format!(" {}", l.link) };
        if l.upload_kbit > 0 {
            out.push(v(&format!("tc qdisc replace dev {} root cake bandwidth {}kbit{link} dual-srchost nat", l.dev, l.upload_kbit)));
        }
        if l.download_kbit > 0 {
            let ifb = format!("{IFB_PREFIX}{n}");
            out.push(v(&format!("ip link add {ifb} type ifb")));
            out.push(v(&format!("ip link set {ifb} up")));
            out.push(v(&format!("tc qdisc replace dev {ifb} root cake bandwidth {}kbit{link} dual-dsthost nat ingress", l.download_kbit)));
            out.push(v(&format!("tc qdisc add dev {} handle ffff: ingress", l.dev)));
            out.push(v(&format!("tc filter add dev {} parent ffff: protocol all matchall action mirred egress redirect dev {ifb}", l.dev)));
        }
    }
    out
}

fn run(args: &[String]) -> Result<()> {
    let o = Command::new(&args[0]).args(&args[1..]).output().with_context(|| format!("running {}", args[0]))?;
    if !o.status.success() {
        bail!("{}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

fn quiet(args: &[&str]) {
    let _ = Command::new(args[0]).args(&args[1..]).output();
}

pub fn start(policy: &Path) -> Result<()> {
    let text = std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?;
    let p: Policy = serde_json::from_str(&text)?;
    stop()?;
    let _ = std::fs::create_dir_all("/run/vsfw");
    std::fs::write(STATE, serde_json::to_string(&p)?)?;
    for c in commands(&p) {
        if let Err(e) = run(&c) {
            let _ = stop();
            return Err(e.context("CAKE could not be set up (is the sch_cake module available?)"));
        }
    }
    for l in &p.links {
        println!(
            "SQM on {}: upload {}, download {}{}",
            l.dev,
            rate(l.upload_kbit),
            rate(l.download_kbit),
            if l.link.is_empty() { String::new() } else { format!(", link {}", l.link) }
        );
    }
    Ok(())
}

fn rate(kbit: u32) -> String {
    match kbit {
        0 => "not shaped".into(),
        k if k % 1000 == 0 => format!("{} Mbit/s", k / 1000),
        k => format!("{:.1} Mbit/s", k as f64 / 1000.0),
    }
}

/// Remove what start set up: from the state file, and any leftover vsfw IFB devices.
pub fn stop() -> Result<()> {
    let p: Policy = std::fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    for l in &p.links {
        let root = Command::new("tc").args(["qdisc", "show", "dev", &l.dev, "root"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        if root.contains("qdisc cake") {
            quiet(&["tc", "qdisc", "del", "dev", &l.dev, "root"]);
        }
        if l.download_kbit > 0 {
            quiet(&["tc", "qdisc", "del", "dev", &l.dev, "ingress"]);
        }
    }
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with(IFB_PREFIX) {
            quiet(&["ip", "link", "del", &n]);
        }
    }
    let _ = std::fs::remove_file(STATE);
    Ok(())
}

/// The CAKE queue on a device: (shaped rate in bit/s, bytes sent, packets, drops).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Stat {
    pub rate: u64,
    pub bytes: u64,
    pub packets: u64,
    pub drops: u64,
}

pub fn parse_stat(json: &str) -> Option<Stat> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let q = v.as_array()?.iter().find(|q| q["kind"] == "cake" && q["root"] == true)?;
    Some(Stat {
        rate: q["options"]["bandwidth"].as_u64().unwrap_or(0) * 8,
        bytes: q["bytes"].as_u64().unwrap_or(0),
        packets: q["packets"].as_u64().unwrap_or(0),
        drops: q["drops"].as_u64().unwrap_or(0),
    })
}

fn stat(dev: &str) -> Option<Stat> {
    let o = Command::new("tc").args(["-j", "-s", "qdisc", "show", "dev", dev, "root"]).output().ok()?;
    parse_stat(&String::from_utf8_lossy(&o.stdout))
}

/// What is set up now, per WAN device: (device, upload queue, download queue). Needs no root.
pub fn status() -> Vec<(String, Option<Stat>, Option<Stat>)> {
    let p: Policy = std::fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    p.links
        .iter()
        .enumerate()
        .map(|(n, l)| (l.dev.clone(), stat(&l.dev), if l.download_kbit > 0 { stat(&format!("{IFB_PREFIX}{n}")) } else { None }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cake_commands() {
        let p = Policy {
            links: vec![
                Link { dev: "ens18".into(), upload_kbit: 20000, download_kbit: 95000, link: "docsis".into() },
                Link { dev: "ens20".into(), upload_kbit: 5000, download_kbit: 0, link: String::new() },
            ],
        };
        let c: Vec<String> = commands(&p).iter().map(|c| c.join(" ")).collect();
        assert_eq!(
            c,
            [
                "tc qdisc replace dev ens18 root cake bandwidth 20000kbit docsis dual-srchost nat",
                "ip link add vsfwq0 type ifb",
                "ip link set vsfwq0 up",
                "tc qdisc replace dev vsfwq0 root cake bandwidth 95000kbit docsis dual-dsthost nat ingress",
                "tc qdisc add dev ens18 handle ffff: ingress",
                "tc filter add dev ens18 parent ffff: protocol all matchall action mirred egress redirect dev vsfwq0",
                "tc qdisc replace dev ens20 root cake bandwidth 5000kbit dual-srchost nat",
            ]
        );
        let j = r#"[{"kind":"cake","handle":"8001:","root":true,"options":{"bandwidth":2500000,"diffserv":"diffserv3"},"bytes":1234,"packets":10,"drops":2}]"#;
        assert_eq!(parse_stat(j), Some(Stat { rate: 20_000_000, bytes: 1234, packets: 10, drops: 2 }));
        assert_eq!(parse_stat(r#"[{"kind":"fq_codel","root":true}]"#), None);
        assert_eq!(rate(95000), "95 Mbit/s");
        assert_eq!(rate(2500), "2.5 Mbit/s");
    }
}
