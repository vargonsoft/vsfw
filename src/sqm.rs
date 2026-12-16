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
    /// Firewall > Traffic Shaper > Priorities has rules: CAKE sorts by DSCP into four
    /// classes (diffserv4), and downloads get their connection's DSCP back (ctinfo).
    pub priorities: bool,
}

/// The tc commands for a policy (without the ifb creation, which uses ip).
pub fn commands(p: &Policy) -> Vec<Vec<String>> {
    let mut out = vec![];
    let v = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    for (n, l) in p.links.iter().enumerate() {
        let link = if l.link.is_empty() { String::new() } else { format!(" {}", l.link) };
        let classes = if p.priorities { " diffserv4" } else { "" };
        if l.upload_kbit > 0 {
            out.push(v(&format!("tc qdisc replace dev {} root cake bandwidth {}kbit{link}{classes} dual-srchost nat", l.dev, l.upload_kbit)));
        }
        if l.download_kbit > 0 {
            let ifb = format!("{IFB_PREFIX}{n}");
            out.push(v(&format!("ip link add {ifb} type ifb")));
            out.push(v(&format!("ip link set {ifb} up")));
            out.push(v(&format!("tc qdisc replace dev {ifb} root cake bandwidth {}kbit{link}{classes} dual-dsthost nat ingress", l.download_kbit)));
            out.push(v(&format!("tc qdisc add dev {} handle ffff: ingress", l.dev)));
            // With priorities: the DSCP kept in the connection mark (src/confgen/nft.rs,
            // qos_ct_mark) is put back on each incoming packet before CAKE sorts it.
            let ctinfo = if p.priorities { "action ctinfo dscp 0xfc000000 0x01000000 " } else { "" };
            out.push(v(&format!("tc filter add dev {} parent ffff: protocol all matchall {ctinfo}action mirred egress redirect dev {ifb}", l.dev)));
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

/// One CAKE class ("tin") of a queue.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tin {
    pub name: &'static str,
    /// The class's share threshold, bit/s.
    pub threshold: u64,
    pub sent_bytes: u64,
    pub avg_delay_us: u64,
    pub peak_delay_us: u64,
    pub drops: u64,
    pub ecn_marks: u64,
    pub flows: u64,
}

/// CAKE's classes in the order tc lists them, named as the priorities are.
fn tin_names(diffserv: &str) -> &'static [&'static str] {
    match diffserv {
        "diffserv4" => &["Low", "Normal", "High", "Highest"],
        "diffserv3" => &["Low", "Normal", "Highest"],
        "besteffort" => &["All"],
        _ => &[],
    }
}

/// A CAKE queue's classes from `tc -s -j qdisc show dev X root`: (diffserv mode, tins).
pub fn parse_tins(json: &str) -> Option<(String, Vec<Tin>)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let q = v.as_array()?.iter().find(|q| q["kind"] == "cake" && q["root"] == true)?;
    let mode = q["options"]["diffserv"].as_str().unwrap_or("diffserv3").to_string();
    let names = tin_names(&mode);
    let u = |t: &serde_json::Value, k: &str| t[k].as_u64().unwrap_or(0);
    let tins = q["tins"]
        .as_array()?
        .iter()
        .enumerate()
        .map(|(i, t)| Tin {
            name: names.get(i).copied().unwrap_or("Class"),
            threshold: u(t, "threshold_rate") * 8,
            sent_bytes: u(t, "sent_bytes"),
            avg_delay_us: u(t, "avg_delay_us"),
            peak_delay_us: u(t, "peak_delay_us"),
            drops: u(t, "drops"),
            ecn_marks: u(t, "ecn_mark"),
            flows: u(t, "sparse_flows") + u(t, "bulk_flows") + u(t, "unresponsive_flows"),
        })
        .collect();
    Some((mode, tins))
}

fn tins_of(dev: &str) -> Option<(String, Vec<Tin>)> {
    let o = Command::new("tc").args(["-s", "-j", "qdisc", "show", "dev", dev, "root"]).output().ok()?;
    parse_tins(&String::from_utf8_lossy(&o.stdout))
}

/// One direction of a shaped WAN; each class with its current rate in bit/s.
pub struct Queue {
    pub dev: String,
    pub upload: bool,
    /// The shaper's rate, bit/s.
    pub rate: u64,
    pub mode: String,
    pub tins: Vec<(Tin, u64)>,
}

/// The shaped queues now, the rates measured over `sample`. Needs no root.
pub fn queues(sample: std::time::Duration) -> Vec<Queue> {
    let p: Policy = std::fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut devs = vec![];
    for (n, l) in p.links.iter().enumerate() {
        if l.upload_kbit > 0 {
            devs.push((l.dev.clone(), l.dev.clone(), true, l.upload_kbit));
        }
        if l.download_kbit > 0 {
            devs.push((l.dev.clone(), format!("{IFB_PREFIX}{n}"), false, l.download_kbit));
        }
    }
    let first: Vec<Option<(String, Vec<Tin>)>> = devs.iter().map(|d| tins_of(&d.1)).collect();
    std::thread::sleep(sample);
    let secs = sample.as_secs_f64().max(0.1);
    devs.into_iter()
        .zip(first)
        .filter_map(|((wan, dev, upload, kbit), a)| {
            let (mode, b) = tins_of(&dev)?;
            let a = a.map(|x| x.1).unwrap_or_default();
            let tins = b
                .into_iter()
                .enumerate()
                .map(|(i, t)| {
                    let before = a.get(i).map(|x| x.sent_bytes).unwrap_or(t.sent_bytes);
                    let rate = (t.sent_bytes.saturating_sub(before) as f64 * 8.0 / secs) as u64;
                    (t, rate)
                })
                .collect();
            Some(Queue { dev: wan, upload, rate: u64::from(kbit) * 1000, mode, tins })
        })
        .collect()
}

/// `vsfw qos counters`: packets and bytes per priority rule and limit, from the
/// ruleset's counters, as JSON {"priority 1": [packets, bytes], "limit 2d": [...]}.
pub fn counters() -> Result<()> {
    let mut all = std::collections::BTreeMap::<String, (u64, u64)>::new();
    for chain in ["qos_rules", "qos_limit"] {
        let o = Command::new("nft").args(["-j", "list", "chain", "inet", "vsfw", chain]).output()?;
        if o.status.success() {
            for (k, v) in parse_counters(&String::from_utf8_lossy(&o.stdout)) {
                let e = all.entry(k).or_default();
                e.0 += v.0;
                e.1 += v.1;
            }
        }
    }
    println!("{}", serde_json::to_string(&all)?);
    Ok(())
}

/// Counters of rules whose comment starts "priority N:" or "limit Nd:" / "limit Nu:".
pub fn parse_counters(json: &str) -> Vec<(String, (u64, u64))> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v["nftables"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| {
            let r = &x["rule"];
            let key = r["comment"].as_str()?.split(':').next()?.to_string();
            if !(key.starts_with("priority ") || key.starts_with("limit ")) {
                return None;
            }
            let c = r["expr"].as_array()?.iter().find_map(|e| e.get("counter"))?;
            Some((key, (c["packets"].as_u64().unwrap_or(0), c["bytes"].as_u64().unwrap_or(0))))
        })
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
            priorities: false,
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
        let pr = Policy { links: vec![Link { dev: "ens18".into(), upload_kbit: 20000, download_kbit: 95000, link: String::new() }], priorities: true };
        let c: Vec<String> = commands(&pr).iter().map(|c| c.join(" ")).collect();
        assert_eq!(c[0], "tc qdisc replace dev ens18 root cake bandwidth 20000kbit diffserv4 dual-srchost nat");
        assert_eq!(c[3], "tc qdisc replace dev vsfwq0 root cake bandwidth 95000kbit diffserv4 dual-dsthost nat ingress");
        assert_eq!(c[5], "tc filter add dev ens18 parent ffff: protocol all matchall action ctinfo dscp 0xfc000000 0x01000000 action mirred egress redirect dev vsfwq0");
        let j = r#"[{"kind":"cake","handle":"8001:","root":true,"options":{"bandwidth":2500000,"diffserv":"diffserv3"},"bytes":1234,"packets":10,"drops":2}]"#;
        assert_eq!(parse_stat(j), Some(Stat { rate: 20_000_000, bytes: 1234, packets: 10, drops: 2 }));
        assert_eq!(parse_stat(r#"[{"kind":"fq_codel","root":true}]"#), None);
        assert_eq!(rate(95000), "95 Mbit/s");
        assert_eq!(rate(2500), "2.5 Mbit/s");
    }

    #[test]
    fn tins_and_counters() {
        let j = r#"[{"kind":"cake","handle":"8001:","root":true,"options":{"bandwidth":2500000,"diffserv":"diffserv4"},"tins":[
            {"threshold_rate":156250,"sent_bytes":100,"avg_delay_us":50,"peak_delay_us":900,"drops":1,"ecn_mark":0,"sparse_flows":1,"bulk_flows":0,"unresponsive_flows":0},
            {"threshold_rate":2500000,"sent_bytes":5000,"avg_delay_us":300,"peak_delay_us":4000,"drops":7,"ecn_mark":2,"sparse_flows":2,"bulk_flows":3,"unresponsive_flows":0},
            {"threshold_rate":1250000,"sent_bytes":0},{"threshold_rate":625000,"sent_bytes":42}]}]"#;
        let (mode, t) = parse_tins(j).unwrap();
        assert_eq!(mode, "diffserv4");
        assert_eq!(t.iter().map(|t| t.name).collect::<Vec<_>>(), ["Low", "Normal", "High", "Highest"]);
        assert_eq!((t[1].threshold, t[1].drops, t[1].ecn_marks, t[1].flows, t[1].peak_delay_us), (20_000_000, 7, 2, 5, 4000));
        let n = r#"{"nftables":[{"metainfo":{}},{"rule":{"family":"inet","chain":"qos_rules","comment":"priority 2: Calls","expr":[{"match":{}},{"counter":{"packets":5,"bytes":700}},{"return":null}]}},
            {"rule":{"comment":"limit 1d: Guests","expr":[{"counter":{"packets":3,"bytes":4500}},{"drop":null}]}},{"rule":{"expr":[{"jump":{"target":"x"}}]}}]}"#;
        assert_eq!(parse_counters(n), vec![("priority 2".to_string(), (5, 700)), ("limit 1d".to_string(), (3, 4500))]);
    }
}
