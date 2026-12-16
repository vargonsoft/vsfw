//! Live system status for the dashboard, read from /proc and `ip -j`.

use serde_json::Value;
use std::process::Command;

#[derive(Debug, Default, Clone)]
pub struct IfInfo {
    pub name: String,
    pub up: bool,
    pub mac: String,
    pub addrs: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct SysInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub uptime_secs: u64,
    pub load: [f32; 3],
    pub cpus: usize,
    pub cpu_model: String,
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub disk_total_kb: u64,
    pub disk_used_kb: u64,
    pub ifaces: Vec<IfInfo>,
    pub gateway4: Option<String>,
    pub gateway6: Option<String>,
    pub services: Vec<(String, String)>,
}

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn run(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

pub fn gather(units: &[&str]) -> SysInfo {
    let mut s = SysInfo {
        hostname: read("/proc/sys/kernel/hostname").trim().to_string(),
        kernel: read("/proc/sys/kernel/osrelease").trim().to_string(),
        ..Default::default()
    };
    s.os = read("/etc/os-release")
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux".into());
    if let Ok(v) = read("/etc/debian_version").trim().parse::<f32>() {
        s.os = format!("{} ({v})", s.os);
    }
    s.uptime_secs = read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|x| x.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let la: Vec<f32> = read("/proc/loadavg").split_whitespace().take(3).filter_map(|x| x.parse().ok()).collect();
    if la.len() == 3 {
        s.load = [la[0], la[1], la[2]];
    }
    let cpu = read("/proc/cpuinfo");
    s.cpus = cpu.lines().filter(|l| l.starts_with("processor")).count();
    s.cpu_model = cpu
        .lines()
        .find_map(|l| l.strip_prefix("model name"))
        .map(|v| v.trim_start_matches([' ', '\t', ':']).to_string())
        .unwrap_or_default();
    for l in read("/proc/meminfo").lines() {
        let num = || l.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        if l.starts_with("MemTotal:") {
            s.mem_total_kb = num();
        } else if l.starts_with("MemAvailable:") {
            s.mem_avail_kb = num();
        } else if l.starts_with("SwapTotal:") {
            s.swap_total_kb = num();
        } else if l.starts_with("SwapFree:") {
            s.swap_free_kb = num();
        }
    }
    if let Some(line) = run("df", &["-P", "-k", "/"]).lines().nth(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 {
            s.disk_total_kb = f[1].parse().unwrap_or(0);
            s.disk_used_kb = f[2].parse().unwrap_or(0);
        }
    }
    s.ifaces = interfaces();
    s.gateway4 = default_gw(&["-4"]);
    s.gateway6 = default_gw(&["-6"]);
    if !units.is_empty() {
        let out = run("systemctl", &[&["is-active"], units].concat());
        let states: Vec<&str> = out.lines().collect();
        s.services = units
            .iter()
            .enumerate()
            .map(|(i, u)| (u.to_string(), states.get(i).unwrap_or(&"unknown").to_string()))
            .collect();
    }
    s
}

pub fn interfaces() -> Vec<IfInfo> {
    let v: Value = serde_json::from_str(&run("ip", &["-j", "addr"])).unwrap_or(Value::Null);
    let mut out = vec![];
    for i in v.as_array().into_iter().flatten() {
        let name = i["ifname"].as_str().unwrap_or("").to_string();
        if name == "lo" || name.is_empty() {
            continue;
        }
        let flags: Vec<&str> = i["flags"].as_array().into_iter().flatten().filter_map(|f| f.as_str()).collect();
        let addrs = i["addr_info"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["scope"].as_str() != Some("link"))
            .filter_map(|a| Some(format!("{}/{}", a["local"].as_str()?, a["prefixlen"].as_u64()?)))
            .collect();
        out.push(IfInfo {
            name,
            up: flags.contains(&"LOWER_UP") && flags.contains(&"UP"),
            mac: i["address"].as_str().unwrap_or("").to_string(),
            addrs,
        });
    }
    out
}

/// Total and idle CPU time (jiffies, all CPUs) from the "cpu" line of /proc/stat.
/// Idle includes iowait; guest time is already counted in user and nice.
pub fn parse_cpu_times(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 5 {
        return None;
    }
    Some((v.iter().sum(), v[3] + v[4]))
}

pub fn cpu_times() -> Option<(u64, u64)> {
    parse_cpu_times(&read("/proc/stat"))
}

/// CPU use in percent between two readings (oldest, newest).
pub fn cpu_percent(a: (u64, u64), b: (u64, u64)) -> Option<f64> {
    let total = b.0.checked_sub(a.0)?;
    let idle = b.1.checked_sub(a.1)?;
    (total > 0).then(|| (total.saturating_sub(idle)) as f64 * 100.0 / total as f64)
}

/// Prefixes delegated to a WAN device by DHCPv6 (from systemd-networkd), as "prefix/len".
pub fn delegated(dev: &str) -> Vec<String> {
    parse_delegated(&run("networkctl", &["status", dev, "--json=short"]))
}

fn parse_delegated(json: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(json).unwrap_or(Value::Null);
    v["DHCPv6Client"]["Prefixes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let b: Vec<u8> = p["Prefix"].as_array()?.iter().filter_map(|x| x.as_u64().map(|x| x as u8)).collect();
            let a: [u8; 16] = b.try_into().ok()?;
            Some(format!("{}/{}", std::net::Ipv6Addr::from(a), p["PrefixLength"].as_u64()?))
        })
        .collect()
}

fn default_gw(fam: &[&str]) -> Option<String> {
    let v: Value = serde_json::from_str(&run("ip", &[fam, &["-j", "route", "show", "default"]].concat())).ok()?;
    let r = v.as_array()?.first()?;
    Some(format!("{} via {}", r["gateway"].as_str()?, r["dev"].as_str().unwrap_or("?")))
}

/// The connection (state) table: entries in use and its size. None when connection
/// tracking is not loaded.
pub fn conntrack() -> Option<(u64, u64)> {
    let n = |f: &str| std::fs::read_to_string(format!("/proc/sys/net/netfilter/{f}")).ok()?.trim().parse::<u64>().ok();
    Some((n("nf_conntrack_count")?, n("nf_conntrack_max")?))
}

/// A count with thousands separators: 65,536.
pub fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn fmt_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match d {
        0 => format!("{h} hours {m} minutes"),
        1 => format!("1 day {h} hours {m} minutes"),
        _ => format!("{d} days {h} hours {m} minutes"),
    }
}

pub fn fmt_kb(kb: u64) -> String {
    let mb = kb as f64 / 1024.0;
    if mb >= 1024.0 { format!("{:.1} GiB", mb / 1024.0) } else { format!("{mb:.0} MiB") }
}

/// Time zones known to this host (IANA names), sorted. Read once.
pub fn timezones() -> &'static [String] {
    static TZ: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    TZ.get_or_init(|| {
        let mut v: Vec<String> = Command::new("timedatectl")
            .arg("list-timezones")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
            .unwrap_or_default();
        if v.is_empty() {
            // Without systemd: the zone table shipped with tzdata.
            for f in ["/usr/share/zoneinfo/tzdata.zi"] {
                for l in std::fs::read_to_string(f).unwrap_or_default().lines() {
                    let w: Vec<&str> = l.split_whitespace().collect();
                    match w.as_slice() {
                        ["Z", name, ..] => v.push(name.to_string()),
                        ["L", _, name] => v.push(name.to_string()),
                        _ => {}
                    }
                }
            }
        }
        if !v.iter().any(|z| z == "UTC") {
            v.push("UTC".into());
        }
        v.sort();
        v.dedup();
        v
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn counts() {
        assert_eq!((super::fmt_count(7), super::fmt_count(2048), super::fmt_count(65536), super::fmt_count(1234567)), ("7".into(), "2,048".into(), "65,536".into(), "1,234,567".into()));
    }

    #[test]
    fn delegated_prefixes() {
        let j = r#"{"Name":"ens18","DHCPv6Client":{"Prefixes":[{"Prefix":[32,1,13,184,18,0,0,0,0,0,0,0,0,0,0,0],"PrefixLength":56,"PreferredLifetimeUSec":1,"ValidLifetimeUSec":2}]}}"#;
        assert_eq!(super::parse_delegated(j), ["2001:db8:1200::/56"]);
        assert!(super::parse_delegated(r#"{"Name":"ens18"}"#).is_empty());
    }
}

#[cfg(test)]
mod cpu_tests {
    use super::*;

    #[test]
    fn cpu_use_from_proc_stat() {
        let a = parse_cpu_times("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4 5\n").unwrap();
        assert_eq!(a, (1000, 800));
        let b = parse_cpu_times("cpu  250 0 150 1450 150 0 0 0 0 0\n").unwrap();
        // 1000 jiffies passed, 800 idle (750 idle + 50 iowait): 20 % busy.
        assert_eq!(cpu_percent(a, b), Some(20.0));
        assert_eq!(cpu_percent(b, a), None, "counters going backwards");
        assert_eq!(cpu_percent(a, a), None, "no time passed");
        assert!(parse_cpu_times("intr 1 2 3").is_none());
    }
}
