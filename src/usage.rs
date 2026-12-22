//! Status > Client Usage: bytes each client exchanged with the internet.
//!
//! The firewall counts the bytes of every forwarded packet that leaves or enters
//! a WAN interface, per client address, in dynamic sets with counters (table
//! `inet vsfw_usage`, kept across applies; see confgen::nft). The vsfw-usage
//! service (root) reads and zeroes those counters once a minute, puts each
//! address under its device (by MAC from the neighbor table, so a device's
//! IPv6 addresses add up), and keeps per-minute totals for the last hour and
//! per-hour totals for the last 31 days in USAGE_FILE for the web interface.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::process::Command;

pub const USAGE_FILE: &str = "/var/lib/vsfw/usage.json";

/// The file the web interface reads: USAGE_FILE, or VSFW_USAGE_FILE (development).
pub fn usage_file() -> std::path::PathBuf {
    std::env::var_os("VSFW_USAGE_FILE").map(Into::into).unwrap_or_else(|| USAGE_FILE.into())
}
pub const TABLE: &str = "vsfw_usage";
/// (set, upload): bytes from the client (upload) or to it (download).
pub const SETS: &[(&str, bool)] = &[("tx4", true), ("tx6", true), ("rx4", false), ("rx6", false)];
const MINUTES: usize = 60;
const HOURS: usize = 31 * 24;
/// The ranges the page offers: (id, label, seconds).
pub const RANGES: &[(&str, &str, u64)] = &[("hour", "Last hour", 3600), ("day", "Last 24 hours", 86400), ("week", "Last 7 days", 7 * 86400), ("month", "Last 30 days", 30 * 86400)];

/// One bucket: start time, bytes downloaded, bytes uploaded.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Bucket(pub u64, pub u64, pub u64);

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    /// MAC address, when the device was seen on a local network.
    pub mac: String,
    /// Addresses seen recently (newest last), with the time each was last counted.
    pub addrs: Vec<(String, u64)>,
    pub last_seen: u64,
    pub minutes: VecDeque<Bucket>,
    pub hours: VecDeque<Bucket>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub updated: u64,
    /// Keyed by MAC, or "ip " + address for clients without one (VPN peers).
    pub devices: BTreeMap<String, Device>,
}

fn add(q: &mut VecDeque<Bucket>, start: u64, down: u64, up: u64, keep: usize) {
    match q.back_mut() {
        Some(b) if b.0 == start => {
            b.1 += down;
            b.2 += up;
        }
        _ => {
            q.push_back(Bucket(start, down, up));
            while q.len() > keep {
                q.pop_front();
            }
        }
    }
}

impl Usage {
    pub fn load(path: &Path) -> Usage {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// Count `down`/`up` bytes for the client `key` at time `t`.
    pub fn record(&mut self, key: &str, mac: &str, addr: &str, t: u64, down: u64, up: u64) {
        let d = self.devices.entry(key.to_string()).or_default();
        if !mac.is_empty() {
            d.mac = mac.to_string();
        }
        d.addrs.retain(|(a, _)| a != addr);
        d.addrs.push((addr.to_string(), t));
        // The addresses of the last day, at most 8.
        d.addrs.retain(|(_, s)| t.saturating_sub(*s) < 86400);
        while d.addrs.len() > 8 {
            d.addrs.remove(0);
        }
        d.last_seen = t;
        add(&mut d.minutes, t - t % 60, down, up, MINUTES);
        add(&mut d.hours, t - t % 3600, down, up, HOURS);
    }

    /// Forget devices with no traffic for 31 days and buckets older than their window.
    pub fn prune(&mut self, now: u64) {
        self.devices.retain(|_, d| now.saturating_sub(d.last_seen) < HOURS as u64 * 3600);
        for d in self.devices.values_mut() {
            while d.minutes.front().is_some_and(|b| now.saturating_sub(b.0) >= MINUTES as u64 * 60) {
                d.minutes.pop_front();
            }
            while d.hours.front().is_some_and(|b| now.saturating_sub(b.0) >= HOURS as u64 * 3600) {
                d.hours.pop_front();
            }
        }
    }

    /// Download and upload rates (bits per second) over the last `secs` seconds, for one
    /// device or (None) all together: (step, [(bucket start, down, up)]). By the minute
    /// for the last hour, else by the hour. Every bucket of the range is there, zero
    /// when nothing was counted. The current bucket is averaged over its time so far.
    pub fn series(&self, key: Option<&str>, secs: u64, now: u64) -> (u64, Vec<(u64, f64, f64)>) {
        let step = if secs <= 3600 { 60 } else { 3600 };
        let last = now - now % step;
        let first = last.saturating_sub(secs) + step;
        let n = ((last - first) / step + 1) as usize;
        let mut sums = vec![(0u64, 0u64); n];
        for (k, d) in &self.devices {
            if key.is_some_and(|w| w != k) {
                continue;
            }
            for b in if step == 60 { &d.minutes } else { &d.hours } {
                if b.0 >= first && b.0 <= last {
                    let i = ((b.0 - first) / step) as usize;
                    sums[i].0 += b.1;
                    sums[i].1 += b.2;
                }
            }
        }
        let pts = sums
            .iter()
            .enumerate()
            .map(|(i, (dn, up))| {
                let t = first + i as u64 * step;
                let span = if t == last { now.saturating_sub(t).clamp(60, step) } else { step } as f64;
                (t, *dn as f64 * 8.0 / span, *up as f64 * 8.0 / span)
            })
            .collect();
        (step, pts)
    }

    /// Bytes (down, up) of each device in the last `secs` seconds, most first.
    /// The last hour uses the minute buckets; longer ranges the hour buckets
    /// (whole hours, the current one included).
    pub fn totals(&self, secs: u64, now: u64) -> Vec<(&String, &Device, u64, u64)> {
        let mut v: Vec<_> = self
            .devices
            .iter()
            .map(|(k, d)| {
                let (q, step) = if secs <= 3600 { (&d.minutes, 60) } else { (&d.hours, 3600) };
                let from = now.saturating_sub(secs);
                let (dn, up) = q.iter().filter(|b| b.0 + step > from).fold((0, 0), |(a, b), x| (a + x.1, b + x.2));
                (k, d, dn, up)
            })
            .filter(|x| x.2 + x.3 > 0)
            .collect();
        v.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)).then(a.0.cmp(b.0)));
        v
    }
}

/// (address, bytes) of one set, zeroing its counters: `nft -j reset set` output.
pub fn parse_set(json: &str) -> Vec<(String, u64)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return vec![] };
    let mut out = vec![];
    for item in v["nftables"].as_array().into_iter().flatten() {
        for e in item["set"]["elem"].as_array().into_iter().flatten() {
            let e = &e["elem"];
            let (Some(addr), Some(bytes)) = (e["val"].as_str(), e["counter"]["bytes"].as_u64()) else { continue };
            if bytes > 0 {
                out.push((addr.to_string(), bytes));
            }
        }
    }
    out
}

/// Address → MAC from `ip -j neigh` output.
pub fn parse_neigh(json: &str) -> HashMap<String, String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return HashMap::new() };
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| Some((n["dst"].as_str()?.to_string(), n["lladdr"].as_str()?.to_ascii_lowercase())))
        .collect()
}

/// Read and zero the counters, and add them to `u` at time `now`.
pub fn collect(u: &mut Usage, now: u64) -> Result<()> {
    let neigh = Command::new("ip").args(["-j", "neigh", "show"]).output().map(|o| parse_neigh(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default();
    for (set, upload) in SETS {
        let o = Command::new("nft").args(["-j", "reset", "set", "inet", TABLE, set]).output().context("running nft")?;
        if !o.status.success() {
            // No WAN interface (the table has no counting rules) or not loaded yet.
            continue;
        }
        for (addr, bytes) in parse_set(&String::from_utf8_lossy(&o.stdout)) {
            let mac = neigh.get(&addr).cloned().unwrap_or_default();
            let key = if mac.is_empty() { format!("ip {addr}") } else { mac.clone() };
            let (down, up) = if *upload { (0, bytes) } else { (bytes, 0) };
            u.record(&key, &mac, &addr, now, down, up);
        }
    }
    u.updated = now;
    u.prune(now);
    Ok(())
}

fn save(u: &Usage, path: &Path) -> Result<()> {
    // Readable by the web interface (the folder keeps others out).
    crate::write_file(path, &serde_json::to_string(u)?, 0o644)
}

/// The vsfw-usage service: collect once a minute, at the start of each minute.
/// It also keeps the device history (src/devices.rs).
pub fn watch(path: &Path, config: &Path) -> Result<()> {
    let mut u = Usage::load(path);
    let devices = crate::devices::beside(path);
    let mut h = crate::devices::History::load(&devices);
    let mut cfg = None;
    loop {
        let now = crate::apply::now();
        std::thread::sleep(std::time::Duration::from_secs(60 - now % 60));
        let now = crate::apply::now();
        if let Err(e) = collect(&mut u, now) {
            eprintln!("Reading the usage counters failed: {e:#}");
        }
        if let Err(e) = save(&u, path) {
            eprintln!("Saving {} failed: {e:#}", path.display());
        }
        // The last configuration that loaded, during an edit.
        cfg = crate::model::Config::load(config).ok().or(cfg);
        if let Some(c) = &cfg {
            if let Err(e) = crate::devices::tick(&mut h, c, &u, &devices, now) {
                eprintln!("Saving {} failed: {e:#}", devices.display());
            }
        }
    }
}

/// One collection now, for testing: prints the last hour's totals.
pub fn collect_once(path: &Path) -> Result<()> {
    let mut u = Usage::load(path);
    let now = crate::apply::now();
    collect(&mut u, now)?;
    save(&u, path)?;
    for (k, _, d, up) in u.totals(3600, now) {
        println!("{k}: {d} bytes down, {up} bytes up");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_fills_and_sums() {
        let mut u = Usage::default();
        let now = 1_800_000_000 - 1_800_000_000 % 3600 + 1800; // half past an hour
        for (k, dn) in [("aa", 3600u64), ("bb", 7200)] {
            let mut d = Device::default();
            d.hours.push_back(Bucket(now - 1800 - 3 * 3600, dn, 0));
            d.hours.push_back(Bucket(now - 1800, dn, 450));
            d.minutes.push_back(Bucket(now - 60, 60, 0));
            u.devices.insert(k.into(), d);
        }
        let (step, pts) = u.series(None, 86400, now);
        assert_eq!((step, pts.len()), (3600, 24));
        // Three hours ago: 10800 bytes in an hour = 24 bit/s; the rest of the past empty.
        assert_eq!(pts[20], (now - 1800 - 3 * 3600, 24.0, 0.0));
        assert_eq!(pts[19].1 + pts[21].1 + pts[22].1, 0.0);
        // The current hour, half over: 10800 bytes and 900 bytes in 1800 s.
        assert_eq!(pts[23], (now - 1800, 48.0, 4.0));
        let (_, one) = u.series(Some("aa"), 86400, now);
        assert_eq!(one[23].1, 16.0);
        let (step, pts) = u.series(None, 3600, now);
        assert_eq!((step, pts.len(), pts[58].1), (60, 60, 16.0));
    }

    #[test]
    fn parses_reset_output() {
        let j = r#"{"nftables": [{"metainfo": {"version": "1.1.3"}}, {"set": {"family": "inet", "name": "tx4", "table": "vsfw_usage", "elem": [{"elem": {"val": "192.168.1.5", "expires": 7199, "counter": {"packets": 3, "bytes": 252}}}, {"elem": {"val": "192.168.1.6", "counter": {"packets": 0, "bytes": 0}}}]}}]}"#;
        assert_eq!(parse_set(j), vec![("192.168.1.5".to_string(), 252)]);
        assert!(parse_set("").is_empty());
        let n = r#"[{"dst":"192.168.1.5","dev":"lan0","lladdr":"AA:bb:cc:dd:ee:ff","state":["REACHABLE"]},{"dst":"192.168.1.9","dev":"lan0","state":["FAILED"]}]"#;
        let m = parse_neigh(n);
        assert_eq!(m.get("192.168.1.5").map(String::as_str), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn totals_by_range() {
        let mut u = Usage::default();
        let t0 = 1_800_000_000 - 1_800_000_000 % 3600; // the start of an hour
        // A phone with two addresses, two hours ago and now; a laptop now.
        u.record("aa", "aa", "2001:db8::1", t0 - 7200 + 30, 1000, 100);
        u.record("aa", "aa", "192.168.1.5", t0 + 30, 500, 50);
        u.record("aa", "aa", "2001:db8::2", t0 + 90, 200, 20);
        u.record("bb", "bb", "192.168.1.6", t0 + 90, 5000, 0);
        let now = t0 + 120;
        let hour = u.totals(3600, now);
        assert_eq!(hour.iter().map(|x| (x.0.as_str(), x.2, x.3)).collect::<Vec<_>>(), vec![("bb", 5000, 0), ("aa", 700, 70)]);
        let day = u.totals(86400, now);
        assert_eq!(day[1].2, 1700);
        assert_eq!(u.devices["aa"].addrs.len(), 3);
        // A month later the phone's old hours are gone; with no traffic it is forgotten.
        u.prune(now + 32 * 86400);
        assert!(u.devices.is_empty());
    }
}
