//! Gateway monitoring (the vsfw-gwmon service): one `ping` per WAN gateway and
//! address family, latency and loss over the last minute, and a status file the
//! web UI reads. State changes go to the journal (Status > Logs > Network).
//!
//! The gateway address is looked up from the routing table, so DHCP and router
//! advertisement gateways are followed when they change.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const POLICY: &str = "/etc/vsfw/generated/gateways.json";
pub const STATUS: &str = "/run/vsfw/gateways.json";
/// Samples kept: one per second.
const WINDOW: usize = 60;
/// Samples needed before a status other than "pending" is given.
const MIN_SAMPLES: usize = 5;
/// Lost pings ignored after ping starts (a boot, a new gateway) until the link answers
/// steadily: the link is often not passing traffic yet, or passes some and drops some
/// while the upstream router settles. Beyond this, losses count: a gateway that never
/// answers steadily is judged on everything.
const WARMUP: usize = 30;
/// Replies in a row that end the warm-up.
const STEADY: usize = 5;

/// Whether a sample counts: until STEADY prompt replies in a row (under `slow_ms`),
/// losses and slow replies do not (up to WARMUP of them): after a cold start the first
/// replies can take seconds while the link and the upstream router settle. Prompt
/// replies always count.
#[derive(Default)]
pub struct Warmup {
    done: bool,
    skipped: usize,
    run: usize,
}

impl Warmup {
    pub fn counts(&mut self, sample: Option<f64>, slow_ms: f64) -> bool {
        if self.done {
            return true;
        }
        if sample.is_some_and(|ms| ms < slow_ms) {
            self.run += 1;
            self.done = self.run >= STEADY;
            return true;
        }
        self.run = 0;
        if self.skipped >= WARMUP {
            self.done = true;
            return true;
        }
        self.skipped += 1;
        false
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Target {
    /// Interface id and label.
    pub interface: String,
    pub label: String,
    pub device: String,
    /// 4 or 6.
    pub family: u8,
    /// Address to ping; blank = the gateway.
    pub monitor_ip: String,
    /// Gateway from the configuration (static addresses); blank = read from the routing table.
    pub gateway: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub targets: Vec<Target>,
    pub thresholds: crate::model::GatewayMonitor,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GwStatus {
    pub interface: String,
    pub label: String,
    pub family: u8,
    pub device: String,
    /// Current gateway address ("" = none found).
    pub gateway: String,
    /// Address being pinged.
    pub target: String,
    /// online | degraded | down | pending | no gateway
    pub status: String,
    /// Why degraded or down.
    pub reason: String,
    pub latency_ms: Option<f64>,
    pub loss_pct: Option<f64>,
    pub samples: usize,
    /// Unix time of the last status change.
    pub since: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub updated: u64,
    pub gateways: Vec<GwStatus>,
}

pub fn status() -> Status {
    std::fs::read_to_string(STATUS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Latency (average of replies) and loss over a window of samples (None = no reply).
pub fn summarize(samples: &VecDeque<Option<f64>>) -> (Option<f64>, Option<f64>) {
    if samples.is_empty() {
        return (None, None);
    }
    let replies: Vec<f64> = samples.iter().flatten().copied().collect();
    let loss = 100.0 * (samples.len() - replies.len()) as f64 / samples.len() as f64;
    let lat = if replies.is_empty() { None } else { Some(replies.iter().sum::<f64>() / replies.len() as f64) };
    (lat, Some(loss))
}

/// Status and reason from latency, loss and the thresholds.
pub fn judge(t: &crate::model::GatewayMonitor, n: usize, lat: Option<f64>, loss: Option<f64>) -> (&'static str, String) {
    if n < MIN_SAMPLES {
        return ("pending", String::new());
    }
    let loss = loss.unwrap_or(100.0);
    if loss >= t.loss_down as f64 {
        return ("down", format!("packet loss {loss:.0}%"));
    }
    if let Some(l) = lat {
        if l >= t.latency_down as f64 {
            return ("down", format!("latency {l:.0} ms"));
        }
    }
    if loss >= t.loss_high as f64 {
        return ("degraded", format!("packet loss {loss:.0}%"));
    }
    if let Some(l) = lat {
        if l >= t.latency_high as f64 {
            return ("degraded", format!("latency {l:.0} ms"));
        }
    }
    ("online", String::new())
}

/// One line of `ping -O` output: Some(Some(ms)) for a reply, Some(None) for a miss, None otherwise.
pub fn parse_ping(line: &str) -> Option<Option<f64>> {
    if line.starts_with("no answer yet") {
        return Some(None);
    }
    let t = line.split_whitespace().find_map(|w| w.strip_prefix("time="))?;
    t.parse().ok().map(Some)
}

/// The default gateway of a device from `ip -j route show default` output.
pub fn parse_gateway(json: &str, device: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut best: Option<(u64, String)> = None;
    for r in v.as_array()? {
        if r.get("dev").and_then(|d| d.as_str()) != Some(device) {
            continue;
        }
        let Some(g) = r.get("gateway").and_then(|g| g.as_str()) else { continue };
        let metric = r.get("metric").and_then(|m| m.as_u64()).unwrap_or(0);
        if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
            best = Some((metric, g.to_string()));
        }
    }
    best.map(|(_, g)| g)
}

fn current_gateway(t: &Target) -> Option<String> {
    if !t.gateway.is_empty() {
        return Some(t.gateway.clone());
    }
    let fam = if t.family == 6 { "-6" } else { "-4" };
    let o = Command::new("ip").args(["-j", fam, "route", "show", "default"]).output().ok()?;
    parse_gateway(&String::from_utf8_lossy(&o.stdout), &t.device)
}

fn spawn_ping(t: &Target, addr: &str) -> std::io::Result<Child> {
    let mut c = Command::new("ping");
    c.arg(if t.family == 6 { "-6" } else { "-4" });
    c.args(["-n", "-O", "-i", "1", "-W", "1", "-I", &t.device, addr]);
    c.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
}

fn now() -> u64 {
    crate::apply::now()
}

/// Watch one target forever, updating its slot in `state`.
fn watch_target(t: Target, th: crate::model::GatewayMonitor, state: Arc<Mutex<Vec<GwStatus>>>, slot: usize) {
    let set = |f: &dyn Fn(&mut GwStatus)| {
        let mut s = state.lock().unwrap();
        f(&mut s[slot]);
    };
    loop {
        let Some(gw) = current_gateway(&t) else {
            set(&|s| {
                if s.status != "no gateway" {
                    eprintln!("Gateway {} (IPv{}): no gateway found", t.label, t.family);
                    s.since = now();
                }
                s.status = "no gateway".into();
                s.gateway.clear();
                s.latency_ms = None;
                s.loss_pct = None;
                s.samples = 0;
            });
            std::thread::sleep(Duration::from_secs(10));
            continue;
        };
        let target = if t.monitor_ip.is_empty() { gw.clone() } else { t.monitor_ip.clone() };
        set(&|s| {
            s.gateway = gw.clone();
            s.target = target.clone();
        });
        let mut child = match spawn_ping(&t, &target) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Gateway {} (IPv{}): cannot run ping: {e}", t.label, t.family);
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
        };
        let out = child.stdout.take().expect("piped");
        let mut samples: VecDeque<Option<f64>> = VecDeque::new();
        let started = Instant::now();
        let mut warmup = Warmup::default();
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let Some(sample) = parse_ping(&line) else { continue };
            if !warmup.counts(sample, th.latency_high as f64) {
                continue;
            }
            if samples.len() == WINDOW {
                samples.pop_front();
            }
            samples.push_back(sample);
            let (lat, loss) = summarize(&samples);
            let (st, reason) = judge(&th, samples.len(), lat, loss);
            set(&|s| {
                if s.status != st && st != "pending" {
                    // The first result after a start is marked, so that notifications skip "online" then.
                    let why = match (reason.is_empty(), s.status == "pending") {
                        (true, true) => " (first check)".to_string(),
                        (true, false) => String::new(),
                        (false, true) => format!(" ({reason}; first check)"),
                        (false, false) => format!(" ({reason})"),
                    };
                    eprintln!("Gateway {} (IPv{}) {}: {}{}", t.label, t.family, gw, st, why);
                    s.since = now();
                } else if s.since == 0 {
                    s.since = now();
                }
                s.status = st.into();
                s.reason = reason.clone();
                s.latency_ms = lat;
                s.loss_pct = loss;
                s.samples = samples.len();
            });
            // Follow gateway changes (DHCP renewals, router advertisements).
            if started.elapsed() > Duration::from_secs(30) && samples.len() % 30 == 0 && current_gateway(&t).as_deref() != Some(gw.as_str()) {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Run the monitor until killed.
pub fn run(policy_path: &Path) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy_path).with_context(|| format!("reading {}", policy_path.display()))?)?;
    let initial: Vec<GwStatus> = p
        .targets
        .iter()
        .map(|t| GwStatus {
            interface: t.interface.clone(),
            label: t.label.clone(),
            family: t.family,
            device: t.device.clone(),
            status: "pending".into(),
            since: now(),
            ..Default::default()
        })
        .collect();
    let state = Arc::new(Mutex::new(initial));
    for (slot, t) in p.targets.iter().cloned().enumerate() {
        let st = state.clone();
        let th = p.thresholds.clone();
        std::thread::spawn(move || watch_target(t, th, st, slot));
    }
    loop {
        let snapshot = Status { updated: now(), gateways: state.lock().unwrap().clone() };
        if let Err(e) = crate::write_file(Path::new(STATUS), &serde_json::to_string_pretty(&snapshot)?, 0o644) {
            eprintln!("vsfw-gwmon: {e:#}");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// The monitor's input, from the configuration.
pub fn policy(c: &crate::model::Config) -> Policy {
    let mut targets = vec![];
    for w in c.wans().filter(|w| w.monitor) {
        if w.ipv4 != "none" {
            let gateway = if crate::model::is_cidr4(&w.ipv4) { w.gateway4.clone() } else { String::new() };
            targets.push(Target { interface: w.id.clone(), label: w.label(), device: w.device.clone(), family: 4, monitor_ip: w.monitor_ip4.clone(), gateway });
        }
        if w.ipv6 != "none" {
            let gateway = if crate::model::is_cidr6(&w.ipv6) { w.gateway6.clone() } else { String::new() };
            targets.push(Target { interface: w.id.clone(), label: w.label(), device: w.device.clone(), family: 6, monitor_ip: w.monitor_ip6.clone(), gateway });
        }
    }
    Policy { targets, thresholds: c.gateway_monitor.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GatewayMonitor;

    #[test]
    fn parses_ping_and_routes() {
        assert_eq!(parse_ping("64 bytes from 192.168.50.1: icmp_seq=3 ttl=64 time=0.412 ms"), Some(Some(0.412)));
        assert_eq!(parse_ping("no answer yet for icmp_seq=4"), Some(None));
        assert_eq!(parse_ping("PING 1.1.1.1 (1.1.1.1) from 192.168.50.131 ens18: 56(84) bytes of data."), None);
        let j = r#"[{"dst":"default","gateway":"192.168.50.1","dev":"ens18","protocol":"static","metric":1024,"flags":[]},
                   {"dst":"default","gateway":"10.0.0.1","dev":"ens18","metric":50,"flags":[]},
                   {"dst":"default","gateway":"172.16.0.1","dev":"ens20","flags":[]}]"#;
        assert_eq!(parse_gateway(j, "ens18").as_deref(), Some("10.0.0.1"));
        assert_eq!(parse_gateway(j, "ens19"), None);
    }

    #[test]
    fn warmup_skips_leading_losses() {
        // A boot: three pings lost before the link passes traffic, then replies; losses
        // count once STEADY replies came in a row.
        let mut w = Warmup::default();
        let s = Some(5.0);
        let got: Vec<bool> = [None, None, None, s, s, s, s, s, None].into_iter().map(|x| w.counts(x, 200.0)).collect();
        assert_eq!(got, [false, false, false, true, true, true, true, true, true]);
        // As seen on a router after a restart: one reply, then losses while the upstream
        // settles, then steady replies. None of those losses count.
        let mut w = Warmup::default();
        let got: Vec<bool> = [s, None, None, None, s, None, s, s, s, s, s, None].into_iter().map(|x| w.counts(x, 200.0)).collect();
        assert_eq!(got, [true, false, false, false, true, false, true, true, true, true, true, true]);
        // As seen after a cold start: replies seconds late at first, a loss, then prompt
        // replies. The slow ones do not count either.
        let mut w = Warmup::default();
        let slow = Some(2746.0);
        let got: Vec<bool> = [slow, Some(1900.0), None, slow, s, s, s, s, s, Some(900.0)].into_iter().map(|x| w.counts(x, 200.0)).collect();
        assert_eq!(got, [false, false, false, false, true, true, true, true, true, true]);
        // A gateway that never answers: after WARMUP lost pings, they count.
        let mut w = Warmup::default();
        let n = (0..WARMUP + 5).filter(|_| w.counts(None, 200.0)).count();
        assert_eq!(n, 5);
        // A gateway that is always slow: after WARMUP slow replies, they count.
        let mut w = Warmup::default();
        let n = (0..WARMUP + 5).filter(|_| w.counts(Some(900.0), 200.0)).count();
        assert_eq!(n, 5);
    }

    #[test]
    fn judges_thresholds() {
        let t = GatewayMonitor::default();
        let mut s: VecDeque<Option<f64>> = (0..10).map(|_| Some(20.0)).collect();
        let (l, p) = summarize(&s);
        assert_eq!(judge(&t, s.len(), l, p).0, "online");
        s[0] = None;
        s[1] = None; // 20% loss
        let (l, p) = summarize(&s);
        assert_eq!(judge(&t, s.len(), l, p), ("down", "packet loss 20%".to_string()));
        let s: VecDeque<Option<f64>> = (0..10).map(|_| Some(250.0)).collect();
        let (l, p) = summarize(&s);
        assert_eq!(judge(&t, s.len(), l, p), ("degraded", "latency 250 ms".to_string()));
        assert_eq!(judge(&t, 2, None, Some(100.0)).0, "pending");
        let s: VecDeque<Option<f64>> = (0..10).map(|_| None).collect();
        let (l, p) = summarize(&s);
        assert_eq!(judge(&t, s.len(), l, p).0, "down");
    }
}
