//! Interface traffic history for Status > Traffic Graphs and the dashboard: the
//! web process samples the kernel's byte counters every second into four ring
//! buffers (last hour at 5 s, last day at 1 min, last 30 days at 30 min, and the
//! dashboard's last 5 minutes at 1 s), saved to disk every 5 minutes and when the
//! service stops. About 110 KB of memory per interface.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

pub const SAMPLE_SECS: u64 = 1;

/// (name, bucket seconds, points kept). Saved history is matched by position:
/// add new rings at the end.
pub const RANGES: &[(&str, u64, usize)] = &[("hour", 5, 720), ("day", 60, 1440), ("month", 1800, 1440), ("live", 1, 300)];

/// One point: time (bucket start) and bits per second received and sent.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Pt(pub u64, pub f64, pub f64);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Ring {
    pts: VecDeque<Pt>,
    /// The bucket being filled: start, sum rx, sum tx, samples.
    #[serde(skip)]
    acc: Option<(u64, f64, f64, u32)>,
}

impl Ring {
    fn add(&mut self, t: u64, rx: f64, tx: f64, step: u64, keep: usize) {
        let b = t - t % step;
        match &mut self.acc {
            Some((start, r, x, n)) if *start == b => {
                *r += rx;
                *x += tx;
                *n += 1;
            }
            acc => {
                if let Some((start, r, x, n)) = acc.take() {
                    self.pts.push_back(Pt(start, r / n as f64, x / n as f64));
                    while self.pts.len() > keep {
                        self.pts.pop_front();
                    }
                }
                *acc = Some((b, rx, tx, 1));
            }
        }
    }

    /// The finished points and the bucket in progress.
    fn points(&self) -> Vec<Pt> {
        let mut v: Vec<Pt> = self.pts.iter().copied().collect();
        if let Some((s, r, x, n)) = self.acc {
            v.push(Pt(s, r / n as f64, x / n as f64));
        }
        v
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Dev {
    #[serde(skip)]
    last: Option<(u64, u64, u64)>,
    rings: Vec<Ring>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Traffic {
    devs: HashMap<String, Dev>,
}

fn counter(dev: &str, which: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/statistics/{which}_bytes")).ok()?.trim().parse().ok()
}

impl Traffic {
    /// Saved history (day and month rings), if any.
    pub fn load(path: &Path) -> Traffic {
        let mut t: Traffic = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        for d in t.devs.values_mut() {
            d.rings.resize_with(RANGES.len(), Ring::default);
        }
        t
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string(self).unwrap_or_default())?;
        std::fs::rename(tmp, path)
    }

    /// Record counters (bytes received and sent) read at time `ms` (Unix time in
    /// milliseconds: with a sample each second, whole seconds would make the
    /// timer's jitter look like traffic spikes and dips).
    pub fn record(&mut self, dev: &str, ms: u64, rx: u64, tx: u64) {
        let d = self.devs.entry(dev.to_string()).or_default();
        d.rings.resize_with(RANGES.len(), Ring::default);
        let t = ms / 1000;
        if let Some((m0, r0, x0)) = d.last {
            // A counter going backwards (device re-created, reboot) starts over.
            if ms > m0 && rx >= r0 && tx >= x0 {
                let secs = (ms - m0) as f64 / 1000.0;
                let (rb, xb) = ((rx - r0) as f64 * 8.0 / secs, (tx - x0) as f64 * 8.0 / secs);
                for (ring, (_, step, keep)) in d.rings.iter_mut().zip(RANGES) {
                    ring.add(t, rb, xb, *step, *keep);
                }
            }
        }
        d.last = Some((ms, rx, tx));
    }

    /// Read every device's counters now (`ms`: Unix time in milliseconds).
    pub fn sample(&mut self, ms: u64) {
        let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return };
        for e in rd.flatten() {
            let dev = e.file_name().to_string_lossy().to_string();
            if dev == "lo" {
                continue;
            }
            if let (Some(rx), Some(tx)) = (counter(&dev, "rx"), counter(&dev, "tx")) {
                self.record(&dev, ms, rx, tx);
            }
        }
    }

    /// Points of one device and range ("hour", "day", "month").
    pub fn points(&self, dev: &str, range: &str) -> Vec<Pt> {
        let Some(i) = RANGES.iter().position(|r| r.0 == range) else { return vec![] };
        self.devs.get(dev).and_then(|d| d.rings.get(i)).map(|r| r.points()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_and_buckets() {
        let mut t = Traffic::default();
        t.record("eth0", 1_000_000, 0, 0);
        t.record("eth0", 1_005_000, 5000, 1000); // 8000 bit/s in, 1600 out
        t.record("eth0", 1_010_000, 10000, 2000);
        let h = t.points("eth0", "hour");
        assert_eq!(h, vec![Pt(1005, 8000.0, 1600.0), Pt(1010, 8000.0, 1600.0)]);
        // 1005 and 1010 share the minute starting at 960: one point in progress.
        assert_eq!(t.points("eth0", "day"), vec![Pt(960, 8000.0, 1600.0)]);
        t.record("eth0", 1_015_000, 100, 100); // counter reset: skipped
        assert_eq!(t.points("eth0", "hour").len(), 2);
        let mut r = Ring::default();
        for i in 0..10 {
            r.add(i * 60, 1.0, 2.0, 60, 3);
        }
        assert_eq!(r.points().len(), 4, "3 kept plus the one in progress");
    }

    #[test]
    fn one_second_samples() {
        let mut t = Traffic::default();
        // Samples about a second apart with timer jitter: rates use the real interval.
        t.record("eth0", 2_000_000, 0, 0);
        t.record("eth0", 2_000_990, 990, 0); // 0.99 s: 8000 bit/s
        t.record("eth0", 2_002_010, 2010, 0); // 1.02 s: 8000 bit/s, no second skipped or doubled
        let live = t.points("eth0", "live");
        assert_eq!(live.iter().map(|p| p.0).collect::<Vec<_>>(), vec![2000, 2002]);
        assert!(live.iter().all(|p| (p.1 - 8000.0).abs() < 1e-6), "{live:?}");
        // The 5 s ring averages the 1 s rates of its bucket.
        assert_eq!(t.points("eth0", "hour"), vec![Pt(2000, 8000.0, 0.0)]);
        // A saved history from before the live ring still loads, with that ring added.
        let old = r#"{"devs":{"eth0":{"rings":[{"pts":[[1,2.0,3.0]]},{"pts":[]},{"pts":[]}]}}}"#;
        let dir = std::env::temp_dir().join(format!("vsfw-traffic-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("traffic.json");
        std::fs::write(&p, old).unwrap();
        let l = Traffic::load(&p);
        assert_eq!(l.points("eth0", "hour"), vec![Pt(1, 2.0, 3.0)]);
        assert!(l.points("eth0", "live").is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
