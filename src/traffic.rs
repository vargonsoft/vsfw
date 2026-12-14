//! Interface traffic history for Status > Traffic Graphs: the web process
//! samples the kernel's byte counters every 5 seconds into three ring buffers
//! (last hour at 5 s, last day at 1 min, last 30 days at 30 min), saved to
//! disk every 5 minutes and when the service stops. About 100 KB of memory per
//! interface.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

pub const SAMPLE_SECS: u64 = 5;

/// (name, bucket seconds, points kept)
pub const RANGES: &[(&str, u64, usize)] = &[("hour", 5, 720), ("day", 60, 1440), ("month", 1800, 1440)];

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

    /// Record counters (bytes received and sent) read at time `t`.
    pub fn record(&mut self, dev: &str, t: u64, rx: u64, tx: u64) {
        let d = self.devs.entry(dev.to_string()).or_default();
        d.rings.resize_with(RANGES.len(), Ring::default);
        if let Some((t0, r0, x0)) = d.last {
            // A counter going backwards (device re-created, reboot) starts over.
            if t > t0 && rx >= r0 && tx >= x0 {
                let secs = (t - t0) as f64;
                let (rb, xb) = ((rx - r0) as f64 * 8.0 / secs, (tx - x0) as f64 * 8.0 / secs);
                for (ring, (_, step, keep)) in d.rings.iter_mut().zip(RANGES) {
                    ring.add(t, rb, xb, *step, *keep);
                }
            }
        }
        d.last = Some((t, rx, tx));
    }

    /// Read every device's counters now.
    pub fn sample(&mut self, t: u64) {
        let Ok(rd) = std::fs::read_dir("/sys/class/net") else { return };
        for e in rd.flatten() {
            let dev = e.file_name().to_string_lossy().to_string();
            if dev == "lo" {
                continue;
            }
            if let (Some(rx), Some(tx)) = (counter(&dev, "rx"), counter(&dev, "tx")) {
                self.record(&dev, t, rx, tx);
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
        t.record("eth0", 1000, 0, 0);
        t.record("eth0", 1005, 5000, 1000); // 8000 bit/s in, 1600 out
        t.record("eth0", 1010, 10000, 2000);
        let h = t.points("eth0", "hour");
        assert_eq!(h, vec![Pt(1005, 8000.0, 1600.0), Pt(1010, 8000.0, 1600.0)]);
        // 1005 and 1010 share the minute starting at 960: one point in progress.
        assert_eq!(t.points("eth0", "day"), vec![Pt(960, 8000.0, 1600.0)]);
        t.record("eth0", 1015, 100, 100); // counter reset: skipped
        assert_eq!(t.points("eth0", "hour").len(), 2);
        let mut r = Ring::default();
        for i in 0..10 {
            r.add(i * 60, 1.0, 2.0, 60, 3);
        }
        assert_eq!(r.points().len(), 4, "3 kept plus the one in progress");
    }
}
