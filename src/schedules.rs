//! Rule schedules (`vsfw schedules`, run each minute by vsfw-schedules.timer and
//! after each ruleset load). A scheduled rule jumps to its own chain; that chain
//! holds the rule's verdict while the schedule is active and is empty otherwise.
//! Only chains whose state is wrong are changed, so counters survive.

use crate::model::Schedule;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

pub const POLICY: &str = "/etc/vsfw/generated/schedules.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Chain {
    pub chain: String,
    pub schedule: String,
    /// The chain's rules while the schedule is active.
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub schedules: Vec<Schedule>,
    pub chains: Vec<Chain>,
}

/// Rule counts of the chains of table inet vsfw.
fn chain_rules() -> Result<HashMap<String, usize>> {
    let o = Command::new("nft").args(["-j", "list", "table", "inet", "vsfw"]).output().context("running nft")?;
    if !o.status.success() {
        bail!("nft list table inet vsfw: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    let v: serde_json::Value = serde_json::from_slice(&o.stdout)?;
    let mut m = HashMap::new();
    for item in v["nftables"].as_array().into_iter().flatten() {
        if let Some(ch) = item["chain"]["name"].as_str() {
            m.entry(ch.to_string()).or_insert(0);
        }
        if let Some(ch) = item["rule"]["chain"].as_str() {
            *m.entry(ch.to_string()).or_insert(0) += 1;
        }
    }
    Ok(m)
}

/// The nft commands that bring the chains to the state of `now` (weekday, minute).
pub fn commands(p: &Policy, have: &HashMap<String, usize>, now: (u8, u32)) -> (String, Vec<String>) {
    let mut cmds = String::new();
    let mut log = vec![];
    for ch in &p.chains {
        let Some(&n) = have.get(&ch.chain) else { continue }; // not in the loaded ruleset
        let active = p.schedules.iter().find(|s| s.name == ch.schedule).is_some_and(|s| s.active(now.0, now.1));
        if active == (n > 0) {
            continue;
        }
        cmds.push_str(&format!("flush chain inet vsfw {}\n", ch.chain));
        if active {
            for l in &ch.lines {
                cmds.push_str(&format!("add rule inet vsfw {} {l}\n", ch.chain));
            }
        }
        log.push(format!("{}: {} (schedule {})", ch.chain, if active { "on" } else { "off" }, ch.schedule));
    }
    (cmds, log)
}

pub fn run(policy: &std::path::Path) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?)?;
    let (cmds, log) = commands(&p, &chain_rules()?, crate::syslog::local_week_minute());
    if cmds.is_empty() {
        return Ok(());
    }
    let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).spawn().context("running nft")?;
    child.stdin.take().context("nft input")?.write_all(cmds.as_bytes())?;
    if !child.wait()?.success() {
        bail!("nft refused the schedule change");
    }
    for l in log {
        println!("{l}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TimeRange;

    #[test]
    fn switch() {
        let p = Policy {
            schedules: vec![Schedule { name: "work".into(), ranges: vec![TimeRange::parse("Mon-Fri 08:00-17:00").unwrap()], ..Default::default() }],
            chains: vec![Chain { chain: "sched_3".into(), schedule: "work".into(), lines: vec!["counter accept".into()] }],
        };
        let mut have = HashMap::from([("sched_3".to_string(), 0)]);
        let (c, _) = commands(&p, &have, (1, 9 * 60));
        assert_eq!(c, "flush chain inet vsfw sched_3\nadd rule inet vsfw sched_3 counter accept\n");
        assert!(commands(&p, &have, (6, 9 * 60)).0.is_empty(), "Saturday: stays off");
        have.insert("sched_3".into(), 1);
        assert!(commands(&p, &have, (1, 9 * 60)).0.is_empty(), "already on");
        assert_eq!(commands(&p, &have, (1, 17 * 60)).0, "flush chain inet vsfw sched_3\n", "17:00 is the end");
        assert!(commands(&p, &HashMap::new(), (1, 9 * 60)).0.is_empty(), "chain not loaded");
    }

    #[test]
    fn ranges() {
        let r = TimeRange::parse("Mon-Fri 08:00-17:00").unwrap();
        assert_eq!(r.days, [1, 2, 3, 4, 5]);
        assert_eq!(r.text(), "Mon-Fri 08:00-17:00");
        assert_eq!(TimeRange::parse("sat,SUN 10:00-24:00").unwrap().text(), "Sat,Sun 10:00-24:00");
        assert_eq!(TimeRange::parse("Daily 00:00-06:30").unwrap().text(), "Daily 00:00-06:30");
        assert_eq!(TimeRange::parse("Fri-Mon 20:00-23:00").unwrap().days, [1, 5, 6, 7]);
        assert_eq!(TimeRange::parse("Mon,Wed,Fri 09:00-10:00").unwrap().text(), "Mon,Wed,Fri 09:00-10:00");
        assert!(TimeRange::parse("Mon 17:00-08:00").is_err());
        assert!(TimeRange::parse("Mon 25:00-26:00").is_err());
        assert!(TimeRange::parse("Funday 01:00-02:00").is_err());
        assert!(r.covers(5, 16 * 60 + 59) && !r.covers(5, 17 * 60) && !r.covers(6, 9 * 60));
    }
}
