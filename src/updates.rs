//! Debian updates: what is pending, checking, installing (all, or security updates
//! only), and the restart a new kernel needs. `vsfw updates ...` runs as root
//! (sudo from the web interface, or the vsfw-updates timer).

use anyhow::{Result, bail};
use std::process::Command;

/// The transient unit of "Install now"; it outlives a restart of the web interface.
pub const NOW_UNIT: &str = "vsfw-upgrade-now";

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Pkg {
    pub name: String,
    pub new: String,
    pub old: String,
    /// Suites the new version comes from, e.g. "trixie-security".
    pub suite: String,
    pub security: bool,
}

/// `apt list --upgradable`: "name/suite1,suite2 version arch [upgradable from: old]".
pub fn parse_upgradable(text: &str) -> Vec<Pkg> {
    text.lines()
        .filter_map(|l| {
            let (name_suite, rest) = l.split_once(' ')?;
            let (name, suite) = name_suite.split_once('/')?;
            let mut w = rest.split_whitespace();
            let new = w.next()?.to_string();
            let old = l.split("upgradable from: ").nth(1).map(|s| s.trim_end_matches(']').to_string()).unwrap_or_default();
            Some(Pkg { name: name.into(), new, old, suite: suite.into(), security: suite.split(',').any(|s| s.ends_with("-security")) })
        })
        .collect()
}

/// Packages with a newer version; needs no root (reads apt's lists).
pub fn pending() -> Vec<Pkg> {
    let o = Command::new("apt").args(["list", "--upgradable"]).env("LC_ALL", "C").output();
    o.map(|o| parse_upgradable(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

/// When the package lists were last downloaded (Unix time; 0 = unknown).
pub fn last_check() -> u64 {
    std::fs::metadata("/var/cache/apt/pkgcache.bin")
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Kernel versions: "6.12.48+deb13-amd64" style. The newest installed one, by dpkg's order.
fn newest_kernel() -> Option<String> {
    let mut v: Vec<String> = std::fs::read_dir("/usr/lib/modules").ok()?.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    v.sort_by(|a, b| {
        let gt = Command::new("dpkg").args(["--compare-versions", a, "gt", b]).status().is_ok_and(|s| s.success());
        if gt { std::cmp::Ordering::Greater } else if a == b { std::cmp::Ordering::Equal } else { std::cmp::Ordering::Less }
    });
    v.pop()
}

/// A restart is needed: a package asked for one, or a newer kernel is installed.
pub fn reboot_needed() -> Option<String> {
    if std::path::Path::new("/run/reboot-required").exists() {
        return Some("an updated package asks for a restart".into());
    }
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?.trim().to_string();
    let newest = newest_kernel()?;
    (newest != running).then(|| format!("kernel {newest} is installed; {running} is running"))
}

fn apt(args: &[&str]) -> Result<()> {
    println!("$ apt-get {}", args.join(" "));
    let st = Command::new("apt-get")
        .args(["-q", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"])
        .args(args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("LC_ALL", "C")
        .status()?;
    if !st.success() {
        bail!("apt-get {} failed", args.join(" "));
    }
    Ok(())
}

pub fn check() -> Result<()> {
    apt(&["update"])
}

/// Install updates (all, or only those from a security suite); then restart if `reboot`
/// and a restart is needed. Skipped while an applied change waits for confirmation.
pub fn install(security_only: bool, reboot: bool, apply_dir: &std::path::Path) -> Result<()> {
    if crate::apply::pending(apply_dir).is_some() {
        println!("A configuration change waits for confirmation; updates are not installed now.");
        return Ok(());
    }
    check()?;
    let p = pending();
    if security_only {
        let names: Vec<&str> = p.iter().filter(|x| x.security).map(|x| x.name.as_str()).collect();
        if names.is_empty() {
            println!("No security updates.");
        } else {
            let mut args = vec!["install", "--only-upgrade"];
            args.extend(names);
            apt(&args)?;
        }
    } else if p.is_empty() {
        println!("No updates.");
    } else {
        apt(&["upgrade", "--with-new-pkgs"])?;
    }
    let done: Vec<String> = p.iter().filter(|x| !security_only || x.security).map(|x| format!("{} {}", x.name, x.new)).collect();
    if !done.is_empty() {
        println!("Installed updates: {}", done.join(", "));
    }
    apt(&["autoremove"])?;
    apt(&["clean"])?;
    if let Some(why) = reboot_needed() {
        if reboot {
            println!("Restarting: {why}.");
            Command::new("systemctl").arg("reboot").status()?;
        } else {
            println!("A restart is needed: {why}.");
        }
    }
    Ok(())
}

/// "Install now" from the web interface: in a transient unit, so that a vsfw upgrade
/// (which restarts the web interface) does not stop it.
pub fn start_now() -> Result<()> {
    let st = Command::new("systemd-run")
        .args([&format!("--unit={NOW_UNIT}"), "--description=vsfw: install updates now", "--collect", crate::VSFW_BIN, "updates", "install"])
        .status()?;
    if !st.success() {
        bail!("could not start the update (is one already running?)");
    }
    Ok(())
}

/// The messages of the latest "Install now" run, oldest first: from its last
/// "Started" line in the journal, at most `max` lines. Empty when there is none.
pub fn last_run_log(max: usize) -> String {
    unit_run_log(NOW_UNIT, max)
}

/// The latest run of a transient unit's messages (see tidy_run_log).
pub fn unit_run_log(unit: &str, max: usize) -> String {
    let Ok(out) = Command::new("journalctl").args(["--no-pager", "-q", "-o", "short-iso", "-n", "3000", "-u", unit]).output() else {
        return String::new();
    };
    tidy_unit_log(&String::from_utf8_lossy(&out.stdout), unit, max)
}

/// Cut journal lines to the latest run and shorten each to "HH:MM:SS message".
#[cfg(test)]
pub fn tidy_run_log(journal: &str, max: usize) -> String {
    tidy_unit_log(journal, NOW_UNIT, max)
}

pub fn tidy_unit_log(journal: &str, unit: &str, max: usize) -> String {
    let lines: Vec<&str> = journal.lines().collect();
    let start = lines.iter().rposition(|l| l.contains(&format!("Started {unit}"))).unwrap_or(0);
    // systemd logs these after the transient unit is collected; they are not part of the run.
    let run: Vec<&str> = lines[start..].iter().copied().filter(|l| !l.contains("Failed to open /run/systemd/transient/")).collect();
    let run = &run[..];
    let run = &run[run.len().saturating_sub(max)..];
    run.iter()
        .map(|l| {
            // "2026-12-14T22:48:53-05:00 host ident[pid]: message"
            let mut p = l.splitn(3, ' ');
            match (p.next(), p.next(), p.next()) {
                (Some(ts), Some(_host), Some(rest)) if ts.len() >= 19 => format!("{} {rest}", &ts[11..19]),
                _ => l.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether "Install now" is still running.
pub fn running_now() -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", NOW_UNIT]).status().is_ok_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_log_is_the_latest_run() {
        let j = "2026-12-13T04:00:01-05:00 fw systemd[1]: Started vsfw-upgrade-now.service - vsfw: install updates now.
2026-12-13T04:00:09-05:00 fw vsfw[10]: old run
2026-12-14T22:50:00-05:00 fw systemd[1]: Started vsfw-upgrade-now.service - vsfw: install updates now.
2026-12-14T22:50:02-05:00 fw vsfw[20]: Unpacking openssl (3.5.10-1~deb13u1) over (3.5.4-1~deb13u1) ...
2026-12-14T22:50:30-05:00 fw systemd[1]: vsfw-upgrade-now.service: Deactivated successfully.
2026-12-14T22:52:00-05:00 fw systemd[1]: vsfw-upgrade-now.service: Failed to open /run/systemd/transient/vsfw-upgrade-now.service: No such file or directory";
        let t = tidy_run_log(j, 100);
        assert!(!t.contains("old run"), "{t}");
        assert!(t.starts_with("22:50:00 systemd[1]: Started vsfw-upgrade-now"), "{t}");
        assert!(t.contains("\n22:50:02 vsfw[20]: Unpacking openssl"));
        assert_eq!(tidy_run_log(j, 1), "22:50:30 systemd[1]: vsfw-upgrade-now.service: Deactivated successfully.");
        assert_eq!(tidy_run_log("", 10), "");
    }

    #[test]
    fn upgradable() {
        let t = "Listing...\nlibssl3t64/stable-security 3.5.4-1~deb13u2 amd64 [upgradable from: 3.5.4-1~deb13u1]\nvsfw/stable 0.2.0 amd64 [upgradable from: 0.1.0]\nopenssl/stable-security,stable 3.5.4-1~deb13u2 amd64 [upgradable from: 3.5.4-1~deb13u1]\n";
        let p = parse_upgradable(t);
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].name.as_str(), p[0].new.as_str(), p[0].old.as_str(), p[0].security), ("libssl3t64", "3.5.4-1~deb13u2", "3.5.4-1~deb13u1", true));
        assert!(!p[1].security && p[1].name == "vsfw");
        assert!(p[2].security);
    }
}
