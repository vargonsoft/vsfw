//! Live apply: install generated files, activate them, and roll back
//! automatically unless the change is confirmed in time. Runs as root.
//!
//! State lives in one directory (default /var/lib/vsfw/apply):
//! - installed.json: paths vsfw installed by the last confirmed apply
//! - pending.json:   an applied but unconfirmed change (readable by the web UI)
//! - backup/:        copies of every file the pending change touched
//! - ruleset.nft:    the live nftables ruleset before the pending change
//! - applied.hash:   config hash of the last confirmed change
//! - last.log:       log of the last apply, confirm or rollback
//!
//! The rollback timer is a transient systemd unit, so it fires even if the
//! web UI dies or the network change cuts the administrator off.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_DIR: &str = "/var/lib/vsfw/apply";
const IFACES: &str = "/etc/network/interfaces";
const NETWORKD_DIR: &str = "/etc/systemd/network";
const TIMER_UNIT: &str = "vsfw-rollback";
/// Services vsfw may run, with the program each one needs.
pub const UNITS: &[(&str, &str)] = &[
    ("vsfw-dnswatch", crate::VSFW_BIN),
    ("vsfw-gwmon", crate::VSFW_BIN),
    ("vsfw-chrony", "/usr/sbin/chronyd"),
    ("vsfw-dnsmasq", "/usr/sbin/dnsmasq"),
    ("vsfw-ddclient", "/usr/bin/ddclient"),
    ("vsfw-miniupnpd", "/usr/sbin/miniupnpd"),
];

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Pending {
    /// Unix time at which the change is rolled back.
    pub deadline: u64,
    /// Config hash of the change.
    pub hash: String,
    /// Every path the change may have created, replaced or removed.
    pub touched: Vec<String>,
    /// The subset of `touched` that existed before (copied into backup/).
    pub existed: Vec<String>,
    /// installed.json before the change.
    pub prev_installed: Vec<String>,
    /// Kernel settings before the change: (key, value).
    pub sysctl: Vec<(String, String)>,
    pub networkd_was_enabled: bool,
    pub nftables_was_enabled: bool,
    /// Devices taken over from ifupdown by this change.
    pub ifupdown_devs: Vec<String>,
    /// Devices configured by systemd-networkd after this change.
    pub networkd_devs: Vec<String>,
    /// Virtual devices (VLANs) this change created.
    pub new_netdevs: Vec<String>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The pending change, if any. Readable without root.
pub fn pending(dir: &Path) -> Option<Pending> {
    let s = std::fs::read_to_string(dir.join("pending.json")).ok()?;
    serde_json::from_str(&s).ok()
}

pub fn applied_hash(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("applied.hash")).unwrap_or_default().trim().to_string()
}

pub fn last_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("last.log")).unwrap_or_default()
}

struct Log {
    lines: Vec<String>,
    errors: usize,
}

impl Log {
    fn new() -> Self {
        Log { lines: vec![], errors: 0 }
    }
    fn info(&mut self, s: impl Into<String>) {
        let s = s.into();
        println!("{s}");
        self.lines.push(s);
    }
    fn error(&mut self, s: impl Into<String>) {
        let s = format!("ERROR: {}", s.into());
        println!("{s}");
        self.lines.push(s);
        self.errors += 1;
    }
    /// Run a command; failures are logged, not fatal.
    fn run(&mut self, prog: &str, args: &[&str]) -> bool {
        match Command::new(prog).args(args).output() {
            Ok(o) if o.status.success() => {
                self.info(format!("$ {prog} {}", args.join(" ")));
                true
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                self.error(format!("{prog} {}: {}", args.join(" "), err.trim()));
                false
            }
            Err(e) => {
                self.error(format!("{prog}: {e}"));
                false
            }
        }
    }
    /// Run a command whose failure is expected and harmless.
    fn quiet(&mut self, prog: &str, args: &[&str]) {
        let _ = Command::new(prog).args(args).output();
    }
    fn save(&self, dir: &Path) {
        let _ = std::fs::write(dir.join("last.log"), self.lines.join("\n") + "\n");
    }
}

fn output(prog: &str, args: &[&str]) -> Result<String> {
    let o = Command::new(prog).args(args).output().with_context(|| format!("running {prog}"))?;
    if !o.status.success() {
        bail!("{prog} {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Absolute paths ("/etc/...") of the files under a staging directory.
fn staged_paths(staged: &Path) -> Result<Vec<String>> {
    fn walk(base: &Path, d: &Path, out: &mut Vec<String>) -> Result<()> {
        for e in std::fs::read_dir(d).with_context(|| format!("reading {}", d.display()))? {
            let p = e?.path();
            if p.is_dir() {
                walk(base, &p, out)?;
            } else {
                out.push(format!("/{}", p.strip_prefix(base)?.display()));
            }
        }
        Ok(())
    }
    let mut out = vec![];
    walk(staged, staged, &mut out)?;
    out.sort();
    Ok(out)
}

fn read_list(p: &Path) -> Vec<String> {
    std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn write_json(p: &Path, v: &impl Serialize, mode: u32) -> Result<()> {
    crate::write_file(p, &serde_json::to_string_pretty(v)?, mode)
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    if let Some(d) = to.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::copy(from, to).with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
    Ok(())
}

fn backup_path(dir: &Path, p: &str) -> PathBuf {
    dir.join("backup").join(p.trim_start_matches('/'))
}

/// Devices named in `[Match] Name=` of the vsfw .network files, and in `[NetDev] Name=` of .netdev files.
fn networkd_devices(files: &[String], root: &Path) -> (Vec<String>, Vec<String>) {
    let (mut nets, mut netdevs) = (BTreeSet::new(), BTreeSet::new());
    for f in files.iter().filter(|f| f.starts_with(NETWORKD_DIR)) {
        let Ok(s) = std::fs::read_to_string(root.join(f.trim_start_matches('/'))) else { continue };
        let mut section = "";
        for line in s.lines().map(str::trim) {
            if line.starts_with('[') {
                section = if line == "[Match]" { "match" } else if line == "[NetDev]" { "netdev" } else { "" };
            } else if let Some(v) = line.strip_prefix("Name=") {
                match section {
                    "match" if f.ends_with(".network") => {
                        nets.insert(v.to_string());
                    }
                    "netdev" => {
                        netdevs.insert(v.to_string());
                    }
                    _ => {}
                }
            }
        }
    }
    (nets.into_iter().collect(), netdevs.into_iter().collect())
}

/// Devices configured in /etc/network/interfaces (other than lo).
fn ifupdown_devices(text: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["iface", dev, ..] | ["auto", dev, ..] | ["allow-hotplug", dev, ..] if *dev != "lo" => {
                out.insert(dev.to_string());
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

/// /etc/network/interfaces with the stanzas for `devs` commented out.
fn without_devices(text: &str, devs: &[String]) -> String {
    let mut out = String::new();
    let mut in_stanza = false;
    for line in text.lines() {
        let t = line.trim();
        let w: Vec<&str> = t.split_whitespace().collect();
        let starts = matches!(w.first(), Some(&("iface" | "auto" | "allow-hotplug" | "mapping" | "source" | "source-directory")));
        if starts {
            in_stanza = false;
        }
        let ours = match w.as_slice() {
            ["iface", dev, ..] | ["mapping", dev, ..] => devs.iter().any(|d| d == dev),
            ["auto" | "allow-hotplug", rest @ ..] => !rest.is_empty() && rest.iter().all(|d| devs.iter().any(|x| x == d)),
            _ => false,
        };
        if starts && ours {
            in_stanza = w[0] == "iface" || w[0] == "mapping";
            out.push_str(&format!("# managed by vsfw (systemd-networkd): {line}\n"));
        } else if in_stanza && !starts && !t.is_empty() {
            out.push_str(&format!("# managed by vsfw (systemd-networkd): {line}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn sysctl_keys(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim().to_string()))
        .collect()
}

fn is_enabled(unit: &str) -> bool {
    output("systemctl", &["is-enabled", unit]).map(|s| s.trim() == "enabled").unwrap_or(false)
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

/// Validate staged files with the real tools before anything changes.
fn check(staged: &Path, files: &[String]) -> Result<()> {
    for f in files {
        let local = staged.join(f.trim_start_matches('/'));
        let l = local.to_string_lossy();
        if f.ends_with("/nftables.nft") {
            output("nft", &["-c", "-f", &l]).context("the firewall rules were rejected by nftables")?;
        } else if f.ends_with("/dnsmasq.conf") && exists("/usr/sbin/dnsmasq") {
            output("/usr/sbin/dnsmasq", &["--test", &format!("--conf-file={l}")]).context("the dnsmasq configuration was rejected")?;
        }
    }
    Ok(())
}

/// Bring the running system in line with the files now on disk.
fn activate(log: &mut Log, networkd_devs: &[String]) {
    if exists("/etc/sysctl.d/90-vsfw.conf") {
        log.run("sysctl", &["-q", "-p", "/etc/sysctl.d/90-vsfw.conf"]);
    }
    system_settings(log);
    if !networkd_devs.is_empty() {
        log.run("systemctl", &["enable", "--now", "systemd-networkd"]);
        log.run("networkctl", &["reload"]);
        let mut args = vec!["reconfigure"];
        args.extend(networkd_devs.iter().map(String::as_str));
        log.run("networkctl", &args);
    }
    let nft = format!("{}/nftables.nft", crate::confgen::GEN_DIR);
    if exists(&nft) {
        log.run("nft", &["-f", &nft]);
        if exists("/etc/nftables.conf") {
            log.quiet("systemctl", &["enable", "nftables"]);
        }
    }
    units(log);
}

/// System settings kept in files: host name, time zone and the journal size.
fn system_settings(log: &mut Log) {
    log.run("systemctl", &["restart", "systemd-journald"]);
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            log.run("hostnamectl", &["set-hostname", "--static", "--transient", h]);
        }
    }
    if let Ok(tz) = std::fs::read_to_string("/etc/timezone") {
        let tz = tz.trim();
        if !tz.is_empty() && !tz.starts_with('#') {
            log.run("timedatectl", &["set-timezone", tz]);
        }
    }
}

/// Start the vsfw services whose unit files exist; stop the others.
fn units(log: &mut Log) {
    log.run("systemctl", &["daemon-reload"]);
    // The distribution's own services for the programs vsfw runs under its own units
    // start on package installation and would fight vsfw's (ports 53/67, the clock, updates).
    if exists("/usr/sbin/chronyd") {
        // Also when NTP is disabled here: then the clock is not synchronized at all.
        log.quiet("systemctl", &["disable", "--now", "chrony.service", "systemd-timesyncd.service"]);
    }
    for unit in ["dnsmasq.service", "ddclient.service", "miniupnpd.service"] {
        if exists(&format!("/usr/lib/systemd/system/{unit}")) || exists(&format!("/lib/systemd/system/{unit}")) || exists(&format!("/etc/init.d/{}", unit.trim_end_matches(".service"))) {
            log.quiet("systemctl", &["disable", "--now", unit]);
        }
    }
    for (unit, program) in UNITS {
        let file = format!("/etc/systemd/system/{unit}.service");
        if exists(&file) {
            if !exists(program) {
                log.error(format!("{unit}: {program} is not installed; the service was not started."));
                continue;
            }
            log.run("systemctl", &["enable", unit]);
            log.run("systemctl", &["restart", unit]);
        } else {
            log.quiet("systemctl", &["disable", "--now", unit]);
        }
    }
}

/// Persistent unit that rolls back at boot when the system restarted while a change was
/// unconfirmed (the transient timer does not survive a reboot).
const BOOT_UNIT: &str = "/etc/systemd/system/vsfw-rollback-boot.service";

fn boot_unit(exe: &str, dir: &Path) -> String {
    let d = dir.display();
    format!(
        "# Written by vsfw while a change waits for confirmation; removed when it is confirmed or rolled back.
[Unit]
Description=vsfw: roll back a change left unconfirmed by a restart
ConditionPathExists={d}/pending.json
After=local-fs.target systemd-networkd.service
Before=network-online.target

[Service]
Type=oneshot
ExecStart={exe} rollback --dir {d}

[Install]
WantedBy=multi-user.target
"
    )
}

fn disarm(log: &mut Log) {
    if exists(BOOT_UNIT) {
        log.quiet("systemctl", &["disable", "vsfw-rollback-boot.service"]);
        let _ = std::fs::remove_file(BOOT_UNIT);
    }
    log.quiet("systemctl", &["stop", &format!("{TIMER_UNIT}.timer")]);
    log.quiet("systemctl", &["reset-failed", &format!("{TIMER_UNIT}.service"), &format!("{TIMER_UNIT}.timer")]);
}

/// Install the staged files, activate them and arm the rollback timer.
/// Generate the system files from a configuration (as root, into a private
/// directory) and apply them. The caller cannot choose which files are written.
pub fn apply_config(config: &Path, dir: &Path, confirm_secs: u64) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let c = crate::model::Config::load(config)?;
    let files = match crate::confgen::generate(&c) {
        Ok(f) => f,
        Err(errs) => bail!("The configuration is invalid:\n{}", errs.join("\n")),
    };
    std::fs::create_dir_all(dir)?;
    let staged = dir.join("staged");
    let _ = std::fs::remove_dir_all(&staged);
    std::fs::create_dir_all(&staged)?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o700))?;
    for f in &files {
        crate::write_file(&staged.join(f.path.trim_start_matches('/')), &f.content, f.mode)?;
    }
    let r = apply(&staged, dir, &crate::model::config_hash(&c), confirm_secs);
    let _ = std::fs::remove_dir_all(&staged);
    r
}

fn apply(staged: &Path, dir: &Path, hash: &str, confirm_secs: u64) -> Result<()> {
    if dir.join("pending.json").exists() {
        bail!("A previous change is waiting for confirmation. Confirm it or roll it back first.");
    }
    let mut log = Log::new();
    let files = staged_paths(staged)?;
    check(staged, &files)?;
    log.info(format!("Checked {} files.", files.len()));

    std::fs::create_dir_all(dir)?;
    let _ = std::fs::remove_dir_all(dir.join("backup"));
    let installed = read_list(&dir.join("installed.json"));
    let mut touched: BTreeSet<String> = files.iter().chain(installed.iter()).cloned().collect();
    touched.insert(IFACES.into());
    let mut existed = vec![];
    for p in &touched {
        if Path::new(p).is_file() {
            copy_file(Path::new(p), &backup_path(dir, p))?;
            existed.push(p.clone());
        }
    }
    let ruleset = output("nft", &["list", "ruleset"]).unwrap_or_default();
    std::fs::write(dir.join("ruleset.nft"), ruleset)?;

    let sysctl = sysctl_keys(&staged.join("etc/sysctl.d/90-vsfw.conf"))
        .into_iter()
        .filter_map(|k| output("sysctl", &["-n", &k]).ok().map(|v| (k, v.trim().to_string())))
        .collect();
    let (networkd_devs, netdevs) = networkd_devices(&files, staged);
    let current_links = output("ip", &["-o", "link", "show"]).unwrap_or_default();
    let new_netdevs = netdevs.into_iter().filter(|d| !current_links.contains(&format!(": {d}@")) && !current_links.contains(&format!(": {d}:"))).collect();
    let ifaces_text = std::fs::read_to_string(IFACES).unwrap_or_default();
    let ifupdown_devs: Vec<String> = ifupdown_devices(&ifaces_text).into_iter().filter(|d| networkd_devs.contains(d)).collect();

    let p = Pending {
        deadline: now() + confirm_secs,
        hash: hash.to_string(),
        touched: touched.into_iter().collect(),
        existed,
        prev_installed: installed.clone(),
        sysctl,
        networkd_was_enabled: is_enabled("systemd-networkd"),
        nftables_was_enabled: is_enabled("nftables"),
        ifupdown_devs: ifupdown_devs.clone(),
        networkd_devs: networkd_devs.clone(),
        new_netdevs,
    };
    // Record and arm before changing anything, so a failure part-way still rolls back.
    write_json(&dir.join("pending.json"), &p, 0o644)?;
    disarm(&mut log);
    let exe = std::env::current_exe()?;
    let exe = exe.to_string_lossy();
    let dir_s = dir.to_string_lossy();
    if !log.run(
        "systemd-run",
        &[
            &format!("--unit={TIMER_UNIT}"),
            &format!("--on-active={confirm_secs}s"),
            "--timer-property=AccuracySec=1s",
            "--description=vsfw: roll back an unconfirmed change",
            &exe,
            "rollback",
            "--dir",
            &dir_s,
        ],
    ) {
        let _ = std::fs::remove_file(dir.join("pending.json"));
        log.save(dir);
        bail!("Could not arm the rollback timer; nothing was changed.");
    }
    if std::fs::write(BOOT_UNIT, boot_unit(&exe, dir)).is_ok() {
        log.quiet("systemctl", &["daemon-reload"]);
        log.quiet("systemctl", &["enable", "vsfw-rollback-boot.service"]);
    } else {
        log.error("Could not install the boot-time rollback unit; a restart before confirmation keeps the change.".to_string());
    }
    log.info(format!("Rollback armed: {confirm_secs} seconds (also at the next boot if not confirmed)."));

    // Install.
    for old in installed.iter().filter(|o| !files.contains(o)) {
        if std::fs::remove_file(old).is_ok() {
            log.info(format!("Removed {old}"));
        }
    }
    for f in &files {
        let from = staged.join(f.trim_start_matches('/'));
        let mode = std::fs::metadata(&from).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o7777).unwrap_or(0o644);
        let text = std::fs::read_to_string(&from)?;
        crate::write_file(Path::new(f), &text, mode)?;
        log.info(format!("Installed {f}"));
    }
    write_json(&dir.join("installed.json"), &files, 0o644)?;

    // Hand devices over from ifupdown to systemd-networkd.
    if !ifupdown_devs.is_empty() {
        // ifdown needs the device's stanza, so take the device down first. This stops
        // ifupdown's DHCP client; systemd-networkd sets the addresses again right after.
        for d in &ifupdown_devs {
            log.run("ifdown", &["--force", d]);
        }
        crate::write_file(Path::new(IFACES), &without_devices(&ifaces_text, &ifupdown_devs), 0o644)?;
        log.info(format!("{IFACES}: {} now managed by systemd-networkd", ifupdown_devs.join(", ")));
    }
    activate(&mut log, &networkd_devs);

    if log.errors > 0 {
        log.info("Errors occurred; rolling back now.");
        log.save(dir);
        rollback(dir)?;
        bail!("The change failed and was rolled back. See the apply log for details.");
    }
    log.info("Applied. Waiting for confirmation.");
    log.save(dir);
    Ok(())
}

/// Keep the pending change.
pub fn confirm(dir: &Path) -> Result<()> {
    let Some(p) = pending(dir) else { bail!("No change is waiting for confirmation.") };
    let mut log = Log::new();
    log.lines = last_log(dir).lines().map(String::from).collect();
    disarm(&mut log);
    std::fs::write(dir.join("applied.hash"), &p.hash)?;
    std::fs::remove_file(dir.join("pending.json"))?;
    let _ = std::fs::remove_dir_all(dir.join("backup"));
    log.info("Confirmed.");
    log.save(dir);
    Ok(())
}

/// Put back everything the pending change touched.
pub fn rollback(dir: &Path) -> Result<()> {
    let Some(p) = pending(dir) else { bail!("No change is waiting to be rolled back.") };
    let mut log = Log::new();
    log.lines = last_log(dir).lines().map(String::from).collect();
    log.info("Rolling back.");
    disarm(&mut log);

    for f in &p.touched {
        if p.existed.contains(f) {
            if let Err(e) = copy_file(&backup_path(dir, f), Path::new(f)) {
                log.error(format!("{e:#}"));
            }
        } else if std::fs::remove_file(f).is_ok() {
            log.info(format!("Removed {f}"));
        }
    }
    let _ = write_json(&dir.join("installed.json"), &p.prev_installed, 0o644);
    log.info("Files restored.");

    // Firewall: the exact ruleset from before.
    let saved = std::fs::read_to_string(dir.join("ruleset.nft")).unwrap_or_default();
    let restore = dir.join("ruleset-restore.nft");
    if std::fs::write(&restore, format!("flush ruleset\n{saved}")).is_ok() {
        log.run("nft", &["-f", &restore.to_string_lossy()]);
    }
    if !p.nftables_was_enabled {
        log.quiet("systemctl", &["disable", "nftables"]);
    }
    for (k, v) in &p.sysctl {
        log.run("sysctl", &["-q", "-w", &format!("{k}={v}")]);
    }
    system_settings(&mut log);
    for d in &p.new_netdevs {
        log.run("ip", &["link", "delete", d]);
    }
    units(&mut log);

    // Network: back to whichever manager had each device.
    let (now_devs, _) = networkd_devices(&read_list(&dir.join("installed.json")), Path::new("/"));
    if p.networkd_was_enabled {
        log.run("networkctl", &["reload"]);
    }
    for d in p.networkd_devs.iter().filter(|d| !now_devs.contains(d)) {
        log.run("ip", &["addr", "flush", "dev", d]);
    }
    if !p.networkd_was_enabled {
        log.run("systemctl", &["disable", "--now", "systemd-networkd", "systemd-networkd.socket"]);
    } else if !now_devs.is_empty() {
        let mut args = vec!["reconfigure"];
        args.extend(now_devs.iter().map(String::as_str));
        log.run("networkctl", &args);
    }
    for d in &p.ifupdown_devs {
        log.run("ifup", &[d]);
    }

    let _ = std::fs::remove_file(dir.join("pending.json"));
    let _ = std::fs::remove_dir_all(dir.join("backup"));
    let _ = std::fs::remove_file(&restore);
    log.info("Rolled back.");
    log.save(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IFS: &str = "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\nallow-hotplug ens18\niface ens18 inet dhcp\n    hostname fw\n\nauto ens20\niface ens20 inet manual\n";

    #[test]
    fn finds_ifupdown_devices() {
        assert_eq!(ifupdown_devices(IFS), vec!["ens18", "ens20"]);
    }

    #[test]
    fn comments_out_taken_over_devices() {
        let s = without_devices(IFS, &["ens18".into()]);
        assert!(s.contains("# managed by vsfw (systemd-networkd): allow-hotplug ens18"));
        assert!(s.contains("# managed by vsfw (systemd-networkd): iface ens18 inet dhcp"));
        assert!(s.contains("# managed by vsfw (systemd-networkd):     hostname fw"));
        assert!(s.contains("\nauto ens20\niface ens20 inet manual\n"));
        assert!(s.contains("\nauto lo\niface lo inet loopback\n"));
        assert_eq!(ifupdown_devices(&s), vec!["ens20"]);
    }

    #[test]
    fn reads_networkd_device_names() {
        let d = std::env::temp_dir().join(format!("vsfw-apply-test-{}", std::process::id()));
        let n = d.join("etc/systemd/network");
        std::fs::create_dir_all(&n).unwrap();
        std::fs::write(n.join("20-vsfw-lan.network"), "[Match]\nName=ens19\n\n[Network]\nVLAN=ens19.10\n").unwrap();
        std::fs::write(n.join("10-vsfw-opt1.netdev"), "[NetDev]\nName=ens19.10\nKind=vlan\n").unwrap();
        let files = vec!["/etc/systemd/network/20-vsfw-lan.network".into(), "/etc/systemd/network/10-vsfw-opt1.netdev".into()];
        let (nets, netdevs) = networkd_devices(&files, &d);
        assert_eq!(nets, vec!["ens19"]);
        assert_eq!(netdevs, vec!["ens19.10"]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
