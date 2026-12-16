//! Updates: Debian packages through apt (what is pending, checking, installing all or
//! security updates only, and the restart a new kernel needs), and vsfw itself from the
//! project's GitHub releases. `vsfw updates ...` runs as root (sudo from the web
//! interface, or the vsfw-updates timer).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::process::Command;

/// The latest vsfw release (GitHub's API; no account needed, 60 requests an hour).
pub const RELEASES_URL: &str = "https://api.github.com/repos/vargonsoft/vsfw/releases/latest";
/// The result of the last release check, for the web interface (readable by user vsfw).
pub const RELEASE_STATE: &str = "/var/lib/vsfw/release.json";
/// Where a downloaded release package waits for apt.
const DOWNLOAD_DIR: &str = "/var/cache/vsfw/release";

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

/// A vsfw release: its version and the files an update needs.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    /// The release's web page (notes).
    pub url: String,
    /// RFC 3339, e.g. "2026-12-15T20:01:02Z".
    pub published: String,
    pub deb_name: String,
    pub deb_url: String,
    pub sums_url: String,
}

/// The last release check: when, what it found, or why it failed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ReleaseState {
    pub checked: u64,
    pub latest: Option<Release>,
    pub error: String,
}

impl ReleaseState {
    /// The latest release, when it is newer than the running vsfw.
    pub fn update(&self) -> Option<&Release> {
        self.latest.as_ref().filter(|r| newer(&r.version, env!("VSFW_VERSION")))
    }
}

/// Debian's name for this machine's architecture, as in the package file name.
fn deb_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    }
}

/// A version as numbers: "2026.12.15.101" -> [2026, 12, 15, 101]. A local build's
/// suffix ("+dirty", "~dev") is ignored; so is anything that is not a number.
fn version_key(v: &str) -> Vec<u64> {
    let v = v.split(['+', '~']).next().unwrap_or("");
    v.split('.').map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0)).collect()
}

/// Whether `candidate` is a later version than `current`.
pub fn newer(candidate: &str, current: &str) -> bool {
    let (mut a, mut b) = (version_key(candidate), version_key(current));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
}

/// GitHub's "latest release" JSON: the version (tag "v2026.12.15.101") and the
/// package and checksum files for `arch`.
pub fn parse_release(json: &str, arch: &str) -> Result<Release> {
    let v: serde_json::Value = serde_json::from_str(json).context("the release information is not JSON")?;
    let tag = v["tag_name"].as_str().context("the release has no tag")?;
    let version = tag.trim_start_matches('v').to_string();
    let deb_name = format!("vsfw_{version}_{arch}.deb");
    let asset = |name: &str| -> Option<String> {
        v["assets"].as_array()?.iter().find(|a| a["name"].as_str() == Some(name))?["browser_download_url"].as_str().map(String::from)
    };
    let deb_url = asset(&deb_name).with_context(|| format!("release {version} has no {deb_name}"))?;
    let sums_url = asset("SHA256SUMS").with_context(|| format!("release {version} has no SHA256SUMS"))?;
    Ok(Release {
        version,
        url: v["html_url"].as_str().unwrap_or_default().into(),
        published: v["published_at"].as_str().unwrap_or_default().into(),
        deb_name,
        deb_url,
        sums_url,
    })
}

/// The checksum of `name` in a SHA256SUMS file ("<hex>  <name>" lines).
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (sum, file) = l.split_once(char::is_whitespace)?;
        (file.trim_start().trim_start_matches('*') == name).then(|| sum.to_ascii_lowercase())
    })
}

fn agent() -> ureq::Agent {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(300)))
        .http_status_as_error(false)
        .user_agent(concat!("vsfw/", env!("VSFW_VERSION")))
        .build()
        .into()
}

fn get(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>> {
    let mut r = agent.get(url).header("Accept", "application/vnd.github+json").call().with_context(|| url.to_string())?;
    let st = r.status().as_u16();
    if st != 200 {
        bail!("{url}: HTTP {st}");
    }
    Ok(r.body_mut().with_config().limit(limit).read_to_vec().with_context(|| url.to_string())?)
}

/// How old the last release check may get before the dashboard or System > Updates
/// starts another one.
/// The automatic release check (the web interface, in the background).
pub const RELEASE_CHECK_EVERY: u64 = 3600;
/// Opening the dashboard or System > Updates checks right then, unless the last check
/// is more recent than this.
pub const RELEASE_CHECK_COOLDOWN: u64 = 60;

impl ReleaseState {
    pub fn due(&self, now: u64, every: u64) -> bool {
        now.saturating_sub(self.checked) >= every
    }
}

pub fn read_release_state() -> ReleaseState {
    std::fs::read_to_string(RELEASE_STATE).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Ask GitHub for the latest release and keep the answer in RELEASE_STATE.
pub fn check_release() -> Result<ReleaseState> {
    let found = get(&agent(), RELEASES_URL, 1024 * 1024).and_then(|b| parse_release(&String::from_utf8_lossy(&b), deb_arch()));
    let state = match &found {
        Ok(r) => ReleaseState { checked: crate::apply::now(), latest: Some(r.clone()), error: String::new() },
        // Keep what the last good check found.
        Err(e) => ReleaseState { checked: crate::apply::now(), latest: read_release_state().latest, error: format!("{e:#}") },
    };
    let tmp = format!("{RELEASE_STATE}.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&state)?)?;
    std::fs::rename(&tmp, RELEASE_STATE)?;
    match found {
        Ok(r) => {
            if newer(&r.version, env!("VSFW_VERSION")) {
                println!("vsfw {} is available (running {}).", r.version, env!("VSFW_VERSION"));
            } else if r.version == env!("VSFW_VERSION") {
                println!("vsfw {} is the latest release.", r.version);
            } else {
                println!("No newer vsfw release: the latest is {} (running {}).", r.version, env!("VSFW_VERSION"));
            }
            Ok(state)
        }
        Err(e) => Err(e.context("checking for a new vsfw release")),
    }
}

/// Download a release's package, check it against the release's SHA256SUMS, and
/// install it with apt (which also installs any new dependency).
pub fn install_release(r: &Release) -> Result<()> {
    let agent = agent();
    println!("Downloading vsfw {} from {}", r.version, r.deb_url);
    let sums = String::from_utf8_lossy(&get(&agent, &r.sums_url, 1024 * 1024)?).to_string();
    let want = sum_for(&sums, &r.deb_name).with_context(|| format!("SHA256SUMS does not list {}", r.deb_name))?;
    let deb = get(&agent, &r.deb_url, 256 * 1024 * 1024)?;
    let got: String = ring::digest::digest(&ring::digest::SHA256, &deb).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if got != want {
        bail!("{}: the checksum does not match SHA256SUMS (got {got}, expected {want}); not installed", r.deb_name);
    }
    println!("Checksum verified: {got}");
    std::fs::create_dir_all(DOWNLOAD_DIR)?;
    let path = format!("{DOWNLOAD_DIR}/{}", r.deb_name);
    std::fs::write(&path, &deb)?;
    let res = apt(&["install", &path]);
    let _ = std::fs::remove_file(&path);
    res?;
    println!("vsfw updated from {} to {}.", env!("VSFW_VERSION"), r.version);
    Ok(())
}

/// Finish an install that was interrupted (a restart, running out of memory): dpkg
/// configures what it unpacked, and packages left half-unpacked are installed again.
/// Otherwise every later apt run fails on them.
pub fn repair() -> Result<()> {
    let st = Command::new("dpkg").arg("--configure").arg("-a").env("DEBIAN_FRONTEND", "noninteractive").status().context("running dpkg")?;
    if !st.success() {
        bail!("dpkg --configure -a failed ({st})");
    }
    let out = Command::new("dpkg-query").args(["-W", "-f", "${db:Status-Abbrev} ${Package}\n"]).output().context("running dpkg-query")?;
    let broken = reinstall_required(&String::from_utf8_lossy(&out.stdout));
    if !broken.is_empty() {
        println!("Installing again (interrupted earlier): {}", broken.join(", "));
        let mut args = vec!["install", "--reinstall", "-y", "-q"];
        args.extend(broken.iter().map(String::as_str));
        apt(&args)?;
    }
    Ok(())
}

/// Packages dpkg marks "reinstallation required" (the third letter of the status, "R").
pub fn reinstall_required(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let (st, name) = l.split_once(' ')?;
            (st.chars().nth(2) == Some('R')).then(|| name.trim().to_string())
        })
        .collect()
}

/// Download the package lists and look for a new vsfw release. Both are tried;
/// an error from either is reported.
pub fn check() -> Result<()> {
    let a = apt(&["update"]);
    let r = check_release();
    a?;
    r.map(|_| ())
}

/// Install updates (all, or only those from a security suite); then restart if `reboot`
/// and a restart is needed. Skipped while an applied change waits for confirmation.
pub fn install(security_only: bool, reboot: bool, apply_dir: &std::path::Path) -> Result<()> {
    if crate::apply::pending(apply_dir).is_some() {
        println!("A configuration change waits for confirmation; updates are not installed now.");
        return Ok(());
    }
    // A failed release check (GitHub out of reach) does not hold up Debian's updates.
    apt(&["update"])?;
    repair()?;
    if let Err(e) = check_release() {
        println!("{e:#}");
    }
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
        println!("No Debian updates.");
    } else {
        apt(&["upgrade", "--with-new-pkgs"])?;
    }
    // vsfw itself, from its releases: with "all" updates only.
    if !security_only {
        match read_release_state().update() {
            Some(r) => install_release(r)?,
            None => println!("vsfw {} is up to date.", env!("VSFW_VERSION")),
        }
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

/// Install the newest vsfw release only, without Debian's updates: the package lists
/// are refreshed (a release may need a new dependency) and an interrupted install is
/// finished first. Skipped while an applied change waits for confirmation.
pub fn install_vsfw(apply_dir: &std::path::Path) -> Result<()> {
    if crate::apply::pending(apply_dir).is_some() {
        println!("A configuration change waits for confirmation; vsfw is not updated now.");
        return Ok(());
    }
    let state = check_release()?;
    let Some(r) = state.update() else {
        println!("vsfw {} is up to date.", env!("VSFW_VERSION"));
        return Ok(());
    };
    apt(&["update"])?;
    repair()?;
    install_release(r)?;
    apt(&["clean"])?;
    Ok(())
}

/// "Install now" from the web interface (`what`: "install" for all updates,
/// "install-vsfw" for vsfw only): in a transient unit, so that a vsfw upgrade (which
/// restarts the web interface) does not stop it.
pub fn start_now(what: &str) -> Result<()> {
    let desc = if what == "install-vsfw" { "--description=vsfw: update vsfw now" } else { "--description=vsfw: install updates now" };
    let st = Command::new("systemd-run")
        .args([&format!("--unit={NOW_UNIT}"), desc, "--collect", crate::VSFW_BIN, "updates", what])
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
    fn versions() {
        assert!(newer("2026.12.15.110", "2026.12.15.101"));
        assert!(newer("2026.12.16.1", "2026.12.15.101"));
        assert!(newer("2027.1.2.3", "2026.12.31.999"));
        assert!(!newer("2026.12.15.101", "2026.12.15.101"));
        assert!(!newer("2026.12.15.100", "2026.12.15.101"));
        // The old scheme and local builds.
        assert!(newer("2026.12.15.101", "0.1.0"));
        assert!(newer("2026.12.15.101", "0.0.0~dev"));
        assert!(!newer("2026.12.15.101", "2026.12.15.101+dirty"));
        assert!(newer("2026.12.15.102", "2026.12.15.101+dirty"));
    }

    #[test]
    fn broken_packages() {
        let t = "ii  vsfw\niHR linux-image-6.12.122+deb13-amd64\nrc  old-pkg\niU  half-configured\n";
        assert_eq!(reinstall_required(t), vec!["linux-image-6.12.122+deb13-amd64"]);
    }

    #[test]
    fn release_check_due() {
        let r = ReleaseState { checked: 1_000_000, ..Default::default() };
        assert!(!r.due(1_000_000 + RELEASE_CHECK_EVERY - 1, RELEASE_CHECK_EVERY) && r.due(1_000_000 + RELEASE_CHECK_EVERY, RELEASE_CHECK_EVERY));
        assert!(!r.due(1_000_000 + 59, RELEASE_CHECK_COOLDOWN) && r.due(1_000_000 + RELEASE_CHECK_COOLDOWN, RELEASE_CHECK_COOLDOWN));
        assert!(ReleaseState::default().due(1_797_000_000, RELEASE_CHECK_EVERY), "never checked");
    }

    #[test]
    fn release_json() {
        let j = r#"{"tag_name": "v2026.12.15.110", "html_url": "https://github.com/vargonsoft/vsfw/releases/tag/v2026.12.15.110",
            "published_at": "2026-12-15T22:00:00Z", "assets": [
            {"name": "SHA256SUMS", "browser_download_url": "https://example.test/SHA256SUMS"},
            {"name": "vsfw_2026.12.15.110_amd64.deb", "browser_download_url": "https://example.test/vsfw_2026.12.15.110_amd64.deb"},
            {"name": "vsfw-2026.12.15.110-x86_64.iso", "browser_download_url": "https://example.test/x.iso"}]}"#;
        let r = parse_release(j, "amd64").unwrap();
        assert_eq!(r.version, "2026.12.15.110");
        assert_eq!(r.deb_name, "vsfw_2026.12.15.110_amd64.deb");
        assert_eq!(r.deb_url, "https://example.test/vsfw_2026.12.15.110_amd64.deb");
        assert_eq!(r.sums_url, "https://example.test/SHA256SUMS");
        assert_eq!(r.published, "2026-12-15T22:00:00Z");
        // No package for this architecture, or no checksums: not an update.
        assert!(parse_release(j, "arm64").unwrap_err().to_string().contains("no vsfw_2026.12.15.110_arm64.deb"));
        assert!(parse_release(r#"{"tag_name": "v1", "assets": []}"#, "amd64").is_err());
        assert!(parse_release("<html>", "amd64").is_err());
    }

    #[test]
    fn sums() {
        let s = "aa11  vsfw-2026.12.15.110-x86_64.iso\nBB22  vsfw_2026.12.15.110_amd64.deb\ncc33 *SHA-other\n";
        assert_eq!(sum_for(s, "vsfw_2026.12.15.110_amd64.deb").as_deref(), Some("bb22"));
        assert_eq!(sum_for(s, "SHA-other").as_deref(), Some("cc33"));
        assert_eq!(sum_for(s, "vsfw_2026.12.15.110"), None);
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
