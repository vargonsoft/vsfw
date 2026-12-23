//! VPN > Tailscale, the root side: install the package from Tailscale's repository,
//! sign in and out, apply the settings, report the status.
//!
//! tailscaled runs only while Tailscale is enabled in vsfw: the generated
//! vsfw-tailscale.service wants it and applies the settings with `tailscale set`.
//! Netfilter mode is off, so tailscaled adds no firewall rules of its own; the
//! "tailscale" interface's rules decide what the tailnet may reach.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

pub const POLICY: &str = "/etc/vsfw/generated/tailscale.json";
pub const INSTALL_UNIT: &str = "vsfw-tailscale-install";
pub const LOGIN_UNIT: &str = "vsfw-tailscale-login";
const KEYRING: &str = "/usr/share/keyrings/tailscale-archive-keyring.gpg";
const LIST: &str = "/etc/apt/sources.list.d/tailscale.list";
const REPO: &str = "https://pkgs.tailscale.com/stable/debian";
const CLI: &str = "/usr/bin/tailscale";
const DAEMON: &str = "/usr/sbin/tailscaled";

/// What vsfw-tailscale.service applies (written by the configuration generator).
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub hostname: String,
    pub routes: Vec<String>,
    pub exit_node: bool,
    pub accept_routes: bool,
}

/// Free space the installation needs: the package download plus the installed programs.
const NEEDED_MB: u64 = 200;

fn free_mb(path: &str) -> Option<u64> {
    let out = Command::new("df").args(["--output=avail", "-B1M", path]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().nth(1)?.trim().parse().ok()
}

pub fn installed() -> bool {
    Path::new(CLI).exists() && Path::new(DAEMON).exists()
}

fn codename() -> Result<String> {
    let os = std::fs::read_to_string("/etc/os-release").context("reading /etc/os-release")?;
    os.lines()
        .find_map(|l| l.strip_prefix("VERSION_CODENAME=").map(|v| v.trim_matches('"').to_string()))
        .filter(|v| !v.is_empty())
        .context("no VERSION_CODENAME in /etc/os-release")
}

/// The apt source line for Tailscale's repository.
pub fn list_line(codename: &str) -> String {
    format!("deb [signed-by={KEYRING}] {REPO} {codename} main\n")
}

fn download(url: &str) -> Result<Vec<u8>> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .user_agent(concat!("vsfw/", env!("VSFW_VERSION")))
        .build()
        .into();
    let mut r = agent.get(url).call().with_context(|| format!("downloading {url}"))?;
    Ok(r.body_mut().read_to_vec()?)
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    println!("$ {cmd} {}", args.join(" "));
    let st = Command::new(cmd).args(args).env("DEBIAN_FRONTEND", "noninteractive").status().with_context(|| format!("running {cmd}"))?;
    if !st.success() {
        bail!("{cmd} {} failed ({st})", args.join(" "));
    }
    Ok(())
}

/// Add Tailscale's repository and install the package. tailscaled is left stopped and
/// disabled: vsfw starts it when Tailscale is enabled and the change is applied.
pub fn install() -> Result<()> {
    let free = free_mb("/");
    if free.is_some_and(|f| f < NEEDED_MB) {
        bail!("only {} MB free on /; Tailscale needs about {NEEDED_MB} MB (download and installation)", free.unwrap_or(0));
    }
    let cn = codename()?;
    println!("Adding Tailscale's package repository ({REPO}, {cn}).");
    let key = download(&format!("{REPO}/{cn}.noarmor.gpg"))?;
    if key.len() < 100 {
        bail!("the repository key from {REPO} is too short ({} bytes)", key.len());
    }
    std::fs::write(KEYRING, &key).with_context(|| format!("writing {KEYRING}"))?;
    std::fs::write(LIST, list_line(&cn)).with_context(|| format!("writing {LIST}"))?;
    run("apt-get", &["update", "-q"])?;
    let r = run("apt-get", &["install", "-y", "-q", "--no-install-recommends", "tailscale"]);
    // The downloaded package (about 40 MB) is not needed after installation.
    let _ = Command::new("apt-get").arg("clean").status();
    r?;
    let _ = Command::new("systemctl").args(["disable", "--now", "tailscaled.service"]).status();
    println!("Tailscale is installed. Enable it on this page and apply the change to start it.");
    Ok(())
}

/// Install in a transient unit, so the web page can follow its log.
pub fn start_install() -> Result<()> {
    let st = Command::new("systemd-run")
        .args([&format!("--unit={INSTALL_UNIT}"), "--description=vsfw: install Tailscale", "--collect", crate::VSFW_BIN, "tailscale", "install"])
        .status()?;
    if !st.success() {
        bail!("could not start the installation (is one already running?)");
    }
    Ok(())
}

pub fn unit_running(unit: &str) -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", unit]).status().is_ok_and(|s| s.success())
}

/// The settings as options of `tailscale set` and `tailscale login`. The system host name
/// when none is given.
pub fn setting_args(p: &Policy, system_hostname: &str) -> Vec<String> {
    let host = if p.hostname.is_empty() { system_hostname } else { &p.hostname };
    vec![
        "--netfilter-mode=off".into(),
        "--accept-dns=false".into(),
        "--snat-subnet-routes=false".into(),
        format!("--hostname={host}"),
        format!("--advertise-routes={}", p.routes.join(",")),
        format!("--advertise-exit-node={}", p.exit_node),
        format!("--accept-routes={}", p.accept_routes),
    ]
}

fn wait_for_daemon() {
    for _ in 0..50 {
        if Command::new(CLI).args(["status", "--json"]).output().is_ok_and(|o| o.status.success() || !o.stdout.is_empty()) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn read_settings(policy: &Path) -> Result<Vec<String>> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?)?;
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string();
    Ok(setting_args(&p, &host))
}

/// vsfw-tailscale.service: apply the settings to the running tailscaled.
pub fn configure(policy: &Path) -> Result<()> {
    if !installed() {
        bail!("Tailscale is not installed (VPN > Tailscale > Install)");
    }
    let args = read_settings(policy)?;
    wait_for_daemon();
    let mut refs = vec!["set"];
    refs.extend(args.iter().map(String::as_str));
    run(CLI, &refs)
}

/// Sign in. With key_stdin: an auth key read from standard input. Without: starts a
/// sign-in by link in the background; the link appears in the status (AuthURL).
/// `tailscale login` starts a new profile with Tailscale's defaults, dropping what
/// `tailscale set` did before, so the settings are given to it as well.
pub fn login(key_stdin: bool, policy: &Path) -> Result<()> {
    if !installed() {
        bail!("Tailscale is not installed");
    }
    if !unit_running("tailscaled.service") {
        bail!("Tailscale is not running: enable it and apply the change first");
    }
    let settings = read_settings(policy)?;
    match key_stdin {
        true => {
            let mut key = String::new();
            std::io::Read::read_to_string(&mut std::io::Read::take(std::io::stdin(), 4096), &mut key)?;
            let key = key.trim();
            if !key.starts_with("tskey-") {
                bail!("not a Tailscale auth key (they start with tskey-)");
            }
            // Through a root-only file, so the key never shows in the process list.
            let tmp = "/run/vsfw-tailscale-authkey";
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut fh = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(tmp)?;
                fh.write_all(key.as_bytes())?;
            }
            let out = Command::new(CLI).args(["login", &format!("--auth-key=file:{tmp}"), "--timeout=60s"]).args(&settings).output();
            let _ = std::fs::remove_file(tmp);
            let out = out?;
            if !out.status.success() {
                bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
            }
            Ok(())
        }
        false => {
            let _ = Command::new("systemctl").args(["stop", LOGIN_UNIT]).status();
            let st = Command::new("systemd-run")
                .args([&format!("--unit={LOGIN_UNIT}"), "--description=vsfw: Tailscale sign-in", "--collect", CLI, "login", "--timeout=15m"])
                .args(&settings)
                .status()?;
            if !st.success() {
                bail!("could not start the sign-in");
            }
            Ok(())
        }
    }
}

pub fn logout() -> Result<()> {
    run(CLI, &["logout"])
}

/// `tailscale status --json`, or a minimal object when tailscaled is not there or not running.
pub fn status_json() -> String {
    if !installed() {
        return r#"{"BackendState":"NotInstalled"}"#.into();
    }
    if !unit_running("tailscaled.service") {
        return r#"{"BackendState":"Stopped"}"#.into();
    }
    match Command::new(CLI).args(["status", "--json", "--peers"]).output() {
        Ok(o) if !o.stdout.is_empty() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => r#"{"BackendState":"Unknown"}"#.into(),
    }
}

/// The parts of `tailscale status --json` the web page shows.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Status {
    #[serde(rename = "BackendState")]
    pub state: String,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    #[serde(rename = "MagicDNSSuffix")]
    pub magicdns: String,
    #[serde(rename = "Self")]
    pub me: Option<Peer>,
    #[serde(rename = "Peer")]
    pub peers: std::collections::BTreeMap<String, Peer>,
    #[serde(rename = "CurrentTailnet")]
    pub tailnet: Option<Tailnet>,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Tailnet {
    #[serde(rename = "Name")]
    pub name: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Peer {
    #[serde(rename = "HostName")]
    pub hostname: String,
    #[serde(rename = "DNSName")]
    pub dns_name: String,
    #[serde(rename = "OS")]
    pub os: String,
    #[serde(rename = "TailscaleIPs")]
    pub ips: Vec<String>,
    #[serde(rename = "Online")]
    pub online: bool,
    #[serde(rename = "ExitNode")]
    pub exit_node: bool,
    #[serde(rename = "ExitNodeOption")]
    pub exit_node_option: bool,
    #[serde(rename = "PrimaryRoutes")]
    pub routes: Option<Vec<String>>,
    #[serde(rename = "LastSeen")]
    pub last_seen: String,
    #[serde(rename = "CurAddr")]
    pub cur_addr: String,
    #[serde(rename = "Relay")]
    pub relay: String,
}

/// Tailscale writes null for empty lists and objects; those fields take their defaults here.
pub fn parse_status(json: &str) -> Status {
    fn strip(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                m.retain(|_, x| !x.is_null());
                m.values_mut().for_each(strip);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(json) else { return Status::default() };
    strip(&mut v);
    serde_json::from_value(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_args_from_policy() {
        let p = Policy { hostname: String::new(), routes: vec!["192.168.50.0/24".into(), "10.0.0.0/8".into()], exit_node: true, accept_routes: false };
        let a = setting_args(&p, "vsfw");
        assert!(a.contains(&"--netfilter-mode=off".to_string()) && a.contains(&"--accept-dns=false".to_string()));
        assert!(a.contains(&"--hostname=vsfw".to_string()));
        assert!(a.contains(&"--advertise-routes=192.168.50.0/24,10.0.0.0/8".to_string()));
        assert!(a.contains(&"--advertise-exit-node=true".to_string()) && a.contains(&"--accept-routes=false".to_string()));
        let p = Policy { hostname: "edge".into(), ..Policy::default() };
        let a = setting_args(&p, "vsfw");
        assert!(a.contains(&"--hostname=edge".to_string()) && a.contains(&"--advertise-routes=".to_string()));
    }

    #[test]
    fn apt_source_line() {
        assert_eq!(list_line("trixie"), "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/debian trixie main\n");
    }

    #[test]
    fn status_parsing() {
        let s = parse_status(
            r#"{"BackendState":"Running","AuthURL":"","MagicDNSSuffix":"tail1234.ts.net",
            "Self":{"HostName":"vsfw","DNSName":"vsfw.tail1234.ts.net.","OS":"linux","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"],"Online":true},
            "Peer":{"k1":{"HostName":"phone","OS":"android","TailscaleIPs":["100.64.0.2"],"Online":false,"PrimaryRoutes":null,"LastSeen":"2026-12-14T10:00:00Z"}},
            "CurrentTailnet":{"Name":"owner@example.com"}}"#,
        );
        assert_eq!(s.state, "Running");
        assert_eq!(s.magicdns, "tail1234.ts.net");
        assert_eq!(s.me.unwrap().ips[0], "100.101.102.103");
        assert_eq!(s.peers["k1"].hostname, "phone");
        assert!(s.peers["k1"].routes.is_none());
        assert_eq!(parse_status("not json").state, "");
        // Before sign-in: nulls for the lists.
        let s = parse_status(r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/x","TailscaleIPs":null,"Self":{"HostName":"fwdev","TailscaleIPs":null,"PrimaryRoutes":null},"Peer":null,"CurrentTailnet":null}"#);
        assert_eq!((s.state.as_str(), s.auth_url.as_str()), ("NeedsLogin", "https://login.tailscale.com/a/x"));
        assert!(s.peers.is_empty() && s.me.unwrap().ips.is_empty());
        assert_eq!(parse_status(r#"{"BackendState":"NotInstalled"}"#).state, "NotInstalled");
    }
}
