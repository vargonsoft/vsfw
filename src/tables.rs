//! URL table and GeoIP aliases (`vsfw tables`, run by vsfw-tables.timer each hour
//! and after each ruleset load). Each alias's lists are downloaded when due, kept
//! in /var/lib/vsfw/tables, and loaded into the alias's nftables sets. A failed
//! download keeps the previous list.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const POLICY: &str = "/etc/vsfw/generated/tables.json";
pub const DIR: &str = "/var/lib/vsfw/tables";
const LOADED: &str = "/run/vsfw/tables-loaded.json";
/// Most entries kept per alias.
const MAX_ENTRIES: usize = 300_000;
const MAX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Table {
    pub name: String,
    pub urls: Vec<String>,
    pub refresh_hours: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub tables: Vec<Table>,
}

/// Per alias: the last download and what is in the list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Status {
    pub time: u64,
    pub ok: bool,
    pub message: String,
    pub v4: usize,
    pub v6: usize,
}

pub fn status(dir: &Path) -> BTreeMap<String, Status> {
    std::fs::read_to_string(dir.join("status.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// An address or network from a list line, with host bits cleared: (is IPv6, text).
pub fn normalize(tok: &str) -> Option<(bool, String)> {
    let (a, bits) = match tok.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
        None => (tok, None),
    };
    if let Ok(v4) = a.parse::<Ipv4Addr>() {
        let b = bits.unwrap_or(32);
        if b > 32 {
            return None;
        }
        let m = if b == 0 { 0 } else { u32::MAX << (32 - b) };
        let net = Ipv4Addr::from(u32::from(v4) & m);
        return Some((false, if b == 32 { net.to_string() } else { format!("{net}/{b}") }));
    }
    if let Ok(v6) = a.parse::<Ipv6Addr>() {
        let b = bits.unwrap_or(128);
        if b > 128 {
            return None;
        }
        let m = if b == 0 { 0 } else { u128::MAX << (128 - b) };
        let net = Ipv6Addr::from(u128::from(v6) & m);
        return Some((true, if b == 128 { net.to_string() } else { format!("{net}/{b}") }));
    }
    None
}

/// The addresses of a downloaded list: the first word of each line; '#' and ';' start comments.
pub fn parse_list(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut v4, mut v6) = (vec![], vec![]);
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("");
        let Some(tok) = line.split([' ', '\t', ',']).find(|t| !t.is_empty()) else { continue };
        match normalize(tok) {
            Some((false, s)) => v4.push(s),
            Some((true, s)) => v6.push(s),
            None => {}
        }
    }
    v4.sort();
    v4.dedup();
    v6.sort();
    v6.dedup();
    (v4, v6)
}

fn agent() -> ureq::Agent {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .user_agent(concat!("vsfw/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn download(agent: &ureq::Agent, url: &str) -> Result<String> {
    let mut r = agent.get(url).call().with_context(|| url.to_string())?;
    let st = r.status().as_u16();
    if st != 200 {
        bail!("{url}: HTTP {st}");
    }
    r.body_mut().with_config().limit(MAX_BYTES).read_to_string().with_context(|| url.to_string())
}

fn cache(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.txt"))
}

fn mtime(p: &Path) -> u64 {
    std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// Download a table's lists into its cache file. Returns its status.
fn fetch(agent: &ureq::Agent, dir: &Path, t: &Table) -> Status {
    let mut text = String::new();
    let mut errs = vec![];
    for u in &t.urls {
        match download(agent, u) {
            Ok(s) => {
                text.push_str(&s);
                text.push('\n');
            }
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    if !errs.is_empty() {
        // All or nothing: a partial list could drop addresses a rule relies on.
        return Status { time: now(), ok: false, message: errs.join("; "), ..Default::default() };
    }
    let (mut v4, mut v6) = parse_list(&text);
    let mut msg = String::new();
    if v4.len() + v6.len() > MAX_ENTRIES {
        msg = format!("over {MAX_ENTRIES} entries; the rest were dropped. ");
        v4.truncate(MAX_ENTRIES);
        v6.truncate(MAX_ENTRIES.saturating_sub(v4.len()));
    }
    let body = v4.iter().chain(&v6).map(String::as_str).collect::<Vec<_>>().join("\n") + "\n";
    if let Err(e) = crate::write_file(&cache(dir, &t.name), &body, 0o644) {
        return Status { time: now(), ok: false, message: format!("saving the list: {e:#}"), ..Default::default() };
    }
    Status { time: now(), ok: true, message: format!("{msg}{} IPv4 and {} IPv6 entries.", v4.len(), v6.len()), v4: v4.len(), v6: v6.len() }
}

/// The handle of table inet vsfw: it changes when the ruleset is loaded again.
fn table_handle() -> Option<u64> {
    let o = Command::new("nft").args(["-j", "list", "tables", "inet"]).output().ok()?;
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).ok()?;
    v["nftables"].as_array()?.iter().find_map(|i| (i["table"]["name"] == "vsfw").then(|| i["table"]["handle"].as_u64()).flatten())
}

/// nft commands that replace the alias's sets with the cached list.
pub fn load_commands(name: &str, list: &str) -> String {
    let (v4, v6) = parse_list(list);
    let mut o = String::new();
    for (set, els) in [(format!("a_{name}_4"), v4), (format!("a_{name}_6"), v6)] {
        o.push_str(&format!("flush set inet vsfw {set}\n"));
        for chunk in els.chunks(4000) {
            o.push_str(&format!("add element inet vsfw {set} {{ {} }}\n", chunk.join(", ")));
        }
    }
    o
}

pub fn run(policy: &Path, refresh: bool) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?)?;
    let dir = Path::new(DIR);
    std::fs::create_dir_all(dir)?;
    let mut st = status(dir);
    st.retain(|k, _| p.tables.iter().any(|t| &t.name == k));
    let handle = table_handle().context("table inet vsfw is not loaded")?;
    #[derive(Serialize, Deserialize, Default)]
    struct Loaded {
        handle: u64,
        lists: BTreeMap<String, u64>,
    }
    let mut loaded: Loaded = std::fs::read_to_string(LOADED).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if loaded.handle != handle {
        loaded = Loaded { handle, lists: BTreeMap::new() };
    }
    let agent = agent();
    let mut cmds = String::new();
    for t in &p.tables {
        let file = cache(dir, &t.name);
        let age = now().saturating_sub(mtime(&file));
        let tried = st.get(&t.name).map(|s| s.time).unwrap_or(0);
        // Due: no list, refresh asked, or older than the interval. After a failure, retry hourly.
        let due = !file.exists() || refresh || age >= u64::from(t.refresh_hours.max(1)) * 3600;
        if due && (refresh || now().saturating_sub(tried) >= 3000 || !file.exists()) {
            let s = fetch(&agent, dir, t);
            println!("{}: {}", t.name, if s.ok { s.message.clone() } else { format!("download failed: {}", s.message) });
            match st.get_mut(&t.name) {
                // Keep the counts of the list still in use.
                Some(old) if !s.ok => {
                    old.time = s.time;
                    old.ok = false;
                    old.message = s.message;
                }
                _ => {
                    st.insert(t.name.clone(), s);
                }
            }
        }
        let m = mtime(&file);
        if file.exists() && loaded.lists.get(&t.name) != Some(&m) {
            cmds.push_str(&load_commands(&t.name, &std::fs::read_to_string(&file)?));
            loaded.lists.insert(t.name.clone(), m);
        }
    }
    let _ = crate::write_file(&dir.join("status.json"), &(serde_json::to_string_pretty(&st)? + "\n"), 0o644);
    if !cmds.is_empty() {
        let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).spawn().context("running nft")?;
        child.stdin.take().context("nft input")?.write_all(cmds.as_bytes())?;
        if !child.wait()?.success() {
            bail!("nft refused the lists");
        }
        let _ = std::fs::create_dir_all("/run/vsfw");
        std::fs::write(LOADED, serde_json::to_string(&loaded)?)?;
        println!("Loaded: {}.", loaded.lists.keys().cloned().collect::<Vec<_>>().join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let (v4, v6) = parse_list("# comment\n10.1.2.3\n10.1.2.0/24 ; note\n  192.0.2.77/28\tx\n2001:db8::5/64\nbad\n10.1.2.3\n300.1.1.1\n2001:db8::1\n");
        assert_eq!(v4, ["10.1.2.0/24", "10.1.2.3", "192.0.2.64/28"]);
        assert_eq!(v6, ["2001:db8::/64", "2001:db8::1"]);
        assert_eq!(normalize("0.0.0.0/0"), Some((false, "0.0.0.0/0".into())));
        assert_eq!(normalize("10.0.0.1/33"), None);
        let c = load_commands("Bad", "10.0.0.0/8\n2001:db8::/32\n");
        assert_eq!(c, "flush set inet vsfw a_Bad_4\nadd element inet vsfw a_Bad_4 { 10.0.0.0/8 }\nflush set inet vsfw a_Bad_6\nadd element inet vsfw a_Bad_6 { 2001:db8::/32 }\n");
    }
}
