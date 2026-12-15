//! Configuration history: a copy of config.toml after every change, with who
//! made it and from where, so earlier versions can be compared and restored.

use anyhow::Result;
use std::path::{Path, PathBuf};

/// Versions kept; older ones are deleted.
pub const KEEP: usize = 50;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// File name without ".toml": milliseconds since the epoch.
    pub id: String,
    pub time: u64,
    pub user: String,
    pub change: String,
}

pub fn dir(state: &Path) -> PathBuf {
    state.join("history")
}

fn now_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() < 20 && id.bytes().all(|b| b.is_ascii_digit())
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect()
}

/// Split a stored version into its header (user, change) and the config text.
fn split(stored: &str) -> (String, String, &str) {
    let (mut user, mut change, mut rest) = (String::new(), String::new(), stored);
    while let Some((line, tail)) = rest.split_once('\n') {
        if let Some(v) = line.strip_prefix("# vsfw-user: ") {
            user = v.to_string();
        } else if let Some(v) = line.strip_prefix("# vsfw-change: ") {
            change = v.to_string();
        } else {
            break;
        }
        rest = tail;
    }
    (user, change, rest)
}

/// Record a version of the configuration, unless it equals the newest one.
pub fn record(state: &Path, config_text: &str, user: &str, change: &str) -> Result<()> {
    let d = dir(state);
    if !d.exists() {
        std::fs::create_dir_all(&d)?;
        // Created by root (console, CLI): hand it to the owner of the state directory.
        if let Ok(m) = std::fs::metadata(state) {
            use std::os::unix::fs::MetadataExt;
            let _ = std::os::unix::fs::chown(&d, Some(m.uid()), Some(m.gid()));
        }
    }
    if let Some(e) = list(state).first() {
        if read(state, &e.id).as_deref() == Some(config_text) {
            return Ok(());
        }
    }
    let mut id = now_ms();
    while d.join(format!("{id}.toml")).exists() {
        id += 1;
    }
    let body = format!("# vsfw-user: {}\n# vsfw-change: {}\n{config_text}", one_line(user), one_line(change));
    crate::write_file(&d.join(format!("{id}.toml")), &body, 0o600)?;
    if let Ok(m) = std::fs::metadata(state) {
        use std::os::unix::fs::MetadataExt;
        let _ = std::os::unix::fs::chown(d.join(format!("{id}.toml")), Some(m.uid()), Some(m.gid()));
    }
    for old in list(state).iter().skip(KEEP) {
        let _ = std::fs::remove_file(d.join(format!("{}.toml", old.id)));
    }
    Ok(())
}

/// Versions, newest first.
pub fn list(state: &Path) -> Vec<Entry> {
    let mut v: Vec<Entry> = std::fs::read_dir(dir(state))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let id = name.strip_suffix(".toml")?.to_string();
            if !valid_id(&id) {
                return None;
            }
            let stored = std::fs::read_to_string(e.path()).ok()?;
            let (user, change, _) = split(&stored);
            Some(Entry { time: (id.parse::<u128>().ok()? / 1000) as u64, id, user, change })
        })
        .collect();
    v.sort_by(|a, b| b.id.len().cmp(&a.id.len()).then(b.id.cmp(&a.id)));
    v
}

/// The configuration text of a version.
pub fn read(state: &Path, id: &str) -> Option<String> {
    if !valid_id(id) {
        return None;
    }
    let stored = std::fs::read_to_string(dir(state).join(format!("{id}.toml"))).ok()?;
    Some(split(&stored).2.to_string())
}

/// The version before `id`, if any.
pub fn previous(state: &Path, id: &str) -> Option<Entry> {
    let v = list(state);
    let i = v.iter().position(|e| e.id == id)?;
    v.get(i + 1).cloned()
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Op {
    Same,
    Del,
    Add,
}

/// Line diff (longest common subsequence) from `a` to `b`.
pub fn diff<'a>(a: &'a str, b: &'a str) -> Vec<(Op, &'a str)> {
    let (x, y): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let (n, m) = (x.len(), y.len());
    if n * m > 4_000_000 {
        // Too large to compare line by line: show a full replacement.
        return x.iter().map(|l| (Op::Del, *l)).chain(y.iter().map(|l| (Op::Add, *l))).collect();
    }
    // lcs[i][j] = length of the LCS of x[i..] and y[j..]
    let mut lcs = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[at(i, j)] = if x[i] == y[j] { lcs[at(i + 1, j + 1)] + 1 } else { lcs[at(i + 1, j)].max(lcs[at(i, j + 1)]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, vec![]);
    while i < n || j < m {
        if i < n && j < m && x[i] == y[j] {
            out.push((Op::Same, x[i]));
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[at(i, j + 1)] >= lcs[at(i + 1, j)]) {
            out.push((Op::Add, y[j]));
            j += 1;
        } else {
            out.push((Op::Del, x[i]));
            i += 1;
        }
    }
    // Show removals before additions within a changed block.
    let mut k = 0;
    while k < out.len() {
        if out[k].0 == Op::Same {
            k += 1;
            continue;
        }
        let end = out[k..].iter().position(|e| e.0 == Op::Same).map(|p| k + p).unwrap_or(out.len());
        out[k..end].sort_by_key(|e| e.0 == Op::Add);
        k = end;
    }
    out
}

/// Hide secret values (password hashes, Dynamic DNS passwords, keys) in a config line.
pub fn mask(line: &str) -> String {
    if let Some((k, _)) = line.split_once('=') {
        let key = k.trim().to_ascii_lowercase();
        if ["password", "passphrase", "hash", "secret", "psk", "token", "private_key"].iter().any(|s| key.contains(s)) {
            return format!("{}= \"••••••\"", k);
        }
    }
    line.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_lists_and_prunes() {
        let st = std::env::temp_dir().join(format!("vsfw-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&st);
        std::fs::create_dir_all(&st).unwrap();
        record(&st, "a = 1\n", "admin", "POST /x\nevil").unwrap();
        record(&st, "a = 1\n", "admin", "same content: skipped").unwrap();
        record(&st, "a = 2\n", "", "console").unwrap();
        let v = list(&st);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].user.as_str(), v[0].change.as_str()), ("", "console"));
        assert_eq!(v[1].change, "POST /x evil");
        assert_eq!(read(&st, &v[0].id).unwrap(), "a = 2\n");
        assert_eq!(previous(&st, &v[0].id).unwrap().id, v[1].id);
        assert!(read(&st, "../config").is_none());
        for i in 0..KEEP + 3 {
            record(&st, &format!("a = {}\n", i + 10), "u", "c").unwrap();
        }
        assert_eq!(list(&st).len(), KEEP);
        let _ = std::fs::remove_dir_all(&st);
    }

    #[test]
    fn diffs_lines() {
        let d = diff("a\nb\nc\nd\n", "a\nx\nc\nd\ne\n");
        let s: Vec<String> = d.iter().map(|(o, l)| format!("{}{l}", match o { Op::Same => ' ', Op::Del => '-', Op::Add => '+' })).collect();
        assert_eq!(s, [" a", "-b", "+x", " c", " d", "+e"]);
        assert_eq!(mask("  bcrypt_hash = \"$2b$abc\""), "  bcrypt_hash = \"••••••\"");
        assert_eq!(mask("password=\"x\""), "password= \"••••••\"");
        assert_eq!(mask("hostname = \"fw\""), "hostname = \"fw\"");
    }
}
