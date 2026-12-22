//! Full backups (System > Backup): the configuration and the firewall's state in one
//! encrypted file, restored from the web interface or the console menu, made on a
//! schedule and copied to SFTP, SMB, WebDAV, S3-compatible storage or by email.
//!
//! File format (".vsfwbak"): "VSFWBK01", PBKDF2 iterations (u32, big endian), 16-byte
//! salt, 12-byte nonce, then a zstd-compressed tar archive sealed with AES-256-GCM
//! (key: PBKDF2-HMAC-SHA256 of the passphrase; the 40 header bytes are authenticated
//! data). The archive holds vsfw-backup.json (what and when) and the files below,
//! with their paths from /.

use crate::model::{BackupDest, Config};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DIR: &str = "/var/lib/vsfw/backups";
/// The firewall's SSH key for SFTP destinations (and their known host keys). Backed up.
pub const KEY_DIR: &str = "/var/lib/vsfw/backup-ssh";
pub const EXT: &str = ".vsfwbak";
pub const PREFIX: &str = "vsfw-backup-";
const MAGIC: &[u8; 8] = b"VSFWBK01";
const ITERATIONS: u32 = 600_000;
const HEADER: usize = 8 + 4 + 16 + 12;
const MANIFEST: &str = "vsfw-backup.json";
const STATUS: &str = "status.json";

/// What a backup holds, from /. Missing ones are left out; the SSH host keys are added.
pub const PATHS: &[(&str, &str)] = &[
    ("etc/vsfw/config.toml", "Configuration"),
    ("var/lib/vsfw/history", "Configuration history"),
    ("var/lib/vsfw/tls", "Web interface certificate and key"),
    ("var/lib/vsfw/acme", "ACME account and state"),
    ("var/lib/vsfw/ddns-state.json", "Dynamic DNS state"),
    ("var/lib/vsfw/traffic.json", "Traffic graph data"),
    ("var/lib/vsfw/usage.json", "Client usage data"),
    ("var/lib/vsfw/devices.json", "Device history"),
    ("var/lib/vsfw/devices-deleted.json", "Deleted devices"),
    ("var/lib/vsfw/upnp.leases", "UPnP mappings"),
    ("var/lib/vsfw/backup-ssh", "Backup SSH key"),
    ("var/lib/misc/vsfw-dnsmasq.leases", "DHCP leases"),
    ("var/lib/tailscale/tailscaled.state", "Tailscale identity"),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Manifest {
    pub format: u32,
    pub vsfw: String,
    pub hostname: String,
    pub created: u64,
    pub files: Vec<String>,
}

// ---------- encryption ----------

fn key_for(pass: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(iterations).unwrap_or(std::num::NonZeroU32::MIN), salt, pass.as_bytes(), &mut key);
    key
}

pub fn encrypt(plain: &[u8], pass: &str) -> Result<Vec<u8>> {
    encrypt_with(plain, pass, ITERATIONS)
}

fn encrypt_with(plain: &[u8], pass: &str, iterations: u32) -> Result<Vec<u8>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use ring::rand::SecureRandom;
    if pass.is_empty() {
        bail!("no passphrase");
    }
    let rng = ring::rand::SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| anyhow!("no random numbers"))?;
    rng.fill(&mut nonce).map_err(|_| anyhow!("no random numbers"))?;
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_for(pass, &salt, iterations)).map_err(|_| anyhow!("bad key"))?);
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header[..]), &mut buf).map_err(|_| anyhow!("encryption failed"))?;
    header.extend_from_slice(&buf);
    Ok(header)
}

pub fn decrypt(data: &[u8], pass: &str) -> Result<Vec<u8>> {
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    if data.len() < HEADER + 16 || &data[..8] != MAGIC {
        bail!("not a vsfw backup file");
    }
    let iterations = u32::from_be_bytes(data[8..12].try_into()?);
    if !(1_000..=10_000_000).contains(&iterations) {
        bail!("not a vsfw backup file (iterations {iterations})");
    }
    let (header, body) = data.split_at(HEADER);
    let nonce: [u8; 12] = header[28..40].try_into()?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_for(pass, &header[12..28], iterations)).map_err(|_| anyhow!("bad key"))?);
    let mut buf = body.to_vec();
    let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(header), &mut buf).map_err(|_| anyhow!("wrong passphrase, or the file is damaged"))?;
    Ok(plain.to_vec())
}

// ---------- archive ----------

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// "20261215-031500" (UTC), for file names.
pub fn stamp(t: u64) -> String {
    let (y, m, d) = civil((t / 86_400) as i64);
    let s = t % 86_400;
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s % 3600 / 60, s % 60)
}

fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn safe_host(h: &str) -> String {
    let s: String = h.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    if s.is_empty() { "vsfw".into() } else { s }
}

pub fn file_name(host: &str, t: u64) -> String {
    format!("{PREFIX}{}-{}{EXT}", safe_host(host), stamp(t))
}

/// The paths (from /) that exist now.
fn present(root: &Path) -> Vec<String> {
    let mut v: Vec<String> = PATHS.iter().map(|(p, _)| p.to_string()).filter(|p| root.join(p).exists()).collect();
    if let Ok(rd) = std::fs::read_dir(root.join("etc/ssh")) {
        let mut keys: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("ssh_host_")).map(|n| format!("etc/ssh/{n}")).collect();
        keys.sort();
        v.extend(keys);
    }
    v
}

fn tmpdir(what: &str) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("vsfw-{what}-{}-{}", std::process::id(), now()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    Ok(d)
}

/// The archive of this firewall, encrypted. Needs root (it reads private keys).
pub fn make(c: &Config, pass: &str) -> Result<(String, Vec<u8>)> {
    let t = now();
    let files = present(Path::new("/"));
    if !files.iter().any(|f| f == "etc/vsfw/config.toml") {
        bail!("/etc/vsfw/config.toml does not exist");
    }
    let m = Manifest { format: 1, vsfw: env!("VSFW_VERSION").into(), hostname: c.system.hostname.clone(), created: t, files: files.clone() };
    let tmp = tmpdir("backup")?;
    std::fs::write(tmp.join(MANIFEST), serde_json::to_string_pretty(&m)?)?;
    let out = Command::new("tar")
        .args(["--zstd", "-cf", "-", "-C"])
        .arg(&tmp)
        .arg(MANIFEST)
        .args(["-C", "/", "--"])
        .args(&files)
        .output()
        .context("running tar");
    let _ = std::fs::remove_dir_all(&tmp);
    let out = out?;
    if !out.status.success() {
        bail!("tar: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok((file_name(&c.system.hostname, t), encrypt(&out.stdout, pass)?))
}

/// The vsfw group's id (the web interface reads the backups).
fn vsfw_gid() -> Option<u32> {
    let g = std::fs::read_to_string("/etc/group").ok()?;
    g.lines().find(|l| l.starts_with("vsfw:"))?.split(':').nth(2)?.parse().ok()
}

fn ensure_dir() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let d = PathBuf::from(DIR);
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750))?;
    let _ = std::os::unix::fs::chown(&d, Some(0), vsfw_gid());
    Ok(d)
}

/// Make a backup in DIR and keep the newest `keep`. Returns its path.
pub fn create(c: &Config) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if c.backup.passphrase.is_empty() {
        bail!("no backup passphrase is set (System > Backup)");
    }
    let (name, data) = make(c, &c.backup.passphrase)?;
    let d = ensure_dir()?;
    let path = d.join(&name);
    let tmp = d.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, &data)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640))?;
    let _ = std::os::unix::fs::chown(&tmp, Some(0), vsfw_gid());
    std::fs::rename(&tmp, &path)?;
    prune_local(&d, c.backup.keep.max(1) as usize);
    Ok(path)
}

/// Backup file names, newest first.
pub fn list_names(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = names.into_iter().filter(|n| n.starts_with(PREFIX) && n.ends_with(EXT) && !n.contains('/')).collect();
    // The name ends in the time: sort by that, newest first.
    v.sort_by(|a, b| b[b.len() - EXT.len() - 15..].cmp(&a[a.len() - EXT.len() - 15..]).then(b.cmp(a)));
    v.dedup();
    v
}

/// (name, size, modified) of the local backups, newest first.
pub fn local() -> Vec<(String, u64, u64)> {
    let Ok(rd) = std::fs::read_dir(DIR) else { return vec![] };
    let entries: Vec<(String, u64, u64)> = rd
        .flatten()
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            let t = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
            Some((e.file_name().to_string_lossy().into_owned(), m.len(), t))
        })
        .collect();
    list_names(entries.iter().map(|e| e.0.clone())).into_iter().filter_map(|n| entries.iter().find(|e| e.0 == n).cloned()).collect()
}

fn prune_local(d: &Path, keep: usize) {
    let names: Vec<String> = std::fs::read_dir(d).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    for old in list_names(names).into_iter().skip(keep) {
        let _ = std::fs::remove_file(d.join(old));
    }
}

/// A local backup by name (only names of backups; no paths).
pub fn local_path(name: &str) -> Option<PathBuf> {
    (list_names([name.to_string()]).len() == 1).then(|| Path::new(DIR).join(name)).filter(|p| p.exists())
}

// ---------- restore ----------

/// Decrypt and unpack into a private temporary directory; the manifest and that directory.
pub fn unpack(data: &[u8], pass: &str) -> Result<(Manifest, PathBuf)> {
    let plain = decrypt(data, pass)?;
    let tmp = tmpdir("restore")?;
    let r = (|| -> Result<Manifest> {
        let mut child = Command::new("tar")
            .args(["--zstd", "-xpf", "-", "--no-overwrite-dir", "-C"])
            .arg(&tmp)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("running tar")?;
        child.stdin.take().context("tar stdin")?.write_all(&plain)?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!("the archive cannot be unpacked: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        let m: Manifest = serde_json::from_str(&std::fs::read_to_string(tmp.join(MANIFEST)).context("the archive has no vsfw-backup.json")?)?;
        if m.format != 1 {
            bail!("backup format {} is newer than this vsfw", m.format);
        }
        Ok(m)
    })();
    match r {
        Ok(m) => Ok((m, tmp)),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

fn unit_active(u: &str) -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", u]).status().is_ok_and(|s| s.success())
}

fn systemctl(args: &[&str]) {
    let _ = Command::new("systemctl").args(args).status();
}

/// Copy `from` (a file or directory in the unpacked archive) to `to`, replacing it.
fn put(from: &Path, to: &Path) -> Result<()> {
    if let Some(p) = to.parent() {
        std::fs::create_dir_all(p)?;
    }
    if to.is_dir() {
        std::fs::remove_dir_all(to)?;
    }
    let st = Command::new("cp").arg("-a").arg("--remove-destination").arg(from).arg(to).status()?;
    if !st.success() {
        bail!("copying {} failed", to.display());
    }
    Ok(())
}

/// Put a backup back: the configuration (saved, not applied) and the state files. The
/// services that hold that state are restarted. Returns what was done, line by line.
pub fn restore(data: &[u8], pass: &str, config_path: &Path, state_dir: &Path, who: &str) -> Result<Vec<String>> {
    let (m, tmp) = unpack(data, pass)?;
    let r = restore_from(&m, &tmp, config_path, state_dir, who);
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

fn restore_from(m: &Manifest, tmp: &Path, config_path: &Path, state_dir: &Path, who: &str) -> Result<Vec<String>> {
    let mut log = vec![format!("Backup of {} from {} UTC (vsfw {}).", m.hostname, stamp(m.created), m.vsfw)];
    let text = std::fs::read_to_string(tmp.join("etc/vsfw/config.toml")).context("the backup holds no configuration")?;
    let c = Config::parse(&text).context("the backup's configuration cannot be read")?;
    let errs = crate::model::validate(&c);
    if !errs.is_empty() {
        bail!("the backup's configuration has errors:\n{}", errs.join("\n"));
    }
    // History first: earlier versions are added, none replaced.
    let hist = tmp.join("var/lib/vsfw/history");
    if hist.is_dir() {
        let dest = state_dir.join("history");
        std::fs::create_dir_all(&dest)?;
        let mut n = 0;
        for e in std::fs::read_dir(&hist)?.flatten() {
            let to = dest.join(e.file_name());
            if !to.exists() {
                put(&e.path(), &to)?;
                n += 1;
            }
        }
        log.push(format!("Configuration history: {n} earlier version(s) added."));
    }
    c.save(config_path)?;
    crate::history::record(state_dir, &c.to_toml().unwrap_or_default(), who, "restore a backup")?;
    log.push("Configuration restored (saved; apply it to use it).".into());

    for (p, what) in PATHS {
        let from = tmp.join(p);
        if *p == "etc/vsfw/config.toml" || *p == "var/lib/vsfw/history" || !from.exists() {
            continue;
        }
        let to = Path::new("/").join(p);
        match *p {
            "var/lib/misc/vsfw-dnsmasq.leases" => {
                // dnsmasq keeps its leases in memory and writes them back: stopped meanwhile.
                let was = unit_active("vsfw-dnsmasq.service");
                if was {
                    systemctl(&["stop", "vsfw-dnsmasq.service"]);
                }
                put(&from, &to)?;
                if was {
                    systemctl(&["start", "vsfw-dnsmasq.service"]);
                }
            }
            "var/lib/tailscale/tailscaled.state" => {
                let was = unit_active("tailscaled.service");
                if was {
                    systemctl(&["stop", "tailscaled.service"]);
                }
                put(&from, &to)?;
                if was {
                    systemctl(&["start", "tailscaled.service"]);
                }
            }
            _ => put(&from, &to)?,
        }
        log.push(format!("{what} restored."));
    }
    let keys: Vec<PathBuf> = std::fs::read_dir(tmp.join("etc/ssh")).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("ssh_host_"))).collect()).unwrap_or_default();
    if !keys.is_empty() {
        for k in &keys {
            put(k, &Path::new("/etc/ssh").join(k.file_name().unwrap_or_default()))?;
        }
        systemctl(&["try-reload-or-restart", "ssh.service"]);
        log.push("SSH host keys restored.".into());
    }
    log.push("Interfaces: if this hardware names its network ports differently, assign them again (console menu, option 1) before applying.".into());
    Ok(log)
}

// ---------- automatic backups and destinations ----------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub time: u64,
    pub file: String,
    pub error: String,
    /// (destination, "" when copied, else the error)
    pub copies: Vec<(String, String)>,
}

pub fn status() -> Status {
    std::fs::read_to_string(Path::new(DIR).join(STATUS)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_status(s: &Status) {
    if let Ok(d) = ensure_dir() {
        let _ = std::fs::write(d.join(STATUS), serde_json::to_string(s).unwrap_or_default());
    }
}

/// The vsfw-backup service: make a backup, copy it to every enabled destination.
pub fn run(config_path: &Path, only: Option<&str>) -> Result<()> {
    let c = Config::load(config_path)?;
    let mut st = Status { time: now(), ..Status::default() };
    let path = match create(&c) {
        Ok(p) => p,
        Err(e) => {
            st.error = format!("{e:#}");
            save_status(&st);
            println!("Backup failed: {e:#}");
            return Err(e);
        }
    };
    st.file = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    println!("Backup made: {}", path.display());
    let mut failed = 0;
    for d in c.backup.destinations.iter().filter(|d| d.enabled && only.is_none_or(|o| o == d.name)) {
        match copy_to(&c, d, &path) {
            Ok(note) => {
                println!("{}: copied{note}", d.name);
                st.copies.push((d.name.clone(), String::new()));
            }
            Err(e) => {
                failed += 1;
                println!("{}: copy failed: {e:#}", d.name);
                st.copies.push((d.name.clone(), format!("{e:#}")));
            }
        }
    }
    save_status(&st);
    if failed > 0 {
        bail!("{failed} destination(s) failed");
    }
    Ok(())
}

/// Copy a backup to a destination and delete the ones beyond its `keep` there.
pub fn copy_to(c: &Config, d: &BackupDest, file: &Path) -> Result<String> {
    let name = file.file_name().and_then(|n| n.to_str()).context("no file name")?;
    let data = std::fs::read(file)?;
    put_remote(c, d, name, &data)?;
    if d.keep == 0 || d.kind == "email" {
        return Ok(String::new());
    }
    let names = list_remote(d)?;
    let old: Vec<String> = list_names(names).into_iter().filter(|n| n.contains(&format!("{PREFIX}{}-", safe_host(&c.system.hostname)))).skip(d.keep as usize).collect();
    for n in &old {
        delete_remote(d, n)?;
    }
    Ok(if old.is_empty() { String::new() } else { format!(" ({} older removed)", old.len()) })
}

/// Check a destination: store a small file there, list the folder, delete the file.
pub fn test(c: &Config, d: &BackupDest) -> Result<String> {
    let name = format!("{PREFIX}test-{}.txt", stamp(now()));
    let body = format!("vsfw backup test from {}. This file can be deleted.\n", c.system.hostname);
    put_remote(c, d, &name, body.as_bytes())?;
    if d.kind == "email" {
        return Ok("Test message sent.".into());
    }
    let names = match list_remote(d) {
        Ok(n) => n,
        Err(e) => {
            let _ = delete_remote(d, &name);
            return Err(e.context("the test file was stored, but listing the folder failed"));
        }
    };
    if !names.iter().any(|n| n == &name) {
        bail!("the test file was stored but is not listed in the folder");
    }
    delete_remote(d, &name)?;
    Ok(format!("Stored, listed and deleted {name}."))
}

fn put_remote(c: &Config, d: &BackupDest, name: &str, data: &[u8]) -> Result<()> {
    match d.kind.as_str() {
        "sftp" => sftp(d, &format!("put {} {}", q(&local_tmp(name, data)?.display().to_string()), q(&remote(d, name)))).map(drop),
        "smb" => smb(d, &format!("put {} {}", sq(&local_tmp(name, data)?.display().to_string()), sq(&smb_path(d, name)))).map(drop),
        "webdav" => webdav(d, "PUT", name, data).map(drop),
        "s3" => s3(d, "PUT", Some(name), data).map(drop),
        "email" => crate::notify::send_file(
            &c.notifications.email,
            &d.to,
            &c.system.hostname,
            &format!("vsfw backup: {}", c.system.hostname),
            &format!("Backup of {} attached ({name}, {} bytes).\nIt is encrypted with the backup passphrase. Restore it under System > Backup or from the console menu.\n", c.system.hostname, data.len()),
            name,
            data,
        ),
        k => bail!("unknown destination kind '{k}'"),
    }
}

fn list_remote(d: &BackupDest) -> Result<Vec<String>> {
    match d.kind.as_str() {
        "sftp" => Ok(sftp(d, &format!("ls -1 {}", q(if d.path.is_empty() { "." } else { &d.path })))?.lines().filter(|l| !l.starts_with("sftp>")).map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string()).collect()),
        "smb" => Ok(smb(d, &format!("ls {}", sq(&smb_path(d, "*"))))?.lines().filter_map(|l| l.trim_start().split("  ").next().map(|n| n.trim().to_string())).filter(|n| n.starts_with(PREFIX)).collect()),
        "webdav" => {
            let xml = webdav(d, "PROPFIND", "", &[])?;
            Ok(dav_names(&xml))
        }
        "s3" => Ok(s3_keys(&s3(d, "LIST", None, &[])?).into_iter().map(|k| k.rsplit('/').next().unwrap_or("").to_string()).collect()),
        _ => Ok(vec![]),
    }
}

fn delete_remote(d: &BackupDest, name: &str) -> Result<()> {
    match d.kind.as_str() {
        "sftp" => sftp(d, &format!("rm {}", q(&remote(d, name)))).map(drop),
        "smb" => smb(d, &format!("del {}", sq(&smb_path(d, name)))).map(drop),
        "webdav" => webdav(d, "DELETE", name, &[]).map(drop),
        "s3" => s3(d, "DELETE", Some(name), &[]).map(drop),
        _ => Ok(()),
    }
}

fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// smbclient argument: quoted; names and folders hold no quotes (validate_backup_dest).
fn sq(s: &str) -> String {
    format!("\"{s}\"")
}

/// A file in the destination's folder, as smbclient takes it ("/" works as the separator).
fn smb_path(d: &BackupDest, name: &str) -> String {
    let dir = d.path.replace('\\', "/");
    let dir = dir.trim_matches('/');
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

fn remote(d: &BackupDest, name: &str) -> String {
    if d.path.is_empty() { name.to_string() } else { format!("{}/{name}", d.path.trim_end_matches('/')) }
}

/// A file for sftp/smbclient to send: the backup is already a file, a test is not.
fn local_tmp(name: &str, data: &[u8]) -> Result<PathBuf> {
    let p = Path::new(DIR).join(name);
    if p.exists() && std::fs::read(&p).is_ok_and(|x| x == data) {
        return Ok(p);
    }
    let t = std::env::temp_dir().join(format!("vsfw-upload-{}-{name}", std::process::id()));
    crate::write_file(&t, "", 0o600)?;
    std::fs::write(&t, data)?;
    Ok(t)
}

// --- SFTP

/// The firewall's key for SFTP destinations: made on first use. Its public half.
pub fn ssh_public_key() -> Result<String> {
    let key = Path::new(KEY_DIR).join("id_ed25519");
    if !key.exists() {
        std::fs::create_dir_all(KEY_DIR)?;
        let host = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
        let st = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", &format!("vsfw-backup@{host}"), "-f"]).arg(&key).status()?;
        if !st.success() {
            bail!("ssh-keygen failed");
        }
    }
    Ok(std::fs::read_to_string(key.with_extension("pub"))?.trim().to_string())
}

fn sftp(d: &BackupDest, cmds: &str) -> Result<String> {
    ssh_public_key()?;
    let key = Path::new(KEY_DIR).join("id_ed25519");
    let mut cmd = Command::new("sftp");
    cmd.arg("-b").arg("-").arg("-P").arg(if d.port == 0 { "22".to_string() } else { d.port.to_string() });
    for o in ["StrictHostKeyChecking=accept-new", "ConnectTimeout=20", "IdentitiesOnly=yes", "NumberOfPasswordPrompts=1", "ServerAliveInterval=15"] {
        cmd.arg("-o").arg(o);
    }
    cmd.arg("-o").arg(format!("UserKnownHostsFile={KEY_DIR}/known_hosts"));
    cmd.arg("-o").arg(format!("IdentityFile={}", key.display()));
    let askpass = Path::new("/run/vsfw-backup-askpass");
    if d.password.is_empty() {
        cmd.arg("-o").arg("BatchMode=yes");
    } else {
        // OpenSSH asks this program for the password (no terminal here).
        crate::write_file(askpass, "#!/bin/sh\nprintf '%s\\n' \"$VSFW_BACKUP_PASSWORD\"\n", 0o700)?;
        cmd.env("SSH_ASKPASS", askpass).env("SSH_ASKPASS_REQUIRE", "force").env("VSFW_BACKUP_PASSWORD", &d.password).env("DISPLAY", ":0");
        cmd.arg("-o").arg("PreferredAuthentications=publickey,password,keyboard-interactive");
    }
    cmd.arg(format!("{}@{}", d.username, d.host));
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().context("running sftp")?;
    child.stdin.take().context("sftp stdin")?.write_all(format!("{cmds}\n").as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let line = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("sftp failed");
        bail!("{}", line.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The fingerprints of the SFTP servers' host keys the firewall has seen.
pub fn known_hosts() -> String {
    Command::new("ssh-keygen").args(["-l", "-f", &format!("{KEY_DIR}/known_hosts")]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

// --- SMB

pub const SMBCLIENT: &str = "/usr/bin/smbclient";

fn smb(d: &BackupDest, cmds: &str) -> Result<String> {
    if !Path::new(SMBCLIENT).exists() {
        bail!("smbclient is not installed (System > Backup > Destinations: Install SMB support)");
    }
    // The credentials go in a root-only file, not the command line.
    let auth = std::env::temp_dir().join(format!("vsfw-smb-{}", std::process::id()));
    let mut a = format!("username = {}\npassword = {}\n", d.username, d.password);
    if !d.domain.is_empty() {
        a.push_str(&format!("domain = {}\n", d.domain));
    }
    crate::write_file(&auth, &a, 0o600)?;
    // Full paths in every command, no "cd": smbclient goes on after a failed cd, so a missing
    // folder would put the files at the top of the share.
    let all = cmds;
    let out = Command::new(SMBCLIENT)
        .arg(format!("//{}/{}", d.host, d.share))
        .arg("-A")
        .arg(&auth)
        .args(["-p", &if d.port == 0 { "445".to_string() } else { d.port.to_string() }])
        .args(["-t", "60", "-c", &all])
        .output();
    let _ = std::fs::remove_file(&auth);
    let out = out.context("running smbclient")?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    // smbclient reports some failures only in its output, and exits 0 after them. A listing's
    // file lines are indented, so a file name cannot pass for an error.
    let err = |l: &&str| l.contains("NT_STATUS_") && !l.starts_with(' ') && !l.contains("NT_STATUS_NO_SUCH_FILE listing");
    if !out.status.success() || text.lines().any(|l| err(&l)) {
        let line = text.lines().find(err).or_else(|| text.lines().rev().find(|l| !l.trim().is_empty())).unwrap_or("smbclient failed");
        bail!("{}", line.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Install smbclient from Debian (for SMB destinations).
pub fn install_smb() -> Result<()> {
    // Current package lists (an old list may not hold the package, or name an old version).
    let _ = Command::new("apt-get").args(["update", "-q"]).status();
    let st = Command::new("apt-get").args(["install", "-y", "-q", "--no-install-recommends", "smbclient"]).env("DEBIAN_FRONTEND", "noninteractive").status()?;
    let _ = Command::new("apt-get").arg("clean").status();
    if !st.success() {
        bail!("apt-get install smbclient failed");
    }
    Ok(())
}

// --- HTTP: WebDAV and S3

fn agent() -> ureq::Agent {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(300)))
        .http_status_as_error(false)
        // WebDAV's PROPFIND.
        .allow_non_standard_methods(true)
        .user_agent(concat!("vsfw/", env!("VSFW_VERSION")))
        .build()
        .into()
}

fn send(req: ureq::http::Request<Vec<u8>>) -> Result<(u16, String)> {
    let what = format!("{} {}", req.method(), req.uri());
    let mut r = agent().run(req).with_context(|| what.clone())?;
    let code = r.status().as_u16();
    let body = r.body_mut().read_to_string().unwrap_or_default();
    Ok((code, body))
}

/// Percent-encoding of a path segment or query value (RFC 3986 unreserved kept).
fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn dec(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn basic(user: &str, pass: &str) -> String {
    use base64::Engine;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

fn webdav(d: &BackupDest, method: &str, name: &str, data: &[u8]) -> Result<String> {
    let base = if d.url.ends_with('/') { d.url.clone() } else { format!("{}/", d.url) };
    let url = format!("{base}{}", enc(name));
    let mut b = ureq::http::Request::builder().method(method).uri(&url);
    if !d.username.is_empty() {
        b = b.header("Authorization", basic(&d.username, &d.password));
    }
    let body = if method == "PROPFIND" {
        b = b.header("Depth", "1").header("Content-Type", "application/xml");
        br#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#.to_vec()
    } else {
        data.to_vec()
    };
    let (code, text) = send(b.body(body)?)?;
    if !(200..300).contains(&code) {
        bail!("{method} {url}: HTTP {code}");
    }
    Ok(text)
}

/// File names in a WebDAV PROPFIND reply.
fn dav_names(xml: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(xml) else { return vec![] };
    doc.descendants()
        .filter(|n| n.tag_name().name() == "href" && n.tag_name().namespace() == Some("DAV:"))
        .filter_map(|n| n.text())
        .map(|h| dec(h.trim_end_matches('/').rsplit('/').next().unwrap_or("")))
        .filter(|n| !n.is_empty())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(b: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
}

fn hmac(key: &[u8], msg: &str) -> Vec<u8> {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), msg.as_bytes()).as_ref().to_vec()
}

/// AWS Signature Version 4: the Authorization header. `headers`: lowercase names with
/// their values, sorted by name; all of them are signed.
#[allow(clippy::too_many_arguments)]
pub fn sigv4(method: &str, uri: &str, query: &str, headers: &[(&str, &str)], payload_hash: &str, amz_date: &str, region: &str, service: &str, access: &str, secret: &str) -> String {
    let canon_headers: String = headers.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
    let signed: Vec<&str> = headers.iter().map(|(k, _)| *k).collect();
    let signed = signed.join(";");
    let creq = format!("{method}\n{uri}\n{query}\n{canon_headers}\n{signed}\n{payload_hash}");
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256(creq.as_bytes()));
    let mut k = hmac(format!("AWS4{secret}").as_bytes(), date);
    for part in [region, service, "aws4_request"] {
        k = hmac(&k, part);
    }
    let sig = hex(&hmac(&k, &sts));
    format!("AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={sig}")
}

fn amz_date(t: u64) -> String {
    let (y, m, d) = civil((t / 86_400) as i64);
    let s = t % 86_400;
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// One S3 request (path-style URLs). method LIST lists the backups under the prefix.
fn s3(d: &BackupDest, method: &str, name: Option<&str>, data: &[u8]) -> Result<String> {
    let endpoint = d.endpoint.trim_end_matches('/');
    let host = endpoint.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("").to_string();
    let prefix = d.path.trim_matches('/');
    let mut uri = format!("/{}", enc(&d.bucket));
    let mut query = String::new();
    let http_method = if method == "LIST" { "GET" } else { method };
    if let Some(n) = name {
        for seg in prefix.split('/').filter(|s| !s.is_empty()).chain(std::iter::once(n)) {
            uri.push('/');
            uri.push_str(&enc(seg));
        }
    } else {
        let p = if prefix.is_empty() { PREFIX.to_string() } else { format!("{prefix}/{PREFIX}") };
        query = format!("list-type=2&prefix={}", enc(&p));
    }
    let ph = sha256(data);
    let date = amz_date(now());
    let headers = [("host", host.as_str()), ("x-amz-content-sha256", ph.as_str()), ("x-amz-date", date.as_str())];
    let auth = sigv4(http_method, &uri, &query, &headers, &ph, &date, &d.region, "s3", &d.access_key, &d.secret_key);
    let url = format!("{endpoint}{uri}{}{query}", if query.is_empty() { "" } else { "?" });
    let req = ureq::http::Request::builder()
        .method(http_method)
        .uri(&url)
        .header("x-amz-content-sha256", &ph)
        .header("x-amz-date", &date)
        .header("Authorization", auth)
        .body(data.to_vec())?;
    let (code, text) = send(req)?;
    if !(200..300).contains(&code) {
        let msg = roxmltree::Document::parse(&text).ok().and_then(|doc| doc.descendants().find(|n| n.tag_name().name() == "Message").and_then(|n| n.text().map(String::from))).unwrap_or_default();
        bail!("{http_method} {uri}: HTTP {code} {msg}");
    }
    Ok(text)
}

fn s3_keys(xml: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(xml) else { return vec![] };
    doc.descendants().filter(|n| n.tag_name().name() == "Key").filter_map(|n| n.text().map(String::from)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_round_trip() {
        let data = b"some archive bytes".repeat(100);
        let e = encrypt_with(&data, "correct horse battery", 1_000).unwrap();
        assert_eq!(&e[..8], MAGIC);
        assert_eq!(decrypt(&e, "correct horse battery").unwrap(), data);
        assert!(decrypt(&e, "wrong").unwrap_err().to_string().contains("wrong passphrase"));
        let mut bad = e.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert!(decrypt(&bad, "correct horse battery").is_err(), "a changed byte is found");
        let mut hdr = e.clone();
        hdr[20] ^= 1;
        assert!(decrypt(&hdr, "correct horse battery").is_err(), "the header is authenticated");
        assert!(decrypt(b"something else entirely, long enough to read a header from", "x").unwrap_err().to_string().contains("not a vsfw backup"));
        assert!(encrypt(b"x", "").is_err());
    }

    #[test]
    fn names_and_order() {
        assert_eq!(stamp(0), "19700101-000000");
        assert_eq!(stamp(1_797_291_300), "20261214-233500");
        assert_eq!(file_name("fw.example", 0), "vsfw-backup-fw_example-19700101-000000.vsfwbak");
        let l = list_names([
            "vsfw-backup-a-20261201-000000.vsfwbak".to_string(),
            "notes.txt".into(),
            "vsfw-backup-b-20261215-010000.vsfwbak".into(),
            "vsfw-backup-a-20261214-000000.vsfwbak".into(),
        ]);
        assert_eq!(l, vec!["vsfw-backup-b-20261215-010000.vsfwbak", "vsfw-backup-a-20261214-000000.vsfwbak", "vsfw-backup-a-20261201-000000.vsfwbak"]);
        assert!(local_path("../etc/passwd").is_none() && local_path("x/vsfw-backup-a-20261201-000000.vsfwbak").is_none());
    }

    /// The example in AWS's Signature Version 4 documentation (IAM ListUsers).
    #[test]
    fn smb_paths() {
        let mut d = BackupDest { kind: "smb".into(), ..Default::default() };
        assert_eq!(smb_path(&d, "a.vsfwbak"), "a.vsfwbak");
        d.path = "\\backups\\fw\\".into();
        assert_eq!(smb_path(&d, "a.vsfwbak"), "backups/fw/a.vsfwbak");
        d.path = "/backups/".into();
        assert_eq!(smb_path(&d, "*"), "backups/*");
    }

    #[test]
    fn sigv4_documented_example() {
        let auth = sigv4(
            "GET",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &[("content-type", "application/x-www-form-urlencoded; charset=utf-8"), ("host", "iam.amazonaws.com"), ("x-amz-date", "20150830T123600Z")],
            &sha256(b""),
            "20150830T123600Z",
            "us-east-1",
            "iam",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        );
        assert!(auth.ends_with("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"), "{auth}");
        assert!(auth.contains("Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date,"));
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
    }

    #[test]
    fn listings() {
        let dav = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">
            <d:response><d:href>/remote.php/dav/files/u/backups/</d:href></d:response>
            <d:response><d:href>/remote.php/dav/files/u/backups/vsfw-backup-fw-20261215-031500.vsfwbak</d:href></d:response>
            <d:response><d:href>/remote.php/dav/files/u/backups/my%20notes.txt</d:href></d:response></d:multistatus>"#;
        assert_eq!(dav_names(dav), vec!["backups", "vsfw-backup-fw-20261215-031500.vsfwbak", "my notes.txt"]);
        let s3x = r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>fw/vsfw-backup-fw-20261215-031500.vsfwbak</Key></Contents></ListBucketResult>"#;
        assert_eq!(s3_keys(s3x), vec!["fw/vsfw-backup-fw-20261215-031500.vsfwbak"]);
        assert_eq!(enc("a b/ü"), "a%20b%2F%C3%BC");
        assert_eq!(dec("a%20b%2F%C3%BC"), "a b/ü");
        assert_eq!(q(r#"a "b"\c"#), r#""a \"b\"\\c""#);
    }
}
