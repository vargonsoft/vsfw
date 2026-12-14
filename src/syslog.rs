//! Remote syslog (`vsfw syslog-forward`, run as vsfw-syslog.service): follows
//! the system journal and sends the chosen logs to remote syslog servers, as
//! RFC 3164 (BSD) or RFC 5424 messages over UDP, TCP or TLS (RFC 5425).
//!
//! The logs are chosen by the categories of Status > Logs (crate::logs::SOURCES);
//! "system" sends everything. The journal position is saved, so a restart
//! continues where it stopped (unless that was more than 10 minutes ago).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const POLICY: &str = "/etc/vsfw/generated/syslog.json";
const CURSOR: &str = "/var/lib/vsfw/syslog.cursor";
/// A saved position older than this is not used (no flood of old entries).
const CURSOR_MAX_AGE: u64 = 600;
const MAX_MSG: usize = 8000;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Policy {
    pub hostname: String,
    /// host, host:port, [IPv6]:port or an IPv6 address; port 514 when not given.
    pub servers: Vec<String>,
    /// "udp", "tcp" or "tls".
    pub protocol: String,
    /// "rfc3164" or "rfc5424".
    pub format: String,
    /// Log source ids (crate::logs::SOURCES).
    pub sources: Vec<String>,
    /// Device whose address entries are sent from; "" = chosen by the routing table.
    pub source_dev: String,
    /// TLS: a PEM file with the CA of the servers; "" = the system's CAs.
    pub ca_file: String,
}

/// The port when a server gives none: 6514 for TLS (RFC 5425), else 514.
pub fn default_port(protocol: &str) -> u16 {
    if protocol == "tls" { 6514 } else { 514 }
}

/// Split a server into host and port (514 when not given).
#[cfg(test)]
fn host_port(s: &str) -> Option<(String, u16)> {
    host_port_or(s, 514)
}

/// Split a server into host and port.
pub fn host_port_or(s: &str, default: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        let port = match p.strip_prefix(':') {
            Some(p) => p.parse().ok().filter(|p| *p > 0)?,
            None if p.is_empty() => default,
            None => return None,
        };
        return h.parse::<std::net::Ipv6Addr>().ok().map(|_| (h.to_string(), port));
    }
    if s.matches(':').count() > 1 {
        return s.parse::<std::net::Ipv6Addr>().ok().map(|_| (s.to_string(), default));
    }
    let (h, port) = match s.split_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p > 0)?),
        None => (s, default),
    };
    if h.is_empty() || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return None;
    }
    Some((h.to_string(), port))
}

/// The fields of a journal entry that choosing and formatting need.
#[derive(Debug, Default)]
pub struct Entry {
    pub unit: String,
    pub unit_about: String,
    pub kernel: bool,
    pub message: String,
    pub ident: String,
    pub pid: String,
    pub priority: u8,
    pub facility: u8,
    pub micros: u64,
    pub cursor: String,
}

fn field(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        // Journal fields that are not valid UTF-8 come as byte arrays.
        Some(Value::Array(a)) => String::from_utf8_lossy(&a.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect::<Vec<_>>()).to_string(),
        _ => String::new(),
    }
}

fn entry(v: &Value) -> Entry {
    let kernel = field(v, "_TRANSPORT") == "kernel";
    Entry {
        unit: field(v, "_SYSTEMD_UNIT"),
        unit_about: field(v, "UNIT"),
        kernel,
        message: field(v, "MESSAGE"),
        ident: [field(v, "SYSLOG_IDENTIFIER"), field(v, "_COMM")].into_iter().find(|s| !s.is_empty()).unwrap_or_else(|| if kernel { "kernel".into() } else { "-".into() }),
        pid: [field(v, "_PID"), field(v, "SYSLOG_PID")].into_iter().find(|s| !s.is_empty()).unwrap_or_default(),
        priority: field(v, "PRIORITY").parse().unwrap_or(6).min(7),
        facility: field(v, "SYSLOG_FACILITY").parse().unwrap_or(if kernel { 0 } else { 1 }).min(23),
        micros: field(v, "__REALTIME_TIMESTAMP").parse().unwrap_or(0),
        cursor: field(v, "__CURSOR"),
    }
}

/// "vsfw <kind>[ <n>]: " at the start: an entry of a vsfw firewall rule.
fn firewall_prefix(m: &str) -> bool {
    let Some(rest) = m.strip_prefix("vsfw ") else { return false };
    let kind = rest.bytes().take_while(u8::is_ascii_lowercase).count();
    if kind == 0 {
        return false;
    }
    let mut rest = &rest[kind..];
    if let Some(r) = rest.strip_prefix(' ') {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return false;
        }
        rest = &r[n..];
    }
    rest.starts_with(": ")
}

/// Whether an entry belongs to a log source (the selections of crate::logs::SOURCES).
fn matches(source: &str, e: &Entry) -> bool {
    let unit_is = |names: &[&str]| names.iter().any(|n| e.unit == format!("{n}.service"));
    match source {
        "firewall" => e.kernel && firewall_prefix(&e.message),
        "dhcp" => unit_is(&["vsfw-dnsmasq"]),
        "ddns" => unit_is(&["vsfw-ddns"]),
        "upnp" => unit_is(&["vsfw-miniupnpd"]),
        "network" => unit_is(&["systemd-networkd", "vsfw-gwmon", "vsfw-dnswatch"]),
        "services" => [&e.unit, &e.unit_about].iter().any(|u| u.starts_with("vsfw") || *u == "nftables.service" || *u == "systemd-networkd.service"),
        "auth" => ["Accepted ", "Failed password ", "Failed publickey ", "Failed none ", "Invalid user ", "vsfw-auth: "].iter().any(|p| e.message.starts_with(p)),
        "system" => true,
        _ => false,
    }
}

#[repr(C)]
struct Tm {
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year: i32,
    wday: i32,
    yday: i32,
    isdst: i32,
    gmtoff: i64,
    zone: *const std::ffi::c_char,
}

unsafe extern "C" {
    fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
}

/// Local time: (year, month 1-12, day, hour, minute, second, UTC offset in seconds).
fn local(secs: i64) -> (i32, i32, i32, i32, i32, i32, i64) {
    let mut tm = Tm { sec: 0, min: 0, hour: 0, mday: 1, mon: 0, year: 70, wday: 0, yday: 0, isdst: 0, gmtoff: 0, zone: std::ptr::null() };
    // SAFETY: both pointers are valid for the call; localtime_r is thread-safe.
    unsafe { localtime_r(&secs, &mut tm) };
    (tm.year + 1900, tm.mon + 1, tm.mday, tm.hour, tm.min, tm.sec, tm.gmtoff)
}

/// Local weekday (1 = Monday ... 7 = Sunday) and minute of the day, now.
pub fn local_week_minute() -> (u8, u32) {
    let secs = now() as i64;
    let mut tm = Tm { sec: 0, min: 0, hour: 0, mday: 1, mon: 0, year: 70, wday: 0, yday: 0, isdst: 0, gmtoff: 0, zone: std::ptr::null() };
    // SAFETY: both pointers are valid for the call; localtime_r is thread-safe.
    unsafe { localtime_r(&secs, &mut tm) };
    let wd = if tm.wday == 0 { 7 } else { tm.wday as u8 };
    (wd, (tm.hour * 60 + tm.min) as u32)
}

/// A syslog message without framing. Line breaks in the text become spaces.
fn format_msg(p: &Policy, e: &Entry, now: (i32, i32, i32, i32, i32, i32, i64)) -> String {
    let pri = u32::from(e.facility) * 8 + u32::from(e.priority);
    let (y, mo, d, h, mi, s, off) = now;
    let text: String = e.message.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect();
    // RFC 5424 names are printable ASCII without spaces.
    let clean = |s: &str, max: usize| -> String {
        let v: String = s.chars().filter(|c| c.is_ascii_graphic()).take(max).collect();
        if v.is_empty() { "-".into() } else { v }
    };
    let host = clean(&p.hostname, 255);
    let mut out = if p.format == "rfc5424" {
        let us = e.micros % 1_000_000;
        let sign = if off < 0 { '-' } else { '+' };
        let off = off.abs();
        format!(
            "<{pri}>1 {y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{us:06}{sign}{:02}:{:02} {host} {} {} - - {text}",
            off / 3600,
            off % 3600 / 60,
            clean(&e.ident, 48),
            clean(&e.pid, 128)
        )
    } else {
        const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        let tag = clean(&e.ident, 32);
        let pid = if e.pid.is_empty() { String::new() } else { format!("[{}]", e.pid) };
        format!("<{pri}>{} {d:>2} {h:02}:{mi:02}:{s:02} {host} {tag}{pid}: {text}", MON[(mo - 1).clamp(0, 11) as usize])
    };
    if out.len() > MAX_MSG {
        let mut cut = MAX_MSG;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// One remote server and its connection.
struct Dest {
    name: String,
    host: String,
    port: u16,
    /// "udp", "tcp" or "tls"
    proto: String,
    source_dev: String,
    ca_file: String,
    udp: Option<(UdpSocket, SocketAddr)>,
    stream: Option<Box<dyn Write>>,
    retry_at: Instant,
    failing: bool,
}

impl Dest {
    fn connect(&mut self) -> Result<()> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let addr = (self.host.as_str(), self.port).to_socket_addrs()?.next().context("no address")?;
        let from = match self.source_dev.as_str() {
            "" if addr.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dev => crate::ddns::source_for(dev, &addr)?,
        };
        if self.proto == "udp" {
            self.udp = Some((UdpSocket::bind(SocketAddr::new(from, 0))?, addr));
            return Ok(());
        }
        let s = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, None)?;
        s.bind(&SocketAddr::new(from, 0).into())?;
        s.connect_timeout(&addr.into(), Duration::from_secs(5))?;
        let s: TcpStream = s.into();
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        if self.proto == "tls" {
            let name = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|e| anyhow::anyhow!("{}: {e}", self.host))?;
            let mut conn = rustls::ClientConnection::new(crate::notify::tls_config(&self.ca_file)?, name)?;
            let mut s = s;
            // Finish the handshake now, so a certificate problem shows here.
            while conn.is_handshaking() {
                conn.complete_io(&mut s)?;
            }
            self.stream = Some(Box::new(rustls::StreamOwned::new(conn, s)));
        } else {
            self.stream = Some(Box::new(s));
        }
        Ok(())
    }

    fn send(&mut self, msg: &str) {
        if self.udp.is_none() && self.stream.is_none() {
            if Instant::now() < self.retry_at {
                return;
            }
            if let Err(e) = self.connect() {
                self.fail(&format!("{e:#}"));
                return;
            }
        }
        let r = if let Some((sock, addr)) = &self.udp {
            sock.send_to(msg.as_bytes(), *addr).map(|_| ())
        } else if let Some(s) = &mut self.stream {
            // RFC 6587 / RFC 5425 octet counting: the length, a space, the message.
            s.write_all(format!("{} {msg}", msg.len()).as_bytes()).and_then(|()| s.flush())
        } else {
            Ok(())
        };
        match r {
            Ok(()) if self.failing => {
                self.failing = false;
                eprintln!("{}: sending again.", self.name);
            }
            Ok(()) => {}
            Err(e) => {
                self.udp = None;
                self.stream = None;
                self.fail(&e.to_string());
            }
        }
    }

    /// Entries are dropped until the next try, 30 seconds later. Each failure is logged once.
    fn fail(&mut self, why: &str) {
        if !self.failing {
            eprintln!("{}: {why}; entries are dropped until the server can be reached.", self.name);
        }
        self.failing = true;
        self.retry_at = Instant::now() + Duration::from_secs(30);
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The saved journal position, if recent: "<unix time> <cursor>".
fn saved_cursor(path: &str) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let (t, c) = s.trim().split_once(' ')?;
    (now().saturating_sub(t.parse().ok()?) <= CURSOR_MAX_AGE && !c.is_empty()).then(|| c.to_string())
}

pub fn run(policy: &std::path::Path) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?)?;
    let mut dests: Vec<Dest> = p
        .servers
        .iter()
        .filter_map(|s| {
            let (host, port) = host_port_or(s, default_port(&p.protocol))?;
            Some(Dest {
                name: s.clone(),
                host,
                port,
                proto: p.protocol.clone(),
                source_dev: p.source_dev.clone(),
                ca_file: p.ca_file.clone(),
                udp: None,
                stream: None,
                retry_at: Instant::now(),
                failing: false,
            })
        })
        .collect();
    anyhow::ensure!(!dests.is_empty(), "no remote servers");
    eprintln!(
        "Sending {} to {} over {}{} ({}).",
        p.sources.join(", "),
        p.servers.join(", "),
        p.protocol.to_uppercase(),
        if p.source_dev.is_empty() { String::new() } else { format!(" from {}", p.source_dev) },
        if p.format == "rfc5424" { "RFC 5424" } else { "RFC 3164" }
    );
    follow(CURSOR, |e| {
        if p.sources.iter().any(|s| matches(s, e)) {
            let msg = format_msg(&p, e, local((e.micros / 1_000_000) as i64));
            for d in &mut dests {
                d.send(&msg);
            }
        }
    })
}

/// Follow the journal from the position saved in `cursor_file` (if recent, else from
/// now), calling `f` for each entry; journalctl is restarted when it stops.
pub fn follow(cursor_file: &str, mut f: impl FnMut(&Entry)) -> Result<()> {
    loop {
        let mut cmd = Command::new("journalctl");
        cmd.args(["-f", "-q", "-o", "json"]);
        match saved_cursor(cursor_file) {
            Some(c) => cmd.args(["--after-cursor", &c]),
            None => cmd.args(["-n", "0"]),
        };
        let mut child = cmd.stdout(Stdio::piped()).spawn().context("starting journalctl")?;
        let out = child.stdout.take().context("journalctl output")?;
        let mut last_save = Instant::now();
        let mut cursor = String::new();
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
            let e = entry(&v);
            cursor.clone_from(&e.cursor);
            f(&e);
            if !cursor.is_empty() && last_save.elapsed() >= Duration::from_secs(10) {
                let _ = std::fs::write(cursor_file, format!("{} {cursor}\n", now()));
                last_save = Instant::now();
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        if !cursor.is_empty() {
            let _ = std::fs::write(cursor_file, format!("{} {cursor}\n", now()));
        }
        eprintln!("journalctl stopped; starting it again in 5 seconds.");
        std::thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers() {
        assert_eq!(host_port("logs.example.com"), Some(("logs.example.com".into(), 514)));
        assert_eq!(host_port("10.0.0.5:5140"), Some(("10.0.0.5".into(), 5140)));
        assert_eq!(host_port("[2001:db8::1]:601"), Some(("2001:db8::1".into(), 601)));
        assert_eq!(host_port("2001:db8::1"), Some(("2001:db8::1".into(), 514)));
        assert_eq!(host_port("bad host"), None);
        assert_eq!(host_port("h:0"), None);
        assert_eq!(host_port("[::1]x"), None);
        assert_eq!(host_port_or("logs.example.com", default_port("tls")), Some(("logs.example.com".into(), 6514)));
        assert_eq!(host_port_or("[2001:db8::1]", 6514), Some(("2001:db8::1".into(), 6514)));
    }

    #[test]
    fn choosing_and_formatting() {
        let v: Value = serde_json::json!({
            "_TRANSPORT": "kernel", "MESSAGE": "vsfw block 3: IN=ens18 OUT= SRC=1.2.3.4", "PRIORITY": "4",
            "__REALTIME_TIMESTAMP": "1765699200123456", "__CURSOR": "c1"
        });
        let e = entry(&v);
        assert!(matches("firewall", &e) && matches("system", &e) && !matches("dhcp", &e));
        assert!(!firewall_prefix("vsfw : x") && !firewall_prefix("vsfw block x: y") && firewall_prefix("vsfw pass: y"));
        let mut p = Policy { hostname: "fw".into(), format: "rfc3164".into(), ..Default::default() };
        let t = (2025, 12, 4, 8, 0, 0, 3600);
        assert_eq!(format_msg(&p, &e, t), "<4>Dec  4 08:00:00 fw kernel: vsfw block 3: IN=ens18 OUT= SRC=1.2.3.4");
        p.format = "rfc5424".into();
        let d = entry(&serde_json::json!({ "_SYSTEMD_UNIT": "vsfw-dnsmasq.service", "SYSLOG_IDENTIFIER": "dnsmasq-dhcp", "_PID": "812",
            "SYSLOG_FACILITY": "3", "MESSAGE": "DHCPACK(ens19) 10.99.0.116\nx", "__REALTIME_TIMESTAMP": "1765699200123456" }));
        assert!(matches("dhcp", &d) && matches("services", &d));
        assert_eq!(format_msg(&p, &d, t), "<30>1 2025-12-04T08:00:00.123456+01:00 fw dnsmasq-dhcp 812 - - DHCPACK(ens19) 10.99.0.116 x");
        let a = entry(&serde_json::json!({ "MESSAGE": "Failed password for root from 10.0.0.9 port 1 ssh2", "_SYSTEMD_UNIT": "ssh.service" }));
        assert!(matches("auth", &a) && !matches("services", &a));
        let bytes = entry(&serde_json::json!({ "MESSAGE": [104, 105, 255] }));
        assert_eq!(bytes.message, "hi\u{fffd}");
    }
}
