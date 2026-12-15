//! Notifications by email (SMTP) and webhook. The vsfw-notify service follows the
//! journal and sends a message for the chosen events; repeats of one event within
//! five minutes are collected into one message.

use crate::model::{NotifyEmail, NotifyWebhook};
use crate::syslog::Entry;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const POLICY: &str = "/etc/vsfw/generated/notify.json";
const CURSOR: &str = "/var/lib/vsfw/notify.cursor";
const HOLD: Duration = Duration::from_secs(300);

/// (id, title, what it covers)
pub const EVENTS: &[(&str, &str, &str)] = &[
    ("gateway", "Gateways", "A WAN gateway goes down, degrades or comes back."),
    ("rollback", "Rollbacks", "An applied change was not confirmed in time and was rolled back."),
    ("login", "Failed logins", "Failed web interface and SSH password logins."),
    ("ddns", "Dynamic DNS", "A Dynamic DNS update fails."),
    ("updates", "Updates", "Automatic updates installed, failed, or need a restart."),
    ("services", "Service failures", "A vsfw service stops with an error."),
    ("backup", "Backups", "An automatic backup, or copying it to a destination, fails."),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub hostname: String,
    pub email: Option<NotifyEmail>,
    pub webhook: Option<NotifyWebhook>,
    pub events: Vec<String>,
}

/// The event an entry is, and its text.
pub fn classify(e: &Entry) -> Option<(&'static str, String)> {
    let unit = e.unit.trim_end_matches(".service");
    let m = e.message.trim();
    match unit {
        // "online" on the first check after a (re)start is no change.
        "vsfw-gwmon" if m.starts_with("Gateway ") && [": down", ": degraded", ": online"].iter().any(|s| m.contains(s)) && !m.ends_with(": online (first check)") => {
            return Some(("gateway", m.into()));
        }
        "vsfw-rollback" | "vsfw-rollback-boot" if m == "Rolled back." => {
            return Some(("rollback", "A configuration change was not confirmed in time and was rolled back.".into()));
        }
        "vsfw-ddns" if m.contains(" failed: ") => return Some(("ddns", m.into())),
        "vsfw-backup" if m.starts_with("Backup failed") || m.contains(": copy failed: ") => return Some(("backup", m.into())),
        "vsfw-updates" if m.starts_with("Installed updates:") || m.starts_with("A restart is needed") || m.starts_with("Restarting:") => {
            return Some(("updates", m.into()));
        }
        _ => {}
    }
    if m.starts_with("vsfw-auth: Web UI login failed") {
        return Some(("login", m.trim_start_matches("vsfw-auth: ").into()));
    }
    if (e.ident == "sshd" || e.ident.starts_with("sshd-")) && (m.starts_with("Failed password ") || m.starts_with("Invalid user ")) {
        return Some(("login", format!("SSH: {m}")));
    }
    // systemd's own message about a unit: "vsfw-x.service: Failed with result 'exit-code'."
    if e.unit_about.starts_with("vsfw") && m.contains(": Failed with result") {
        let what = match e.unit_about.as_str() {
            "vsfw-updates.service" => "updates",
            "vsfw-backup.service" => "backup",
            _ => "services",
        };
        return Some((what, m.into()));
    }
    None
}

fn title_of(event: &str) -> &'static str {
    EVENTS.iter().find(|(id, ..)| *id == event).map(|(_, t, _)| *t).unwrap_or("Notice")
}

/// Send one message by every configured channel; the errors of those that failed.
pub fn send(p: &Policy, subject: &str, body: &str) -> Vec<String> {
    let subject = format!("[{}] {subject}", p.hostname);
    let mut errs = vec![];
    if let Some(m) = &p.email {
        if let Err(e) = send_email(m, &p.hostname, &subject, body) {
            errs.push(format!("Email: {e:#}"));
        }
    }
    if let Some(w) = &p.webhook {
        if let Err(e) = send_webhook(w, &p.hostname, &subject, body) {
            errs.push(format!("Webhook: {e:#}"));
        }
    }
    errs
}

pub fn run(policy: &std::path::Path) -> Result<()> {
    let p: Policy = serde_json::from_str(&std::fs::read_to_string(policy).with_context(|| format!("reading {}", policy.display()))?)?;
    anyhow::ensure!(p.email.is_some() || p.webhook.is_some(), "no email or webhook set");
    let mut ch = vec![];
    if p.email.is_some() {
        ch.push("email");
    }
    if p.webhook.is_some() {
        ch.push("webhook");
    }
    eprintln!("Sending {} by {}.", if p.events.is_empty() { "nothing".to_string() } else { p.events.join(", ") }, ch.join(" and "));
    let (tx, rx) = mpsc::channel::<(&'static str, String)>();
    let sender = p.clone();
    std::thread::spawn(move || deliver(&sender, &rx));
    crate::syslog::follow(CURSOR, |e| {
        if let Some((ev, text)) = classify(e)
            && p.events.iter().any(|x| x == ev)
        {
            let _ = tx.send((ev, text));
        }
    })
}

/// The first message of an event goes at once; later ones within HOLD are collected
/// and sent together when HOLD has passed since the last message of that event.
fn deliver(p: &Policy, rx: &mpsc::Receiver<(&'static str, String)>) {
    let mut last: HashMap<&'static str, Instant> = HashMap::new();
    let mut held: HashMap<&'static str, Vec<String>> = HashMap::new();
    let flush = |ev: &'static str, lines: Vec<String>| {
        let subject = if lines.len() == 1 { title_of(ev).to_string() } else { format!("{} ({} events)", title_of(ev), lines.len()) };
        let body = lines.join("\n");
        for e in send(p, &subject, &body) {
            eprintln!("Sending '{subject}' failed: {e}");
        }
    };
    loop {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok((ev, text)) => {
                let t = stamp(SystemTime::now());
                if last.get(ev).is_some_and(|l| l.elapsed() < HOLD) {
                    held.entry(ev).or_default().push(format!("{t}  {text}"));
                } else {
                    last.insert(ev, Instant::now());
                    flush(ev, vec![format!("{t}  {text}")]);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        let due: Vec<&'static str> = held.keys().copied().filter(|ev| last.get(ev).is_none_or(|l| l.elapsed() >= HOLD)).collect();
        for ev in due {
            if let Some(lines) = held.remove(ev) {
                last.insert(ev, Instant::now());
                flush(ev, lines);
            }
        }
    }
}

// --- Dates ---------------------------------------------------------------

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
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

fn utc_parts(t: SystemTime) -> (i64, i64, u32, u32, u64) {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let (y, m, d) = civil(days);
    (days, y, m, d, secs % 86_400)
}

/// RFC 5322 date, UTC: "Mon, 14 Dec 2026 18:22:05 +0000".
fn rfc5322(t: SystemTime) -> String {
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MO: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (days, y, m, d, s) = utc_parts(t);
    format!("{}, {d:02} {} {y} {:02}:{:02}:{:02} +0000", WD[days.rem_euclid(7) as usize], MO[m as usize - 1], s / 3600, s % 3600 / 60, s % 60)
}

/// "2026-12-14 18:22:05 UTC"
fn stamp(t: SystemTime) -> String {
    let (_, y, m, d, s) = utc_parts(t);
    format!("{y}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", s / 3600, s % 3600 / 60, s % 60)
}

// --- Webhook -------------------------------------------------------------

fn send_webhook(w: &NotifyWebhook, host: &str, subject: &str, body: &str) -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .http_status_as_error(false)
        .user_agent(concat!("vsfw/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let text = format!("{subject}\n{body}");
    let json = |v: serde_json::Value| agent.post(&w.url).header("Content-Type", "application/json").send(v.to_string());
    let r = match w.format.as_str() {
        // ntfy: the body is the message; the title goes in a header.
        "ntfy" => agent.post(&w.url).header("Title", header_text(subject)).header("Tags", "vsfw").send(body),
        "discord" => json(serde_json::json!({ "content": text.chars().take(2000).collect::<String>() })),
        "slack" => json(serde_json::json!({ "text": text })),
        _ => json(serde_json::json!({
            "host": host, "subject": subject, "message": body,
            "time": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        })),
    };
    let r = r.map_err(|e| anyhow!("{e}"))?;
    let st = r.status().as_u16();
    if !(200..300).contains(&st) {
        bail!("the server answered HTTP {st}");
    }
    Ok(())
}

// --- SMTP ----------------------------------------------------------------

trait Rw: Read + Write {}
impl<T: Read + Write> Rw for T {}

struct Smtp<S: Read + Write> {
    s: BufReader<S>,
}

impl<S: Read + Write> Smtp<S> {
    /// Read a (possibly multi-line) reply; Err unless its code starts with `want`.
    fn reply(&mut self, want: char) -> Result<String> {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            if self.s.read_line(&mut line)? == 0 {
                bail!("the server closed the connection");
            }
            all.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] != b'-' {
                break;
            }
        }
        if !all.starts_with(want) {
            bail!("{}", all.trim().replace("\r\n", " "));
        }
        Ok(all)
    }

    fn cmd(&mut self, line: &str, want: char) -> Result<String> {
        self.s.get_mut().write_all(format!("{line}\r\n").as_bytes())?;
        self.s.get_mut().flush()?;
        self.reply(want).with_context(|| line.split_whitespace().next().unwrap_or("").to_string())
    }
}

pub(crate) fn tls_config(ca_file: &str) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let file = if ca_file.is_empty() { "/etc/ssl/certs/ca-certificates.crt" } else { ca_file };
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(file).with_context(|| format!("reading {file}"))?.flatten().collect();
    roots.add_parsable_certificates(certs);
    anyhow::ensure!(!roots.is_empty(), "{file} holds no certificate");
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    Ok(std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth(),
    ))
}

fn tls(tcp: TcpStream, server: &str, ca_file: &str) -> Result<Box<dyn Rw>> {
    let name = rustls::pki_types::ServerName::try_from(server.to_string()).map_err(|e| anyhow!("{server}: {e}"))?;
    let conn = rustls::ClientConnection::new(tls_config(ca_file)?, name)?;
    Ok(Box::new(rustls::StreamOwned::new(conn, tcp)))
}

/// Lines starting with a dot get another one (RFC 5321 4.5.2); bare LF becomes CRLF.
fn dot_stuff(text: &str) -> String {
    let mut o = String::new();
    for l in text.lines() {
        if l.starts_with('.') {
            o.push('.');
        }
        o.push_str(l);
        o.push_str("\r\n");
    }
    o
}

/// A header value: RFC 2047 encoded-word when it is not plain ASCII.
fn header_text(s: &str) -> String {
    use base64::Engine;
    if s.is_ascii() { s.to_string() } else { format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(s)) }
}

fn message(m: &NotifyEmail, host: &str, subject: &str, body: &str) -> String {
    headers(m, &m.to, host, subject) + "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + &dot_stuff(body)
}

/// A message with a file attached (base64).
fn message_with_file(m: &NotifyEmail, to: &[String], host: &str, subject: &str, body: &str, name: &str, data: &[u8]) -> String {
    use base64::Engine;
    let boundary = format!("vsfw-{}", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    let mut o = headers(m, to, host, subject);
    o += &format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n");
    o += &format!("--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n{}\r\n", dot_stuff(body));
    o += &format!("--{boundary}\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n");
    for chunk in b64.as_bytes().chunks(76) {
        o += std::str::from_utf8(chunk).unwrap_or("");
        o += "\r\n";
    }
    o += &format!("--{boundary}--\r\n");
    o
}

/// Send a file by email through the notification mail server, to `to` (blank: its recipients).
pub fn send_file(m: &NotifyEmail, to: &[String], host: &str, subject: &str, body: &str, name: &str, data: &[u8]) -> Result<()> {
    let to = if to.is_empty() { m.to.clone() } else { to.to_vec() };
    if m.server.is_empty() || m.from.is_empty() || to.is_empty() {
        bail!("no mail server, sender or recipient (System > Notifications > Email)");
    }
    let msg = message_with_file(m, &to, host, subject, body, name, data);
    send_raw(m, &to, host, &msg)
}

fn headers(m: &NotifyEmail, to: &[String], host: &str, subject: &str) -> String {
    let now = SystemTime::now();
    let id = now.duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let domain = m.from.rsplit('@').next().unwrap_or("localhost");
    let mut h = String::new();
    h.push_str(&format!("Date: {}\r\n", rfc5322(now)));
    h.push_str(&format!("From: {} <{}>\r\n", header_text(&format!("vsfw {host}")), m.from));
    h.push_str(&format!("To: {}\r\n", to.join(", ")));
    h.push_str(&format!("Subject: {}\r\n", header_text(subject)));
    h.push_str(&format!("Message-ID: <{id}.vsfw@{domain}>\r\n"));
    h.push_str("MIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\n");
    h
}

fn send_email(m: &NotifyEmail, host: &str, subject: &str, body: &str) -> Result<()> {
    send_raw(m, &m.to, host, &message(m, host, subject, body))
}

fn send_raw(m: &NotifyEmail, to: &[String], host: &str, msg: &str) -> Result<()> {
    let mut last = anyhow!("{}: no address", m.server);
    let mut tcp = None;
    for addr in (m.server.as_str(), m.port).to_socket_addrs().with_context(|| m.server.clone())? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(t) => {
                tcp = Some(t);
                break;
            }
            Err(e) => last = anyhow!("connecting to {addr}: {e}"),
        }
    }
    let tcp = tcp.ok_or(last)?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
    let helo = if host.is_empty() { "vsfw" } else { host };
    let stream: Box<dyn Rw> = match m.security.as_str() {
        "tls" => tls(tcp, &m.server, &m.ca_file)?,
        "starttls" => {
            let mut s = Smtp { s: BufReader::new(tcp) };
            s.reply('2').context("greeting")?;
            let ehlo = s.cmd(&format!("EHLO {helo}"), '2')?;
            if !ehlo.lines().any(|l| l.get(4..).is_some_and(|x| x.trim().eq_ignore_ascii_case("STARTTLS"))) {
                bail!("the server does not offer STARTTLS");
            }
            s.cmd("STARTTLS", '2')?;
            tls(s.s.into_inner(), &m.server, &m.ca_file)?
        }
        _ => Box::new(tcp),
    };
    let mut s = Smtp { s: BufReader::new(stream) };
    if m.security != "starttls" {
        s.reply('2').context("greeting")?;
    }
    s.cmd(&format!("EHLO {helo}"), '2')?;
    if !m.username.is_empty() {
        use base64::Engine;
        let token = base64::engine::general_purpose::STANDARD.encode(format!("\0{}\0{}", m.username, m.password));
        s.cmd(&format!("AUTH PLAIN {token}"), '2').map_err(|e| anyhow!("login refused: {}", e.root_cause()))?;
    }
    s.cmd(&format!("MAIL FROM:<{}>", m.from), '2')?;
    for t in to {
        s.cmd(&format!("RCPT TO:<{t}>"), '2')?;
    }
    s.cmd("DATA", '3')?;
    s.s.get_mut().write_all(msg.as_bytes())?;
    s.cmd(".", '2')?;
    let _ = s.cmd("QUIT", '2');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        let t = UNIX_EPOCH + Duration::from_secs(1_797_272_565); // 2026-12-14
        assert_eq!(rfc5322(t), "Mon, 14 Dec 2026 18:22:45 +0000");
        assert_eq!(stamp(UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        assert_eq!(civil(11_016), (2000, 2, 29));
    }

    #[test]
    fn events() {
        let e = |unit: &str, about: &str, ident: &str, m: &str| Entry { unit: unit.into(), unit_about: about.into(), ident: ident.into(), message: m.into(), ..Default::default() };
        assert_eq!(classify(&e("vsfw-gwmon.service", "", "vsfw", "Gateway WAN_DHCP (IPv4) 192.0.2.1: down (packet loss 100%)")).unwrap().0, "gateway");
        assert!(classify(&e("vsfw-gwmon.service", "", "vsfw", "Gateway WAN (IPv4): no gateway found")).is_none());
        assert!(classify(&e("vsfw-gwmon.service", "", "vsfw", "Gateway WAN (IPv4) 192.0.2.1: online (first check)")).is_none());
        assert!(classify(&e("vsfw-gwmon.service", "", "vsfw", "Gateway WAN (IPv4) 192.0.2.1: down (packet loss 100%; first check)")).is_some());
        assert_eq!(classify(&e("vsfw-rollback.service", "", "vsfw", "Rolled back.")).unwrap().0, "rollback");
        assert_eq!(classify(&e("vsfw.service", "", "vsfw", "vsfw-auth: Web UI login failed for user 'x' from 192.0.2.9")).unwrap().1, "Web UI login failed for user 'x' from 192.0.2.9");
        assert_eq!(classify(&e("ssh.service", "", "sshd-session", "Failed password for root from 192.0.2.9 port 4 ssh2")).unwrap().0, "login");
        assert!(classify(&e("ssh.service", "", "sshd-session", "Failed publickey for root")).is_none());
        assert_eq!(classify(&e("init.scope", "vsfw-ddns.service", "systemd", "vsfw-ddns.service: Failed with result 'exit-code'.")).unwrap().0, "services");
        assert_eq!(classify(&e("init.scope", "vsfw-updates.service", "systemd", "vsfw-updates.service: Failed with result 'exit-code'.")).unwrap().0, "updates");
        assert_eq!(classify(&e("vsfw-ddns.service", "", "vsfw", "Dynamic DNS: a.example.com A → 192.0.2.1 failed: timeout (retry in 5 min)")).unwrap().0, "ddns");
    }

    #[test]
    fn mail_text() {
        assert_eq!(dot_stuff("a\n.b\n..c"), "a\r\n..b\r\n...c\r\n");
        assert_eq!(header_text("plain"), "plain");
        assert!(header_text("Gateway → down").starts_with("=?utf-8?B?"));
    }
}
