//! DNS over TLS forwarder (vsfw-dot, RFC 7858). With DNS over TLS on, dnsmasq
//! forwards to this on 127.0.0.1:5335 (UDP and TCP), and it sends each query to the
//! configured servers on port 853 over a few reused TLS connections. dnsmasq keeps
//! serving clients, caching, local names and overrides.

use anyhow::{Context, Result, ensure};
use rustls::pki_types::ServerName;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const LISTEN: &str = "127.0.0.1:5335";
/// Idle connections older than this are not reused (servers close them).
const IDLE: Duration = Duration::from_secs(20);
const POOL: usize = 4;
const MAX_INFLIGHT: usize = 64;

type Conn = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

struct Server {
    addr: SocketAddr,
    name: ServerName<'static>,
    label: String,
}

struct Upstream {
    servers: Vec<Server>,
    tls: Arc<rustls::ClientConfig>,
    pool: Mutex<Vec<(usize, Conn, Instant)>>,
    preferred: AtomicUsize,
    failing: Mutex<Vec<bool>>,
}

impl Upstream {
    fn new(list: &[crate::model::DotServer]) -> Result<Upstream> {
        let mut servers = vec![];
        for s in list {
            let ip: IpAddr = s.address.parse().with_context(|| format!("'{}' is not an IP address", s.address))?;
            let name = if s.name.is_empty() { ServerName::IpAddress(ip.into()) } else { ServerName::try_from(s.name.clone())? };
            let label = if s.name.is_empty() { s.address.clone() } else { format!("{} ({})", s.address, s.name) };
            servers.push(Server { addr: SocketAddr::new(ip, 853), name, label });
        }
        ensure!(!servers.is_empty(), "no servers configured");
        let n = servers.len();
        Ok(Upstream { servers, tls: crate::notify::tls_config("")?, pool: Mutex::new(vec![]), preferred: AtomicUsize::new(0), failing: Mutex::new(vec![false; n]) })
    }

    fn connect(&self, i: usize) -> Result<Conn> {
        let s = &self.servers[i];
        let tcp = TcpStream::connect_timeout(&s.addr, Duration::from_secs(3))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_nodelay(true)?;
        let mut c = rustls::StreamOwned::new(rustls::ClientConnection::new(self.tls.clone(), s.name.clone())?, tcp);
        // Finish the handshake here so certificate errors name the server.
        while c.conn.is_handshaking() {
            c.conn.complete_io(&mut c.sock)?;
        }
        Ok(c)
    }

    fn give_back(&self, i: usize, c: Conn) {
        let mut p = self.pool.lock().unwrap();
        if p.len() < POOL {
            p.push((i, c, Instant::now()));
        }
    }

    fn take(&self, i: usize) -> Option<Conn> {
        let mut p = self.pool.lock().unwrap();
        p.retain(|(_, _, t)| t.elapsed() < IDLE);
        let j = p.iter().position(|(s, _, _)| *s == i)?;
        Some(p.swap_remove(j).1)
    }

    fn mark(&self, i: usize, err: Option<&anyhow::Error>) {
        let mut f = self.failing.lock().unwrap();
        match err {
            Some(e) if !f[i] => {
                eprintln!("{}: {e:#}", self.servers[i].label);
                f[i] = true;
            }
            None if f[i] => {
                println!("{}: answering again.", self.servers[i].label);
                f[i] = false;
            }
            _ => {}
        }
    }

    /// The answer from the first server that gives one, starting with the last that did.
    fn query(&self, q: &[u8]) -> Option<Vec<u8>> {
        let n = self.servers.len();
        let start = self.preferred.load(Ordering::Relaxed);
        for k in 0..n {
            let i = (start + k) % n;
            if let Some(mut c) = self.take(i) {
                if let Ok(r) = exchange(&mut c, q) {
                    self.mark(i, None);
                    self.give_back(i, c);
                    return Some(r);
                }
                // A stale pooled connection: try a new one.
            }
            match self.connect(i).and_then(|mut c| exchange(&mut c, q).map(|r| (c, r))) {
                Ok((c, r)) => {
                    self.mark(i, None);
                    self.preferred.store(i, Ordering::Relaxed);
                    self.give_back(i, c);
                    return Some(r);
                }
                Err(e) => self.mark(i, Some(&e)),
            }
        }
        None
    }
}

fn exchange(c: &mut Conn, q: &[u8]) -> Result<Vec<u8>> {
    let mut b = Vec::with_capacity(q.len() + 2);
    b.extend_from_slice(&(q.len() as u16).to_be_bytes());
    b.extend_from_slice(q);
    c.write_all(&b)?;
    c.flush()?;
    let mut len = [0u8; 2];
    c.read_exact(&mut len)?;
    let mut r = vec![0u8; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut r)?;
    ensure!(r.len() >= 12 && r[..2] == q[..2], "the answer does not match the query");
    Ok(r)
}

// ---------- DNS message helpers ----------

fn skip_name(m: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let l = *m.get(p)? as usize;
        if l == 0 {
            return Some(p + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        p += 1 + l;
    }
}

fn u16_at(m: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]) as usize)
}

fn question_end(m: &[u8]) -> Option<usize> {
    let mut p = 12;
    for _ in 0..u16_at(m, 4)? {
        p = skip_name(m, p)? + 4;
    }
    (p <= m.len()).then_some(p)
}

/// The largest UDP answer the client accepts: its EDNS size, else 512.
pub fn udp_limit(q: &[u8]) -> usize {
    let f = || -> Option<usize> {
        let mut p = question_end(q)?;
        let (an, ns, ar) = (u16_at(q, 6)?, u16_at(q, 8)?, u16_at(q, 10)?);
        for k in 0..an + ns + ar {
            p = skip_name(q, p)?;
            let (ty, class) = (u16_at(q, p)?, u16_at(q, p + 2)?);
            if k >= an + ns && ty == 41 {
                return Some(class.max(512));
            }
            p += 10 + u16_at(q, p + 8)?;
        }
        None
    };
    f().unwrap_or(512)
}

/// A reply with just the question: rcode, and TC when the answer was too long.
pub fn short_reply(q: &[u8], rcode: u8, tc: bool) -> Vec<u8> {
    let end = question_end(q).unwrap_or(12).min(q.len());
    let mut r = q[..end].to_vec();
    if r.len() < 12 {
        r.resize(12, 0);
    }
    r[2] = (r[2] & 0x79) | 0x80 | if tc { 0x02 } else { 0 }; // QR, keep opcode and RD
    r[3] = 0x80 | (rcode & 0x0F); // RA
    if end == 12 {
        r[4..6].fill(0);
    }
    r[6..12].fill(0);
    r
}

fn answer(up: &Upstream, q: &[u8]) -> Vec<u8> {
    up.query(q).unwrap_or_else(|| short_reply(q, 2, false))
}

fn serve_tcp(mut s: TcpStream, up: &Upstream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).is_err() {
            return;
        }
        let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
        if s.read_exact(&mut q).is_err() || q.len() < 12 {
            return;
        }
        let r = answer(up, &q);
        let mut b = (r.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(&r);
        if s.write_all(&b).is_err() {
            return;
        }
    }
}

fn spawn(f: impl FnOnce() + Send + 'static) {
    let _ = std::thread::Builder::new().stack_size(256 * 1024).spawn(f);
}

/// A server argument: "address" or "address#name".
pub fn arg(s: &crate::model::DotServer) -> String {
    if s.name.is_empty() { s.address.clone() } else { format!("{}#{}", s.address, s.name) }
}

/// Servers come as arguments ("address#name"), so the service needs no access to /etc/vsfw.
pub fn run(listen: &str, servers: &[String]) -> Result<()> {
    let list: Vec<crate::model::DotServer> = servers
        .iter()
        .map(|s| {
            let (a, n) = s.split_once('#').unwrap_or((s, ""));
            crate::model::DotServer { address: a.into(), name: n.into() }
        })
        .collect();
    let up = Arc::new(Upstream::new(&list)?);
    let udp = UdpSocket::bind(listen).with_context(|| format!("listening on {listen}"))?;
    let tcp = TcpListener::bind(listen).with_context(|| format!("listening on {listen} (TCP)"))?;
    println!("Forwarding DNS from {listen} over TLS to {}.", up.servers.iter().map(|s| s.label.as_str()).collect::<Vec<_>>().join(", "));
    {
        let up = up.clone();
        spawn(move || {
            for s in tcp.incoming().flatten() {
                let up = up.clone();
                spawn(move || serve_tcp(s, &up));
            }
        });
    }
    let inflight = Arc::new(AtomicUsize::new(0));
    let mut buf = [0u8; 4096];
    loop {
        let (n, from) = udp.recv_from(&mut buf)?;
        if n < 12 || inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
            continue;
        }
        let q = buf[..n].to_vec();
        let (up, sock, inflight) = (up.clone(), udp.try_clone()?, inflight.clone());
        inflight.fetch_add(1, Ordering::Relaxed);
        spawn(move || {
            let r = answer(&up, &q);
            let r = if r.len() > udp_limit(&q) { short_reply(&q, 0, true) } else { r };
            let _ = sock.send_to(&r, from);
            inflight.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for example.com A, ID 0x1234, RD, optionally with an EDNS OPT record.
    fn query(edns: Option<u16>) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, u8::from(edns.is_some())];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        if let Some(sz) = edns {
            q.extend_from_slice(&[0, 0, 41]);
            q.extend_from_slice(&sz.to_be_bytes());
            q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        q
    }

    #[test]
    fn helpers() {
        assert_eq!(udp_limit(&query(None)), 512);
        assert_eq!(udp_limit(&query(Some(1232))), 1232);
        assert_eq!(udp_limit(&query(Some(100))), 512);
        let q = query(Some(1232));
        let r = short_reply(&q, 2, false);
        assert_eq!(r.len(), 12 + 17);
        assert_eq!(&r[..4], &[0x12, 0x34, 0x81, 0x82]);
        assert_eq!(&r[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        let t = short_reply(&q, 0, true);
        assert_eq!(&t[2..4], &[0x83, 0x80]);
        assert_eq!(short_reply(&[1, 2, 3], 2, false).len(), 12);
    }
}
