//! vsfw-pd: one delegated /64 per network, for ISPs whose router hands out /64s only,
//! one per request (AT&T's gateways delegate up to eight /64s from their /60, and give a
//! /64 even when asked for more).
//!
//! systemd-networkd's DHCPv6 client asks for one prefix (one IA_PD); it keeps serving the
//! networks with Prefix ID 0. The networks with Prefix ID 1 and up are served here: one
//! IA_PD each, from an identity of its own (a DUID-UUID) and from a second link-local
//! address on the WAN, so that networkd's client and this one never see each other's
//! replies. Each granted /64 becomes "<prefix>::1/64" on its network's interface, with the
//! lease's lifetimes; dnsmasq advertises it from there (constructor:), and
//! crate::renumber deprecates a replaced one.
//!
//! The leases are kept in STATE, so a restart renews the same prefixes instead of asking
//! for new ones.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{Ipv6Addr, SocketAddrV6, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

pub const POLICY: &str = "/etc/vsfw/generated/pd.json";
const STATE: &str = "/var/lib/vsfw/pd.json";
pub const UNIT: &str = "/etc/systemd/system/vsfw-pd.service";

/// IAIDs: "vp" and the Prefix ID.
const IAID_BASE: u32 = 0x7670_0000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Net {
    pub prefix_id: u32,
    /// The network's interface (device) and its label, for the log.
    pub device: String,
    pub label: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// The WAN's device and label.
    pub wan: String,
    pub wan_label: String,
    pub networks: Vec<Net>,
}

/// The networks to serve: those tracking a WAN set to "one /64 per network", with a
/// Prefix ID above 0 (0 is networkd's). None when there is none.
pub fn policy(c: &crate::model::Config) -> Option<Policy> {
    let w = c.wans().find(|w| w.enabled && w.ipv6 == "dhcp6" && w.pd_length > 0 && w.pd_per_network)?;
    let networks: Vec<Net> = c
        .interfaces
        .iter()
        .filter(|i| i.enabled && !i.is_wan() && i.ipv6 == "track" && i.track_interface == w.id && i.track_prefix_id > 0)
        .map(|i| Net { prefix_id: i.track_prefix_id, device: i.device.clone(), label: i.label() })
        .collect();
    (!networks.is_empty()).then(|| Policy { wan: w.device.clone(), wan_label: w.label(), networks })
}

/// Is this network's /64 requested by vsfw-pd (not networkd)?
pub fn served_here(c: &crate::model::Config, i: &crate::model::Interface) -> bool {
    i.track_prefix_id > 0 && i.ipv6 == "track" && c.iface(&i.track_interface).is_some_and(|w| w.pd_per_network)
}

// ---------- DHCPv6 messages (RFC 8415) ----------

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const RELEASE: u8 = 8;

const OPT_CLIENTID: u16 = 1;
const OPT_SERVERID: u16 = 2;
const OPT_ELAPSED: u16 = 8;
const OPT_STATUS: u16 = 13;
const OPT_IA_PD: u16 = 25;
const OPT_IAPREFIX: u16 = 26;

fn opt(code: u16, data: &[u8]) -> Vec<u8> {
    let mut v = code.to_be_bytes().to_vec();
    v.extend((data.len() as u16).to_be_bytes());
    v.extend(data);
    v
}

/// An IA_PD asking for `prefix` (a hint: "::" for any) of length `len`.
fn ia_pd(iaid: u32, len: u8, prefix: Ipv6Addr) -> Vec<u8> {
    let mut d = iaid.to_be_bytes().to_vec();
    d.extend([0u8; 8]);
    let mut x = vec![0u8; 8];
    x.push(len);
    x.extend(prefix.octets());
    d.extend(opt(OPT_IAPREFIX, &x));
    opt(OPT_IA_PD, &d)
}

pub fn message(kind: u8, xid: [u8; 3], duid: &[u8], server: Option<&[u8]>, ias: &[(u32, u8, Ipv6Addr)]) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend(xid);
    m.extend(opt(OPT_CLIENTID, duid));
    if let Some(s) = server {
        m.extend(opt(OPT_SERVERID, s));
    }
    m.extend(opt(OPT_ELAPSED, &[0, 0]));
    for (iaid, len, p) in ias {
        m.extend(ia_pd(*iaid, *len, *p));
    }
    m
}

fn options(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    while b.len() >= 4 {
        let code = u16::from_be_bytes([b[0], b[1]]);
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if b.len() < 4 + len {
            break;
        }
        out.push((code, &b[4..4 + len]));
        b = &b[4 + len..];
    }
    out
}

fn status(d: &[u8]) -> (u16, String) {
    if d.len() < 2 {
        return (0, String::new());
    }
    (u16::from_be_bytes([d[0], d[1]]), String::from_utf8_lossy(&d[2..]).into_owned())
}

/// One IA_PD of a server's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Granted {
    pub iaid: u32,
    pub t1: u32,
    pub t2: u32,
    /// (prefix, length, preferred, valid)
    pub prefixes: Vec<(Ipv6Addr, u8, u32, u32)>,
    /// Non-zero: the server's status code for this IA (6 = no prefix available,
    /// 3 = no binding).
    pub status: u16,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    pub kind: u8,
    pub xid: [u8; 3],
    pub server: Vec<u8>,
    pub status: u16,
    pub message: String,
    pub ias: Vec<Granted>,
}

pub fn parse(b: &[u8]) -> Option<Answer> {
    if b.len() < 4 {
        return None;
    }
    let mut a = Answer { kind: b[0], xid: [b[1], b[2], b[3]], ..Default::default() };
    for (code, d) in options(&b[4..]) {
        match code {
            OPT_SERVERID => a.server = d.to_vec(),
            OPT_STATUS => (a.status, a.message) = status(d),
            OPT_IA_PD if d.len() >= 12 => {
                let u = |i: usize| u32::from_be_bytes(d[i..i + 4].try_into().unwrap());
                let mut g = Granted { iaid: u(0), t1: u(4), t2: u(8), prefixes: vec![], status: 0, message: String::new() };
                for (c2, x) in options(&d[12..]) {
                    if c2 == OPT_IAPREFIX && x.len() >= 25 {
                        let mut p = [0u8; 16];
                        p.copy_from_slice(&x[9..25]);
                        let v = |i: usize| u32::from_be_bytes(x[i..i + 4].try_into().unwrap());
                        g.prefixes.push((Ipv6Addr::from(p), x[8], v(0), v(4)));
                    } else if c2 == OPT_STATUS {
                        (g.status, g.message) = status(x);
                    }
                }
                a.ias.push(g);
            }
            _ => {}
        }
    }
    Some(a)
}

// ---------- leases ----------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lease {
    pub iaid: u32,
    pub prefix: String,
    pub len: u8,
    pub preferred: u32,
    pub valid: u32,
    pub t1: u32,
    pub t2: u32,
    /// When it was granted or last renewed (unix time).
    pub at: u64,
}

impl Lease {
    pub fn left(&self, now: u64) -> (u64, u64) {
        let gone = now.saturating_sub(self.at);
        ((self.preferred as u64).saturating_sub(gone), (self.valid as u64).saturating_sub(gone))
    }
    /// Renew from T1 (half the preferred lifetime when the server gives none).
    pub fn renew_at(&self) -> u64 {
        let t1 = if self.t1 > 0 { self.t1 } else { self.preferred / 2 };
        self.at + (t1 as u64).max(60)
    }
    pub fn rebind_at(&self) -> u64 {
        let t2 = if self.t2 > 0 { self.t2 } else { self.preferred / 5 * 4 };
        self.at + (t2 as u64).max(90)
    }
    /// "<prefix>1": the router's address on the network.
    pub fn address(&self) -> String {
        let p: Ipv6Addr = self.prefix.parse().unwrap_or(Ipv6Addr::UNSPECIFIED);
        Ipv6Addr::from(u128::from(p) | 1).to_string()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub duid: String,
    pub server: String,
    pub leases: Vec<Lease>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// Leases from an answer: the IA_PDs with a usable /64 (valid lifetime above 0).
pub fn leases_from(a: &Answer, now: u64) -> Vec<Lease> {
    a.ias
        .iter()
        .filter(|g| g.status == 0)
        .filter_map(|g| {
            let (p, len, pref, valid) = *g.prefixes.iter().find(|x| x.3 > 0 && x.1 <= 64)?;
            Some(Lease { iaid: g.iaid, prefix: p.to_string(), len, preferred: pref.min(valid), valid, t1: g.t1, t2: g.t2, at: now })
        })
        .collect()
}

/// A second link-local address on the WAN, for this client's requests: fixed per DUID.
pub fn link_local(duid: &[u8]) -> Ipv6Addr {
    let h = ring::digest::digest(&ring::digest::SHA256, duid);
    let h = h.as_ref();
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0x7670, u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[2], h[3]]), u16::from_be_bytes([h[4], h[5]]) | 1)
}

fn new_duid() -> Vec<u8> {
    // DUID-UUID (RFC 6355) from the machine id, so a reinstall on the same machine keeps it.
    let id = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
    let h = ring::digest::digest(&ring::digest::SHA256, format!("vsfw-pd {}", id.trim()).as_bytes());
    let mut d = vec![0, 4];
    d.extend(&h.as_ref()[..16]);
    d
}

fn now() -> u64 {
    crate::apply::now()
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip").args(args).output().is_ok_and(|o| o.status.success())
}

fn ifindex(dev: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex")).ok()?.trim().parse().ok()
}

/// The files, which tests may move (VSFW_PD_POLICY, VSFW_PD_STATE).
fn policy_file() -> String {
    std::env::var("VSFW_PD_POLICY").unwrap_or_else(|_| POLICY.into())
}

fn state_file() -> String {
    std::env::var("VSFW_PD_STATE").unwrap_or_else(|_| STATE.into())
}

fn read_state() -> State {
    std::fs::read_to_string(state_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_state(s: &State) {
    let tmp = format!("{}.tmp", state_file());
    if std::fs::write(&tmp, serde_json::to_string_pretty(s).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, state_file());
    }
}

struct Client {
    sock: UdpSocket,
    to: SocketAddrV6,
    duid: Vec<u8>,
}

impl Client {
    /// Send `msg` and wait for an answer of type `want` with the same transaction id,
    /// sending again with growing waits (about 15 s in all).
    fn exchange(&self, msg: &[u8], want: u8) -> Option<Answer> {
        let xid = [msg[1], msg[2], msg[3]];
        let mut buf = [0u8; 2048];
        for wait in [1u64, 2, 4, 8] {
            if let Err(e) = self.sock.send_to(msg, self.to) {
                eprintln!("vsfw-pd: send: {e}");
                return None;
            }
            let end = Instant::now() + Duration::from_secs(wait);
            while let Some(left) = end.checked_duration_since(Instant::now()) {
                let _ = self.sock.set_read_timeout(Some(left.max(Duration::from_millis(10))));
                let Ok((n, _)) = self.sock.recv_from(&mut buf) else { break };
                if let Some(a) = parse(&buf[..n]).filter(|a| a.kind == want && a.xid == xid) {
                    return Some(a);
                }
            }
        }
        None
    }
}

fn xid() -> [u8; 3] {
    let r = std::fs::read("/proc/sys/kernel/random/uuid").unwrap_or_default();
    [r.first().copied().unwrap_or(1), r.get(2).copied().unwrap_or(2), r.get(4).copied().unwrap_or(3)]
}

/// Put each lease's address on its network's interface (again: networkd may drop
/// addresses it did not set when it reconfigures a link), with the lease's lifetimes.
fn assign(p: &Policy, s: &State, t: u64) {
    for n in &p.networks {
        let Some(l) = s.leases.iter().find(|l| l.iaid == IAID_BASE + n.prefix_id) else { continue };
        let (pref, valid) = l.left(t);
        if valid == 0 {
            continue;
        }
        let a = format!("{}/64", l.address());
        ip(&["-6", "addr", "replace", &a, "dev", &n.device, "valid_lft", &valid.to_string(), "preferred_lft", &pref.to_string()]);
    }
}

fn unassign(dev: &str, l: &Lease) {
    ip(&["-6", "addr", "del", &format!("{}/64", l.address()), "dev", dev]);
}

fn describe(p: &Policy, l: &Lease) -> String {
    let n = p.networks.iter().find(|n| IAID_BASE + n.prefix_id == l.iaid);
    format!("{}/{} for {} (Prefix ID {}, valid {} s)", l.prefix, l.len, n.map(|n| n.label.as_str()).unwrap_or("?"), l.iaid - IAID_BASE, l.valid)
}

/// The service: keep one /64 per network in POLICY.
pub fn run() -> Result<()> {
    let mut st = read_state();
    if unhex(&st.duid).len() < 4 {
        st.duid = hex(&new_duid());
        save_state(&st);
    }
    let duid = unhex(&st.duid);
    let ll = link_local(&duid);
    let mut client: Option<Client> = None;
    let mut policy = Policy::default();
    let mut next_try = 0u64;
    let mut backoff = 10u64;
    let mut last_assign = 0u64;
    loop {
        let t = now();
        // The policy (an apply may change it while running).
        let p: Policy = std::fs::read_to_string(policy_file()).ok().and_then(|x| serde_json::from_str(&x).ok()).context("reading the policy").unwrap_or_default();
        if p != policy {
            // Networks no longer served: give their prefix back.
            let gone: Vec<Lease> = st.leases.iter().filter(|l| !p.networks.iter().any(|n| IAID_BASE + n.prefix_id == l.iaid)).cloned().collect();
            if !gone.is_empty() {
                if let Some(c) = &client {
                    let ias: Vec<(u32, u8, Ipv6Addr)> = gone.iter().map(|l| (l.iaid, l.len, l.prefix.parse().unwrap_or(Ipv6Addr::UNSPECIFIED))).collect();
                    let _ = c.exchange(&message(RELEASE, xid(), &duid, Some(&unhex(&st.server)), &ias), REPLY);
                }
                for l in &gone {
                    if let Some(n) = policy.networks.iter().find(|n| IAID_BASE + n.prefix_id == l.iaid) {
                        unassign(&n.device, l);
                    }
                    eprintln!("vsfw-pd: released {}", l.prefix);
                }
                st.leases.retain(|l| !gone.contains(l));
                save_state(&st);
            }
            if p.wan != policy.wan {
                client = None;
            }
            policy = p;
            next_try = 0;
            last_assign = 0;
        }
        if policy.networks.is_empty() {
            std::thread::sleep(Duration::from_secs(10));
            continue;
        }
        // The socket, on the second link-local address of the WAN.
        if client.is_none() {
            match ifindex(&policy.wan) {
                Some(idx) => {
                    ip(&["-6", "addr", "replace", &format!("{ll}/64"), "dev", &policy.wan, "nodad"]);
                    match UdpSocket::bind(SocketAddrV6::new(ll, 546, 0, idx)) {
                        Ok(sock) => {
                            eprintln!("vsfw-pd: requesting from {ll} on {} ({})", policy.wan, policy.wan_label);
                            client = Some(Client { sock, to: SocketAddrV6::new("ff02::1:2".parse().unwrap(), 547, 0, idx), duid: duid.clone() });
                        }
                        Err(e) => eprintln!("vsfw-pd: cannot listen on {ll}%{}: {e}", policy.wan),
                    }
                }
                None => eprintln!("vsfw-pd: no interface {}", policy.wan),
            }
            if client.is_none() {
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
        }
        let c = client.as_ref().unwrap();
        // The address may have been removed (networkd reconfiguring the WAN).
        ip(&["-6", "addr", "replace", &format!("{ll}/64"), "dev", &policy.wan, "nodad"]);

        // Expired leases.
        let expired: Vec<Lease> = st.leases.iter().filter(|l| l.left(t).1 == 0).cloned().collect();
        for l in &expired {
            eprintln!("vsfw-pd: expired {}", describe(&policy, l));
            if let Some(n) = policy.networks.iter().find(|n| IAID_BASE + n.prefix_id == l.iaid) {
                unassign(&n.device, l);
            }
        }
        if !expired.is_empty() {
            st.leases.retain(|l| !expired.contains(l));
            save_state(&st);
        }

        let mut changed = false;
        // Renew (T1, to the server that granted them) or rebind (T2, to any server).
        let due: Vec<Lease> = st.leases.iter().filter(|l| t >= l.renew_at()).cloned().collect();
        if !due.is_empty() && t >= next_try {
            let rebind = due.iter().any(|l| t >= l.rebind_at());
            let ias: Vec<(u32, u8, Ipv6Addr)> = due.iter().map(|l| (l.iaid, l.len, l.prefix.parse().unwrap_or(Ipv6Addr::UNSPECIFIED))).collect();
            let msg = if rebind { message(REBIND, xid(), &duid, None, &ias) } else { message(RENEW, xid(), &c.duid, Some(&unhex(&st.server)), &ias) };
            match c.exchange(&msg, REPLY) {
                Some(a) => {
                    if !a.server.is_empty() {
                        st.server = hex(&a.server);
                    }
                    let got = leases_from(&a, t);
                    for l in &due {
                        match got.iter().find(|g| g.iaid == l.iaid) {
                            Some(g) => {
                                if g.prefix != l.prefix {
                                    eprintln!("vsfw-pd: {} replaced by {}", l.prefix, describe(&policy, g));
                                    if let Some(n) = policy.networks.iter().find(|n| IAID_BASE + n.prefix_id == l.iaid) {
                                        unassign(&n.device, l);
                                    }
                                }
                                st.leases.retain(|x| x.iaid != l.iaid);
                                st.leases.push(g.clone());
                            }
                            None => {
                                // No binding (the server forgot it) or withdrawn: ask again.
                                let why = a.ias.iter().find(|g| g.iaid == l.iaid).map(|g| format!("status {} {}", g.status, g.message)).unwrap_or_else(|| "not in the reply".into());
                                eprintln!("vsfw-pd: renewing {} failed ({why}); requesting again", l.prefix);
                                st.leases.retain(|x| x.iaid != l.iaid);
                            }
                        }
                    }
                    changed = true;
                    backoff = 10;
                }
                None => {
                    eprintln!("vsfw-pd: no answer to {}", if rebind { "Rebind" } else { "Renew" });
                    next_try = t + backoff;
                    backoff = (backoff * 2).min(300);
                }
            }
        }

        // Networks without a prefix: Solicit, then Request what is advertised. A Request
        // names only the IAIDs and the length (some servers advertise one prefix for
        // every IA_PD of a Solicit and hand out distinct ones only at the Request).
        let missing: Vec<u32> = policy.networks.iter().map(|n| IAID_BASE + n.prefix_id).filter(|i| !st.leases.iter().any(|l| l.iaid == *i)).collect();
        if !missing.is_empty() && t >= next_try {
            let hint = |iaid: u32| -> Ipv6Addr {
                // The prefix this network had before, if any (kept across restarts).
                read_state().leases.iter().find(|l| l.iaid == iaid).and_then(|l| l.prefix.parse().ok()).unwrap_or(Ipv6Addr::UNSPECIFIED)
            };
            let ias: Vec<(u32, u8, Ipv6Addr)> = missing.iter().map(|i| (*i, 64, hint(*i))).collect();
            let got = c.exchange(&message(SOLICIT, xid(), &duid, None, &ias), ADVERTISE).and_then(|adv| {
                if adv.server.is_empty() || adv.status != 0 {
                    eprintln!("vsfw-pd: Advertise refused: status {} {}", adv.status, adv.message);
                    return None;
                }
                let ask: Vec<(u32, u8, Ipv6Addr)> = adv.ias.iter().filter(|g| g.status == 0 && !g.prefixes.is_empty()).map(|g| (g.iaid, 64, Ipv6Addr::UNSPECIFIED)).collect();
                if ask.is_empty() {
                    let why: Vec<String> = adv.ias.iter().map(|g| format!("status {} {}", g.status, g.message)).collect();
                    eprintln!("vsfw-pd: no prefix offered ({})", why.join("; "));
                    return None;
                }
                let rep = c.exchange(&message(REQUEST, xid(), &duid, Some(&adv.server), &ask), REPLY)?;
                Some((adv.server, rep))
            });
            match got {
                Some((server, rep)) => {
                    st.server = hex(&server);
                    let leases = leases_from(&rep, t);
                    for l in &leases {
                        eprintln!("vsfw-pd: got {}", describe(&policy, l));
                    }
                    for g in rep.ias.iter().filter(|g| g.status != 0) {
                        eprintln!("vsfw-pd: Prefix ID {}: status {} {}", g.iaid.wrapping_sub(IAID_BASE), g.status, g.message);
                    }
                    let any = !leases.is_empty();
                    for l in leases {
                        st.leases.retain(|x| x.iaid != l.iaid);
                        st.leases.push(l);
                    }
                    changed = true;
                    if any && missing.iter().all(|i| st.leases.iter().any(|l| l.iaid == *i)) {
                        backoff = 10;
                    } else {
                        next_try = t + backoff;
                        backoff = (backoff * 2).min(300);
                    }
                }
                None => {
                    next_try = t + backoff;
                    backoff = (backoff * 2).min(300);
                }
            }
        }

        if changed {
            save_state(&st);
        }
        if changed || t >= last_assign + 30 {
            assign(&policy, &st, t);
            last_assign = t;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// `vsfw pd release`: give every prefix back and remove the addresses (the feature was
/// turned off). Without a policy, the interfaces come from the saved leases' addresses.
pub fn release() -> Result<()> {
    let mut st = read_state();
    let duid = unhex(&st.duid);
    if duid.is_empty() {
        return Ok(());
    }
    let ll = link_local(&duid);
    // Find each lease's interface by its address.
    let out = Command::new("ip").args(["-6", "-o", "addr", "show"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    for l in &st.leases {
        let a = l.address();
        if let Some(line) = out.lines().find(|x| x.contains(&format!(" {a}/64 "))) {
            if let Some(dev) = line.split_whitespace().nth(1) {
                unassign(dev, l);
            }
        }
    }
    if let Some(wan) = out.lines().find(|x| x.contains(&format!(" {ll}/64 "))).and_then(|x| x.split_whitespace().nth(1)).map(str::to_string) {
        if let Some(idx) = ifindex(&wan) {
            if st.leases.is_empty() {
                // Nothing to give back.
            } else if let Ok(sock) = UdpSocket::bind(SocketAddrV6::new(ll, 546, 0, idx)) {
                let c = Client { sock, to: SocketAddrV6::new("ff02::1:2".parse().unwrap(), 547, 0, idx), duid: duid.clone() };
                let ias: Vec<(u32, u8, Ipv6Addr)> = st.leases.iter().map(|l| (l.iaid, l.len, l.prefix.parse().unwrap_or(Ipv6Addr::UNSPECIFIED))).collect();
                match c.exchange(&message(RELEASE, xid(), &duid, Some(&unhex(&st.server)), &ias), REPLY) {
                    Some(_) => println!("Released {} prefix(es).", st.leases.len()),
                    None => println!("No answer to Release; the prefixes expire on their own."),
                }
            }
        }
        ip(&["-6", "addr", "del", &format!("{ll}/64"), "dev", &wan]);
    }
    st.leases.clear();
    save_state(&st);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Reply as the AT&T gateway sent it on the owner's router: two IA_PDs, each a /64.
    fn reply() -> Vec<u8> {
        let mut m = vec![REPLY, 1, 2, 3];
        m.extend(opt(OPT_SERVERID, &[0, 3, 0, 1, 0x02, 0, 0, 0, 0, 1]));
        for (iaid, last) in [(IAID_BASE + 1, 0x1e), (IAID_BASE + 2, 0x1c)] {
            let mut d = iaid.to_be_bytes().to_vec();
            d.extend(1800u32.to_be_bytes());
            d.extend(2880u32.to_be_bytes());
            let mut x = 3600u32.to_be_bytes().to_vec();
            x.extend(3600u32.to_be_bytes());
            x.push(64);
            let p: Ipv6Addr = format!("2001:db8:0:{last:x}::").parse().unwrap();
            x.extend(p.octets());
            d.extend(opt(OPT_IAPREFIX, &x));
            m.extend(opt(OPT_IA_PD, &d));
        }
        m
    }

    #[test]
    fn parses_a_reply() {
        let a = parse(&reply()).unwrap();
        assert_eq!((a.kind, a.xid, a.ias.len()), (REPLY, [1, 2, 3], 2));
        let l = leases_from(&a, 1000);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].prefix.as_str(), l[0].len, l[0].t1, l[0].valid), ("2001:db8:0:1e::", 64, 1800, 3600));
        assert_eq!(l[1].address(), "2001:db8:0:1c::1");
        assert_eq!((l[0].renew_at(), l[0].rebind_at(), l[0].left(1600)), (2800, 3880, (3000, 3000)));
    }

    #[test]
    fn status_and_withdrawn() {
        // An IA_PD with "no prefix available", another with valid lifetime 0: no lease.
        let mut m = vec![REPLY, 1, 2, 3];
        let mut d = (IAID_BASE + 1).to_be_bytes().to_vec();
        d.extend([0u8; 8]);
        d.extend(opt(OPT_STATUS, b"\x00\x06NoPrefixAvail"));
        m.extend(opt(OPT_IA_PD, &d));
        let mut d = (IAID_BASE + 2).to_be_bytes().to_vec();
        d.extend([0u8; 8]);
        let mut x = vec![0u8; 8];
        x.push(64);
        x.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        d.extend(opt(OPT_IAPREFIX, &x));
        m.extend(opt(OPT_IA_PD, &d));
        let a = parse(&m).unwrap();
        assert_eq!((a.ias[0].status, a.ias[0].message.as_str()), (6, "NoPrefixAvail"));
        assert!(leases_from(&a, 0).is_empty());
    }

    #[test]
    fn builds_a_solicit() {
        let duid = new_duid();
        let m = message(SOLICIT, [9, 8, 7], &duid, None, &[(IAID_BASE + 1, 64, Ipv6Addr::UNSPECIFIED), (IAID_BASE + 2, 64, Ipv6Addr::UNSPECIFIED)]);
        assert_eq!(&m[..4], &[SOLICIT, 9, 8, 7]);
        let o = options(&m[4..]);
        let codes: Vec<u16> = o.iter().map(|x| x.0).collect();
        assert_eq!(codes, [OPT_CLIENTID, OPT_ELAPSED, OPT_IA_PD, OPT_IA_PD]);
        assert_eq!(o[0].1, &duid[..]);
        // IA_PD: IAID, T1, T2, then an IA Prefix option (25 bytes) asking for a /64.
        assert_eq!(o[2].1.len(), 12 + 4 + 25);
        assert_eq!(o[2].1[12 + 4 + 8], 64);
        assert_eq!((duid[0], duid[1], duid.len()), (0, 4, 18));
        let ll = link_local(&duid);
        assert!(ll.segments()[0] == 0xfe80 && ll.segments()[4] == 0x7670 && ll == link_local(&duid));
    }
}
