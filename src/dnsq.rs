//! A small DNS client for Diagnostics > DNS Lookup: one query to one server,
//! with the answer records decoded for display.

use crate::ddns::{exchange, header, put_name, read_name, records, u16_at};
use anyhow::{Result, bail};
use std::time::Instant;

pub const TYPES: &[(&str, u16)] = &[("A", 1), ("AAAA", 28), ("CNAME", 5), ("MX", 15), ("NS", 2), ("PTR", 12), ("SOA", 6), ("SRV", 33), ("TXT", 16), ("CAA", 257)];

pub struct Answer {
    /// Response code name (NOERROR, NXDOMAIN, ...).
    pub rcode: String,
    /// (owner, type, TTL, data) of the answer section.
    pub records: Vec<(String, String, u32, String)>,
    pub ms: u128,
}

/// The name to look up: an IP address becomes its reverse (PTR) name.
pub fn query_name(input: &str) -> (String, Option<&'static str>) {
    if let Ok(ip) = input.parse::<std::net::IpAddr>() {
        let n = match ip {
            std::net::IpAddr::V4(a) => {
                let o = a.octets();
                format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
            }
            std::net::IpAddr::V6(a) => {
                let hex: String = a.octets().iter().map(|b| format!("{b:02x}")).collect();
                let mut n: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
                n.push("ip6.arpa".into());
                n.join(".")
            }
        };
        return (n, Some("PTR"));
    }
    (input.trim_end_matches('.').to_string(), None)
}

fn rcode_name(c: u8) -> String {
    match c {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        c => format!("RCODE {c}"),
    }
}

fn type_name(t: u16) -> String {
    TYPES.iter().find(|x| x.1 == t).map(|x| x.0.to_string()).unwrap_or_else(|| format!("TYPE{t}"))
}

/// Record data as text.
fn rdata(m: &[u8], t: u16, start: usize, len: usize) -> String {
    let d = m.get(start..start + len).unwrap_or(&[]);
    let name = |p: usize| read_name(m, p).map(|x| x.0 + ".").unwrap_or_default();
    let u32_at = |i: usize| d.get(i..i + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
    match t {
        1 if len == 4 => std::net::Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_string(),
        28 if len == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(d);
            std::net::Ipv6Addr::from(o).to_string()
        }
        2 | 5 | 12 => name(start),
        15 => format!("{} {}", u16_at(m, start).unwrap_or(0), name(start + 2)),
        33 => format!("{} {} {} {}", u16_at(m, start).unwrap_or(0), u16_at(m, start + 2).unwrap_or(0), u16_at(m, start + 4).unwrap_or(0), name(start + 6)),
        6 => {
            let Ok((mname, p)) = read_name(m, start) else { return String::new() };
            let Ok((rname, p)) = read_name(m, p) else { return String::new() };
            let serial = m.get(p..p + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
            format!("{mname}. {rname}. serial {serial}")
        }
        16 => {
            let mut out = vec![];
            let mut i = 0;
            while i < d.len() {
                let l = d[i] as usize;
                out.push(format!("\"{}\"", String::from_utf8_lossy(d.get(i + 1..i + 1 + l).unwrap_or(&[]))));
                i += 1 + l;
            }
            out.join(" ")
        }
        257 if len >= 2 => {
            let tl = d[1] as usize;
            format!("{} {} \"{}\"", d[0], String::from_utf8_lossy(d.get(2..2 + tl).unwrap_or(&[])), String::from_utf8_lossy(d.get(2 + tl..).unwrap_or(&[])))
        }
        _ => {
            let _ = u32_at;
            d.iter().map(|b| format!("{b:02x}")).collect()
        }
    }
}

pub fn lookup(server: &(String, u16), name: &str, qtype: &str) -> Result<Answer> {
    let Some(&(_, code)) = TYPES.iter().find(|x| x.0 == qtype) else { bail!("unknown record type {qtype}") };
    let id = (crate::apply::now() as u16) ^ (std::process::id() as u16);
    // Recursion desired.
    let mut q = header(id, 0x0100, [1, 0, 0, 0]);
    put_name(&mut q, name)?;
    q.extend(code.to_be_bytes());
    q.extend(1u16.to_be_bytes());
    let t = Instant::now();
    let r = exchange(server, &q)?;
    let ms = t.elapsed().as_millis();
    let an = u16_at(&r, 6)? as usize;
    let recs = records(&r)?
        .into_iter()
        .take(an)
        .map(|(owner, t, start, len)| {
            let ttl = r.get(start - 6..start - 2).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
            (owner + ".", type_name(t), ttl, rdata(&r, t, start, len))
        })
        .collect();
    Ok(Answer { rcode: rcode_name(r[3] & 0x0f), records: recs, ms })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(query_name("192.0.2.10"), ("10.2.0.192.in-addr.arpa".into(), Some("PTR")));
        assert!(query_name("2001:db8::1").0.starts_with("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"));
        assert_eq!(query_name("example.com."), ("example.com".into(), None));
    }
}
