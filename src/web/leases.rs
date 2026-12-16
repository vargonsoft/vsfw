//! Status > DHCP Leases: dnsmasq's leases, whether each host is online, and a
//! shortcut to turn a lease into a static mapping.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};
use std::net::Ipv4Addr;

pub const LEASE_FILE: &str = "/var/lib/misc/vsfw-dnsmasq.leases";

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Lease {
    /// Unix time the lease ends (0 = never).
    pub expires: u64,
    /// MAC address (IPv4) or client DUID (IPv6).
    pub id: String,
    pub ip: String,
    pub hostname: String,
    pub v6: bool,
}

/// dnsmasq lease file: IPv4 lines "expiry mac ip host clientid", then after a
/// "duid <server-duid>" line, IPv6 lines "expiry iaid ip host client-duid".
pub fn parse_leases(text: &str) -> Vec<Lease> {
    let mut v6 = false;
    let mut out = vec![];
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.first() == Some(&"duid") {
            v6 = true;
            continue;
        }
        if f.len() < 4 {
            continue;
        }
        let host = if f[3] == "*" { String::new() } else { f[3].to_string() };
        let id = if v6 { f.get(4).unwrap_or(&"").to_string() } else { f[1].to_ascii_lowercase() };
        out.push(Lease { expires: f[0].parse().unwrap_or(0), id, ip: f[2].to_string(), hostname: host, v6 });
    }
    out
}

fn in_net(ip: &str, cidr: &str) -> bool {
    let (Ok(a), Some((net, len))) = (ip.parse::<Ipv4Addr>(), parse_cidr4(cidr)) else { return false };
    let m = u32::from(netmask4(len));
    u32::from(a) & m == u32::from(net) & m
}

/// "in 3 h 12 min" / "expired"
pub(crate) fn remaining(expires: u64, now: u64) -> String {
    if expires == 0 {
        return "never".into();
    }
    if expires <= now {
        return "expired".into();
    }
    let s = expires - now;
    let (d, h, m) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    match (d, h) {
        (0, 0) => format!("in {} min", m.max(1)),
        (0, _) => format!("in {h} h {m} min"),
        _ => format!("in {d} d {h} h"),
    }
}

/// Neighbor table: address -> reachability ("REACHABLE", "STALE", ...).
fn neighbors() -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    let Ok(o) = std::process::Command::new("ip").args(["-j", "neigh", "show"]).output() else { return m };
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
    for n in v.as_array().into_iter().flatten() {
        if let (Some(dst), Some(st)) = (n["dst"].as_str(), n["state"].as_array().and_then(|s| s.first()).and_then(|s| s.as_str())) {
            m.insert(dst.to_string(), st.to_string());
        }
    }
    m
}

fn online_badge(state: Option<&String>) -> Markup {
    match state.map(|s| s.as_str()) {
        Some("REACHABLE" | "DELAY" | "PROBE" | "PERMANENT") => html! { span.badge.badge-ok { "Online" } },
        Some("STALE") => html! { span.badge.badge-muted title="Seen recently; no traffic in the last minutes." { "Idle" } },
        _ => html! { span.badge.badge-bad { "Offline" } },
    }
}

pub(super) fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn body(c: &Config) -> Markup {
    let leases = parse_leases(&std::fs::read_to_string(LEASE_FILE).unwrap_or_default());
    let neigh = neighbors();
    let now = crate::apply::now();
    let v4: Vec<&Lease> = leases.iter().filter(|l| !l.v6).collect();
    let v6: Vec<&Lease> = leases.iter().filter(|l| l.v6).collect();
    let iface_of = |ip: &str| c.lans().find(|i| in_net(ip, &i.ipv4)).cloned();
    let static_for = |mac: &str| {
        c.dhcp4.iter().find_map(|d| d.static_maps.iter().position(|m| m.mac == mac).map(|n| (d.interface.clone(), n)))
    };
    // Static mappings without a current lease are listed too.
    let unleased: Vec<(String, &StaticMap4)> = c
        .dhcp4
        .iter()
        .flat_map(|d| d.static_maps.iter().map(move |m| (d.interface.clone(), m)))
        .filter(|(_, m)| !v4.iter().any(|l| l.id == m.mac))
        .collect();
    html! {
        p.lead { "Addresses handed out by the DHCP server. Online means the host answered on the network within the last minute." }
        (panel_flush("IPv4 Leases", html! {
            div.table-wrap { table.table {
                thead { tr { th { "Status" } th { "IP address" } th { "MAC address" } th { "Hostname" } th { "Interface" } th { "Lease ends" } th.actions { "Actions" } } }
                tbody {
                    @if v4.is_empty() && unleased.is_empty() { (empty_row(7, "No leases.")) }
                    @for l in &v4 {
                        @let iface = iface_of(&l.ip);
                        @let st = static_for(&l.id);
                        tr {
                            td { (online_badge(neigh.get(&l.ip))) }
                            td.mono { (l.ip) }
                            td.mono { (super::maclookup::link(&l.id)) }
                            td { @if l.hostname.is_empty() { span.muted { "none" } } @else { (l.hostname) } }
                            td { @if let Some(i) = &iface { (i.label()) } }
                            td { (remaining(l.expires, now)) }
                            td.actions {
                                @match (&st, &iface) {
                                    (Some((ifid, n)), _) => a.btn.btn-default.btn-sm href={ "/services/dhcp/" (ifid) "/static/" (n) } { "Static mapping" },
                                    (None, Some(i)) => a.btn.btn-default.btn-sm href={ "/services/dhcp/" (i.id) "/static/new?mac=" (enc(&l.id)) "&ip=" (enc(&l.ip)) "&hostname=" (enc(&l.hostname)) } { "Add static mapping" },
                                    _ => {}
                                }
                            }
                        }
                    }
                    @for (ifid, m) in &unleased {
                        tr.disabled {
                            td { @if !m.ip.is_empty() { (online_badge(neigh.get(&m.ip))) } }
                            td.mono { @if m.ip.is_empty() { span.muted { "from the pool" } } @else { (m.ip) } }
                            td.mono { (m.mac) }
                            td { (m.hostname) }
                            td { (c.iface(ifid).map(|i| i.label()).unwrap_or_else(|| ifid.clone())) }
                            td { span.muted { "no lease (static)" } }
                            td.actions {
                                @if let Some(n) = c.dhcp4_for(ifid).and_then(|d| d.static_maps.iter().position(|x| x.mac == m.mac)) {
                                    a.btn.btn-default.btn-sm href={ "/services/dhcp/" (ifid) "/static/" (n) } { "Static mapping" }
                                }
                            }
                        }
                    }
                }
            } }
        }))
        @if !v6.is_empty() {
            (panel_flush("IPv6 Leases", html! {
                div.table-wrap { table.table {
                    thead { tr { th { "Status" } th { "IP address" } th { "Client DUID" } th { "Hostname" } th { "Lease ends" } } }
                    tbody {
                        @for l in &v6 {
                            tr {
                                td { (online_badge(neigh.get(&l.ip))) }
                                td.mono { (l.ip) }
                                td.mono.small { (l.id) }
                                td { (l.hostname) }
                                td { (remaining(l.expires, now)) }
                            }
                        }
                    }
                } }
            }))
        }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let b = tokio::task::spawn_blocking(move || body(&c)).await.unwrap_or_default();
    html(page(&ctx, &["Status", "DHCP Leases"], b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lease_file() {
        let t = "1797252157 02:00:5E:83:6f:f1 10.99.0.116 fwdevclient *\n1797252000 aa:bb:cc:dd:ee:ff 10.99.0.117 * 01:aa\nduid 00:01:00:01:2c:aa\n1797252100 1234 2001:db8::100 laptop 00:04:aa:bb\n";
        let v = parse_leases(t);
        assert_eq!(v.len(), 3);
        assert_eq!((v[0].id.as_str(), v[0].ip.as_str(), v[0].hostname.as_str(), v[0].v6), ("02:00:5e:83:6f:f1", "10.99.0.116", "fwdevclient", false));
        assert_eq!(v[1].hostname, "");
        assert!(v[2].v6 && v[2].id == "00:04:aa:bb");
        assert!(in_net("10.99.0.116", "10.99.0.1/24") && !in_net("10.98.0.1", "10.99.0.1/24"));
        assert_eq!(remaining(1000 + 3 * 3600 + 120, 1000), "in 3 h 2 min");
        assert_eq!(remaining(5, 10), "expired");
    }
}
