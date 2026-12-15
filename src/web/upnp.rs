//! Status > UPnP Mappings: the port mappings clients made through UPnP, NAT-PMP
//! and PCP, from miniupnpd's lease file.

use super::leases::{parse_leases, remaining, LEASE_FILE};
use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq)]
pub struct Mapping {
    /// TCP or UDP.
    pub proto: String,
    pub ext_port: u16,
    pub int_addr: Ipv4Addr,
    pub int_port: u16,
    /// Unix time the mapping ends (0 = no end).
    pub expires: u64,
    pub description: String,
}

/// miniupnpd lease file: one "PROTO:EPORT:IADDR:IPORT:EXPIRES:DESCRIPTION" per line
/// (the description may contain colons). Malformed lines are skipped.
pub fn parse_mappings(text: &str) -> Vec<Mapping> {
    let mut out: Vec<Mapping> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.splitn(6, ':');
            let proto = f.next()?.trim().to_ascii_uppercase();
            if proto != "TCP" && proto != "UDP" {
                return None;
            }
            Some(Mapping {
                proto,
                ext_port: f.next()?.parse().ok()?,
                int_addr: f.next()?.parse().ok()?,
                int_port: f.next()?.parse().ok()?,
                expires: f.next()?.parse().ok()?,
                description: f.next().unwrap_or("").trim().to_string(),
            })
        })
        .collect();
    out.sort_by_key(|m| (m.int_addr, m.int_port, m.proto.clone(), m.ext_port));
    out
}

/// The name of a LAN address: its DHCP lease's host name, else its static mapping's.
fn host_names(c: &Config) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for d in &c.dhcp4 {
        for s in d.static_maps.iter().filter(|s| !s.ip.is_empty() && !s.hostname.is_empty()) {
            m.insert(s.ip.clone(), s.hostname.clone());
        }
    }
    for l in parse_leases(&std::fs::read_to_string(LEASE_FILE).unwrap_or_default()) {
        if !l.v6 && !l.hostname.is_empty() {
            m.insert(l.ip, l.hostname);
        }
    }
    m
}

/// miniupnpd's lease file (`UPNP_LEASES`), found under the web interface's state directory.
fn lease_path(state_dir: &std::path::Path) -> std::path::PathBuf {
    let name = std::path::Path::new(crate::confgen::misc::UPNP_LEASES).file_name().unwrap_or_default();
    state_dir.join(name)
}

fn body(c: &Config, state_dir: &std::path::Path) -> Markup {
    let maps = parse_mappings(&std::fs::read_to_string(lease_path(state_dir)).unwrap_or_default());
    let names = host_names(c);
    let now = crate::apply::now();
    let wan = c.iface(&c.upnp.ext_interface).map(|i| i.label()).unwrap_or_else(|| c.upnp.ext_interface.clone());
    html! {
        p.lead {
            "Ports opened on " (wan) " at the request of clients (UPnP, NAT-PMP and PCP). "
            "Clients renew their mappings while they need them; each ends at the time shown. "
            a href="/services/upnp" { "Settings" }
        }
        @if !c.upnp.enabled {
            div.alert.alert-info { "UPnP and NAT-PMP are off. Mappings listed below are left over and no longer forwarded." }
        }
        (panel_flush(&format!("Mappings ({})", maps.len()), html! {
            div.table-wrap { table.table {
                thead { tr { th { "Client" } th { "Protocol" } th { "External port" } th { "Internal port" } th { "Description" } th { "Ends" } } }
                tbody {
                    @if maps.is_empty() { (empty_row(6, "No mappings.")) }
                    @for m in &maps {
                        @let ip = m.int_addr.to_string();
                        tr {
                            td {
                                @if let Some(n) = names.get(&ip) { (n) br; span.mono.muted.small { (ip) } }
                                @else { span.mono { (ip) } }
                            }
                            td { (m.proto) }
                            td.mono { (m.ext_port) }
                            td.mono { (m.int_port) }
                            td { (m.description) }
                            td.nowrap { (remaining(m.expires, now)) }
                        }
                    }
                }
            } }
        }))
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let dir = st.state_dir().to_path_buf();
    let b = tokio::task::spawn_blocking(move || body(&c, &dir)).await.unwrap_or_default();
    html(page(&ctx, &["Status", "UPnP Mappings"], b))
}

/// Number of current mappings, for the settings page.
pub fn count(state_dir: &std::path::Path) -> usize {
    parse_mappings(&std::fs::read_to_string(lease_path(state_dir)).unwrap_or_default()).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lease_lines() {
        let t = "UDP:41648:192.168.50.154:41641:1797298134:NAT-PMP 41641 UDP\n\
                 TCP:8080:192.168.50.20:80:0:web: test: colons\n\
                 garbage\n\
                 UDP:1:2001:db8::1:1:0:v6 is skipped\n\
                 TCP:443:192.168.50.20:443:1797298000:PCP MAP abc\n";
        let v = parse_mappings(t);
        assert_eq!(v.len(), 3);
        // Sorted by internal address, then internal port.
        assert_eq!((v[0].int_addr.to_string(), v[0].int_port, v[0].ext_port), ("192.168.50.20".into(), 80, 8080));
        assert_eq!(v[0].description, "web: test: colons");
        assert_eq!(v[0].expires, 0);
        assert_eq!(v[1].int_port, 443);
        assert_eq!((v[2].proto.as_str(), v[2].ext_port, v[2].description.as_str()), ("UDP", 41648, "NAT-PMP 41641 UDP"));
    }
}
