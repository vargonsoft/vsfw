//! Diagnostics > MAC Lookup: what a MAC address says about itself (vendor from the IEEE
//! registry, kind of address, special ranges, its IPv6 interface identifier) and all
//! the firewall knows about it: its own interfaces, DHCP static mappings and leases,
//! the ARP and NDP tables, WiFi clients and Client Usage.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};

/// The IEEE registry as Debian's ieee-data package installs it: the longest prefixes
/// (36 bits) first, so the most specific assignment wins.
const REGISTRY: &str = "/usr/share/ieee-data";
const FILES: [(&str, usize); 4] = [("oui36.csv", 9), ("iab.csv", 9), ("mam.csv", 7), ("oui.csv", 6)];

/// A MAC address from common spellings: aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff,
/// aabb.ccdd.eeff, aabbccddeeff. A prefix of 3 to 5 bytes is accepted too (vendor
/// lookup only).
pub fn parse_mac(s: &str) -> Option<Vec<u8>> {
    let hex: String = s.trim().chars().filter(|c| !matches!(c, ':' | '-' | '.' | ' ')).collect();
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) || hex.len() % 2 != 0 || !(6..=12).contains(&hex.len()) {
        return None;
    }
    Some((0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect())
}

pub fn fmt(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Vendor {
    /// MA-L (24-bit prefix), MA-M (28), MA-S or IAB (36).
    pub registry: String,
    pub prefix: String,
    pub name: String,
    pub address: String,
}

/// One CSV line: Registry,Assignment,Organization Name,Organization Address (quoted
/// fields may hold commas and doubled quotes).
fn csv(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut q, mut chars) = (vec![], String::new(), false, line.chars().peekable());
    while let Some(c) = chars.next() {
        match (c, q) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => q = !q,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// The registered owner of the address's prefix, from `dir`. None when the prefix is
/// not registered (or the registry is not installed).
pub fn vendor_in(dir: &str, mac: &[u8]) -> Option<Vendor> {
    let hex: String = mac.iter().map(|x| format!("{x:02X}")).collect();
    for (file, digits) in FILES {
        if hex.len() < digits {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(format!("{dir}/{file}")) else { continue };
        let want = &hex[..digits];
        for line in text.lines().skip(1) {
            let f = csv(line);
            if f.len() >= 3 && f[1].eq_ignore_ascii_case(want) {
                let prefix = format!("{}/{}", fmt(&(0..digits.div_ceil(2)).map(|i| u8::from_str_radix(&format!("{:0<2}", &want[2 * i..(2 * i + 2).min(digits)]), 16).unwrap_or(0)).collect::<Vec<_>>()), digits * 4);
                return Some(Vendor { registry: f[0].clone(), prefix, name: f[2].trim().to_string(), address: f.get(3).map(|a| a.trim().to_string()).unwrap_or_default() });
            }
        }
    }
    None
}

/// Vendor names of many MAC addresses, reading the registry once; kept in memory until
/// the registry changes. Without those that are not registered.
pub fn vendor_names(macs: &std::collections::BTreeSet<String>) -> std::collections::HashMap<String, String> {
    type Cache = (Option<std::time::SystemTime>, std::collections::HashMap<String, String>);
    static CACHE: std::sync::Mutex<Option<Cache>> = std::sync::Mutex::new(None);
    let stamp = std::fs::metadata(format!("{REGISTRY}/oui.csv")).and_then(|m| m.modified()).ok();
    let mut g = CACHE.lock().unwrap();
    let cache = match &mut *g {
        Some(c) if c.0 == stamp => c,
        g => g.insert((stamp, Default::default())),
    };
    let new: Vec<&String> = macs.iter().filter(|m| !cache.1.contains_key(*m)).collect();
    if !new.is_empty() {
        let found = vendor_names_in(REGISTRY, &new);
        for m in new {
            cache.1.insert(m.clone(), found.get(m).cloned().unwrap_or_default());
        }
    }
    macs.iter().filter_map(|m| cache.1.get(m).filter(|v| !v.is_empty()).map(|v| (m.clone(), v.clone()))).collect()
}

fn vendor_names_in(dir: &str, macs: &[&String]) -> std::collections::HashMap<String, String> {
    // Locally administered addresses have no vendor.
    let mut left: Vec<(&String, String)> = macs.iter().filter(|m| !crate::devices::is_private(m)).map(|m| (*m, m.replace(':', "").to_ascii_uppercase())).collect();
    let mut out = std::collections::HashMap::new();
    for (file, digits) in FILES {
        if left.is_empty() {
            break;
        }
        let Ok(text) = std::fs::read_to_string(format!("{dir}/{file}")) else { continue };
        let want: std::collections::HashSet<&str> = left.iter().filter_map(|x| x.1.get(..digits)).collect();
        // Registry,Assignment,...: only the lines looked for are taken apart.
        let names: std::collections::HashMap<String, String> = text
            .lines()
            .filter(|l| l.split(',').nth(1).is_some_and(|a| want.contains(a)))
            .map(csv)
            .filter(|f| f.len() >= 3)
            .map(|f| (f[1].clone(), f[2].trim().to_string()))
            .collect();
        left.retain(|(m, hex)| match hex.get(..digits).and_then(|p| names.get(p)) {
            Some(n) => {
                out.insert(m.to_string(), n.clone());
                false
            }
            None => true,
        });
    }
    out
}

/// A MAC address shown on another page, linked to its lookup.
pub fn link(mac: &str) -> Markup {
    html! { a.mac-link href={ "/diagnostics/mac?mac=" (mac) } title="MAC Lookup: vendor and all the firewall knows about it" { (mac) } }
}

pub fn registry_installed() -> bool {
    std::path::Path::new(&format!("{REGISTRY}/oui.csv")).exists()
}

/// What the address's own bits and well-known ranges say.
pub fn facts(mac: &[u8]) -> Vec<(String, String)> {
    let mut f = vec![];
    let multicast = mac[0] & 1 == 1;
    let local = mac[0] & 2 == 2;
    let full = mac.len() == 6;
    if full && mac.iter().all(|b| *b == 0xff) {
        f.push(("Kind".into(), "Broadcast: every device on the network segment.".into()));
        return f;
    }
    if full && mac.iter().all(|b| *b == 0) {
        f.push(("Kind".into(), "All zeros: not a real address (a placeholder, or a device that has not been given one).".into()));
        return f;
    }
    f.push(("Kind".into(), if multicast { "Multicast (group): received by many devices, never the sender's own address." } else { "Unicast: one device's network interface." }.into()));
    f.push((
        "Assigned".into(),
        if local {
            "Locally administered: set by software, not by the maker. Phones and computers use random (private) addresses, often one per network; virtual machines, containers and VPNs make their own. The vendor registry does not cover these."
        } else {
            "Universally administered: given by the maker, from its registered prefix."
        }
        .into(),
    ));
    match mac {
        [0x01, 0x00, 0x5e, b, c, d, ..] if full => f.push(("Range".into(), format!("IPv4 multicast: group 224-239.{}.{c}.{d} (the low 23 bits of the group address).", b & 0x7f))),
        [0x33, 0x33, a, b, c, d, ..] if full => f.push(("Range".into(), format!("IPv6 multicast: group ff..::{:02x}{:02x}:{:02x}{:02x} (the low 32 bits of the group address).", a, b, c, d))),
        [0x00, 0x00, 0x5e, 0x00, 0x01, id, ..] => f.push(("Range".into(), format!("VRRP (IPv4) virtual router {id}: a shared gateway address of routers that stand in for each other."))),
        [0x00, 0x00, 0x5e, 0x00, 0x02, id, ..] => f.push(("Range".into(), format!("VRRP (IPv6) virtual router {id}."))),
        [0x01, 0x80, 0xc2, 0x00, 0x00, x, ..] if full => f.push((
            "Range".into(),
            match x {
                0x00 => "Spanning tree (STP) between switches.".into(),
                0x02 => "Slow protocols: link aggregation (LACP) and OAM.".into(),
                0x03 => "802.1X port authentication (EAPOL).".into(),
                0x0e => "LLDP: devices announcing themselves to their neighbors.".into(),
                _ => "IEEE 802.1 link-local group: switches do not forward it.".into(),
            },
        )),
        [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc, ..] => f.push(("Range".into(), "CDP and other discovery protocols of one switch maker.".into())),
        _ => {}
    }
    if full && !multicast {
        // Modified EUI-64: the universal/local bit flipped, ff:fe in the middle.
        let iid = [mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]];
        let g = |i: usize| u16::from_be_bytes([iid[i], iid[i + 1]]);
        let ll = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, g(0), g(2), g(4), g(6));
        f.push(("IPv6 (EUI-64)".into(), format!("Interface identifier {:x}:{:x}:{:x}:{:x}; link-local address {ll}. Devices that form IPv6 addresses from their MAC address (many routers, printers, older systems) use it; most phones and computers use random identifiers instead.", g(0), g(2), g(4), g(6))));
    }
    f
}

/// A DHCPv6 client DUID that holds this MAC address (DUID-LLT or DUID-LL, Ethernet).
pub(super) fn duid_has(duid: &str, mac: &[u8]) -> bool {
    let d: String = duid.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase();
    let m: String = mac.iter().map(|x| format!("{x:02x}")).collect();
    (d.starts_with("00010001") && d.len() == 28 && d.ends_with(&m)) || (d.starts_with("00030001") && d.len() == 20 && d.ends_with(&m))
}

fn local(c: &Config, mac: &[u8]) -> Markup {
    let m = fmt(mac);
    let now = crate::apply::now();
    let label = |dev: &str| c.interfaces.iter().find(|i| i.device == dev).map(|i| i.label()).unwrap_or_default();
    // The firewall's own interfaces.
    let own: Vec<(String, String)> = std::process::Command::new("ip")
        .args(["-j", "link", "show"])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter(|l| l["address"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(&m)))
        .map(|l| (l["ifname"].as_str().unwrap_or("").to_string(), l["operstate"].as_str().unwrap_or("").to_lowercase()))
        .collect();
    let maps: Vec<(&Dhcp4, &StaticMap4)> = c.dhcp4.iter().flat_map(|d| d.static_maps.iter().map(move |s| (d, s))).filter(|(_, s)| s.mac.eq_ignore_ascii_case(&m)).collect();
    let leases: Vec<super::leases::Lease> = std::fs::read_to_string(super::leases::LEASE_FILE)
        .map(|t| super::leases::parse_leases(&t))
        .unwrap_or_default()
        .into_iter()
        .filter(|l| if l.v6 { duid_has(&l.id, mac) } else { l.id.eq_ignore_ascii_case(&m) })
        .collect();
    let neigh: Vec<(String, String, String)> = ["-4", "-6"]
        .iter()
        .flat_map(|fam| {
            std::process::Command::new("ip")
                .args(["-j", fam, "neigh", "show"])
                .output()
                .ok()
                .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default()
        })
        .filter(|n| n["lladdr"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(&m)))
        .map(|n| (n["dst"].as_str().unwrap_or("").to_string(), n["dev"].as_str().unwrap_or("").to_string(), n["state"].as_array().and_then(|s| s.first()).and_then(|s| s.as_str()).unwrap_or("").to_lowercase()))
        .collect();
    let wifi: Vec<super::wireless::Station> = super::wireless::all_stations(c).into_iter().filter(|s| s.mac.eq_ignore_ascii_case(&m)).collect();
    let usage = crate::usage::Usage::load(&crate::usage::usage_file());
    let used = usage.devices.get(&m);
    let day = usage.totals(86400, now).into_iter().find(|r| r.0 == &m).map(|r| (r.2, r.3));
    let nothing = own.is_empty() && maps.is_empty() && leases.is_empty() && neigh.is_empty() && wifi.is_empty() && used.is_none();
    html! {
        @if nothing {
            p.muted { "The firewall knows nothing else about this address: it is not one of its own, has no DHCP mapping or lease, is not in the ARP or NDP table, is not a WiFi client, and has no counted traffic." }
        }
        @if !own.is_empty() {
            h3 { "The firewall's own interface" }
            ul { @for (dev, state) in &own { li { (label(dev)) " " span.mono { (dev) } " (" (state) ")" } } }
        }
        @if !maps.is_empty() {
            h3 { "DHCP static mappings" }
            div.table-wrap { table.table {
                thead { tr { th { "Interface" } th { "IP address" } th { "Host name" } th { "Description" } } }
                tbody { @for (d, s) in &maps { tr {
                    td { a href={ "/services/dhcp/" (d.interface) } { (c.iface(&d.interface).map(|i| i.label()).unwrap_or_else(|| d.interface.clone())) } }
                    td.mono { (s.ip) } td { (s.hostname) } td { (s.description) }
                } } }
            } }
        }
        @if !leases.is_empty() {
            h3 { "DHCP leases" }
            div.table-wrap { table.table {
                thead { tr { th { "Address" } th { "Host name" } th { "Ends" } } }
                tbody { @for l in &leases { tr {
                    td.mono { (l.ip) @if l.v6 { " " span.badge.badge-muted { "DHCPv6" } } }
                    td { (l.hostname) }
                    td { @if l.expires == 0 { "never" } @else { "in " (super::leases::remaining(l.expires, now)) } }
                } } }
            } }
        }
        @if !neigh.is_empty() {
            h3 { "ARP and NDP tables (addresses in use now)" }
            div.table-wrap { table.table {
                thead { tr { th { "Address" } th { "Interface" } th { "State" } } }
                tbody { @for (ip, dev, state) in &neigh { tr {
                    td.mono { (ip) } td { (label(dev)) " " span.muted.small { (dev) } } td { (state) }
                } } }
            } }
        }
        @if !wifi.is_empty() {
            h3 { "WiFi client" }
            ul { @for s in &wifi { li { "On " span.mono { (s.device) } ", signal " (s.signal) ", connected " (s.connected / 60) " min" } } }
        }
        @if let Some(d) = used {
            h3 { "Client Usage" }
            p {
                "Last counted " (super::backup::when(d.last_seen)) "."
                @if let Some((dn, up)) = day { " Last 24 hours: " (super::usage::bytes(dn)) " down, " (super::usage::bytes(up)) " up." }
                " " a href="/status/usage" { "Client Usage" }
            }
            @if !d.addrs.is_empty() {
                p { "Addresses seen: " @for (i, (a, _)) in d.addrs.iter().rev().enumerate() { @if i > 0 { ", " } span.mono { (a) } } }
            }
        }
    }
}

#[derive(serde::Deserialize, Default)]
pub struct Q {
    #[serde(default)]
    mac: String,
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>, q: axum::extract::Query<Q>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let input = q.mac.trim().to_string();
    let body = tokio::task::spawn_blocking(move || {
        let parsed = (!input.is_empty()).then(|| parse_mac(&input));
        let installed = registry_installed();
        html! {
            form method="get" action="/diagnostics/mac" {
                (panel("MAC address", html! {
                    div.form-row {
                        label for="mac" { "MAC address" }
                        div.field {
                            input #mac.mono type="text" name="mac" value=(input) placeholder="aa:bb:cc:dd:ee:ff" autofocus;
                            (help("Any common spelling (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff), or the first 3 to 5 bytes for the vendor only."))
                        }
                    }
                }))
                div.form-actions { button.btn.btn-primary type="submit" { "Look up" } }
            }
            @match &parsed {
                Some(None) => div.alert.alert-danger { "Not a MAC address: " (input) },
                Some(Some(mac)) => {
                    @let v = vendor_in(REGISTRY, mac);
                    (panel(&format!("{}{}", fmt(mac), if mac.len() < 6 { " (prefix)" } else { "" }), html! {
                        table.table.kv { tbody {
                            tr { th { "Vendor" } td {
                                @if let Some(v) = &v {
                                    strong { (v.name) } br;
                                    @if !v.address.is_empty() { span.muted { (v.address) } br; }
                                    span.small.muted { "Prefix " span.mono { (v.prefix) } " (" (v.registry) ", IEEE registry)" }
                                } @else if mac[0] & 2 == 2 {
                                    span.muted { "None: a locally administered address is not registered to a vendor (see below)." }
                                } @else if !installed {
                                    span.muted { "Unknown: the IEEE vendor registry (Debian package ieee-data) is not installed." }
                                } @else {
                                    span.muted { "Not in the IEEE registry: an unregistered or very new prefix, or an address that was made up." }
                                }
                            } }
                            @for (k, t) in facts(mac) { tr { th { (k) } td { (t) } } }
                        } }
                    }))
                    @if mac.len() == 6 {
                        (panel("What the firewall knows about it", html! {
                            (local(&c, mac))
                            @if mac[0] & 1 == 0 { p { a href={ "/status/devices/" (fmt(mac)) } { "Device details: name, icon, history" } } }
                        }))
                    }
                }
                None => {}
            }
            @if installed {
                p.help { "Vendors: the IEEE registry from Debian's ieee-data package, updated with the system's updates." }
            }
        }
    })
    .await
    .unwrap_or_default();
    html(page(&ctx, &["Diagnostics", "MAC Lookup"], body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spellings() {
        let want = Some(vec![0xbc, 0x24, 0x11, 0x00, 0x00, 0x01]);
        for s in ["bc:24:11:00:00:01", "BC-24-11-00-00-01", "bc24.1100.0001", "bc2411000001", " bc:24:11:00:00:01 "] {
            assert_eq!(parse_mac(s), want, "{s}");
        }
        assert_eq!(parse_mac("bc:24:11"), Some(vec![0xbc, 0x24, 0x11]));
        for bad in ["bc:24", "bc:24:11:00:00:01:00", "zz:24:11:00:00:01", "bc:24:1", ""] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn registry_lookup() {
        let d = std::env::temp_dir().join(format!("vsfw-oui-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("oui.csv"), "Registry,Assignment,Organization Name,Organization Address\nMA-L,BC2411,Proxmox Server Solutions GmbH,\"Bräuhausgasse 37, Vienna  AT 1050 \"\nMA-L,70B3D5,IEEE Registration Authority,\"445 Hoes Lane Piscataway NJ US 08554 \"\n").unwrap();
        std::fs::write(d.join("oui36.csv"), "Registry,Assignment,Organization Name,Organization Address\nMA-S,70B3D5F2C,\"Example \"\"Sensors\"\", Inc.\",Somewhere\n").unwrap();
        std::fs::write(d.join("mam.csv"), "Registry,Assignment,Organization Name,Organization Address\n").unwrap();
        let dir = d.to_str().unwrap();
        let v = vendor_in(dir, &parse_mac("bc:24:11:00:00:01").unwrap()).unwrap();
        assert_eq!((v.registry.as_str(), v.prefix.as_str(), v.name.as_str(), v.address.as_str()), ("MA-L", "bc:24:11/24", "Proxmox Server Solutions GmbH", "Bräuhausgasse 37, Vienna  AT 1050"));
        // The 36-bit assignment wins over the 24-bit block it is part of.
        let v = vendor_in(dir, &parse_mac("70:b3:d5:f2:c1:23").unwrap()).unwrap();
        assert_eq!((v.registry.as_str(), v.prefix.as_str(), v.name.as_str()), ("MA-S", "70:b3:d5:f2:c0/36", "Example \"Sensors\", Inc."));
        assert_eq!(vendor_in(dir, &parse_mac("70:b3:d5:00:00:01").unwrap()).unwrap().registry, "MA-L");
        assert!(vendor_in(dir, &parse_mac("00:11:22:33:44:55").unwrap()).is_none());
        let macs: Vec<String> = ["bc:24:11:00:00:01", "70:b3:d5:f2:c1:23", "00:11:22:33:44:55", "0a:24:11:00:00:01"].map(String::from).to_vec();
        let n = vendor_names_in(dir, &macs.iter().collect::<Vec<_>>());
        assert_eq!((n.len(), n[&macs[0]].as_str(), n[&macs[1]].as_str()), (2, "Proxmox Server Solutions GmbH", "Example \"Sensors\", Inc."));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn address_facts() {
        let get = |m: &str, k: &str| facts(&parse_mac(m).unwrap()).into_iter().find(|f| f.0 == k).map(|f| f.1).unwrap_or_default();
        assert!(get("0a:00:00:00:00:01", "Assigned").starts_with("Locally administered"));
        assert!(get("bc:24:11:00:00:01", "Assigned").starts_with("Universally"));
        assert!(get("bc:24:11:00:00:01", "IPv6 (EUI-64)").contains("fe80::be24:11ff:fe00:1"));
        assert!(get("01:00:5e:7f:00:fb", "Range").contains("224-239.127.0.251"));
        assert!(get("33:33:00:00:00:01", "Range").starts_with("IPv6 multicast"));
        assert!(get("00:00:5e:00:01:07", "Range").contains("virtual router 7"));
        assert!(get("01:80:c2:00:00:0e", "Range").starts_with("LLDP"));
        assert!(get("ff:ff:ff:ff:ff:ff", "Kind").starts_with("Broadcast"));
        assert!(duid_has("00:01:00:01:2c:5e:11:22:bc:24:11:00:00:01", &parse_mac("bc:24:11:00:00:01").unwrap()));
        assert!(duid_has("00030001bc2411000001", &parse_mac("bc:24:11:00:00:01").unwrap()));
        assert!(!duid_has("0004aabbccddeeff00112233445566778899", &parse_mac("bc:24:11:00:00:01").unwrap()));
    }
}
