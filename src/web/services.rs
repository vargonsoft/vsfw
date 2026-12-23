//! Services: DHCP, DHCPv6 & RA, DNS forwarder, Dynamic DNS, UPnP.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

fn edit_link(href: String) -> Markup {
    html! { a.icon-btn href=(href) title="Edit" { (PreEscaped(ICON_EDIT)) } }
}

fn del_btn(action: String, what: &str) -> Markup {
    post_btn(&action, ICON_DELETE, "Delete", "danger", Some(&format!("Delete this {what}?")))
}

fn lookup<T: Clone + Default>(list: &[T], idx: &str) -> Option<T> {
    match parse_idx(idx)? {
        Idx::New => Some(T::default()),
        Idx::At(i) => list.get(i).cloned(),
    }
}

fn put<T>(list: &mut Vec<T>, idx: &Idx, item: T) -> Result<(), Vec<String>> {
    match idx {
        Idx::New => list.push(item),
        Idx::At(i) => *list.get_mut(*i).ok_or(vec!["The entry does not exist.".to_string()])? = item,
    }
    Ok(())
}

fn remove<T>(list: &mut Vec<T>, i: usize) -> Result<(), Vec<String>> {
    if i >= list.len() {
        return Err(vec!["The entry does not exist.".into()]);
    }
    list.remove(i);
    Ok(())
}

pub(crate) async fn after(st: &S, s: &Sess, r: Result<(), Vec<String>>, to: &str, ok: &str) -> Response {
    match r {
        Ok(()) => back(st, s, to, "success", ok),
        Err(e) => back(st, s, to, "danger", e.join("\n")),
    }
}

// ---------- DHCP ----------

fn lan_tabs(c: &Config, base: &str, active: &str) -> Markup {
    let items: Vec<(String, String)> = c.lans().map(|i| (i.label(), format!("{base}/{}", i.id))).collect();
    let refs: Vec<(&str, &str)> = items.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    tabs(&refs, active)
}

async fn first_lan(st: &S, base: &str) -> Response {
    let c = st.config().await;
    let id = c.lans().next().map(|i| i.id.clone()).unwrap_or_default();
    Redirect::to(&format!("{base}/{id}")).into_response()
}

pub async fn dhcp_first(State(st): State<S>) -> Response {
    first_lan(&st, "/services/dhcp").await
}

pub async fn dhcp6_first(State(st): State<S>) -> Response {
    first_lan(&st, "/services/dhcpv6").await
}

/// The interface's DHCP server settings, or a fresh disabled one with a range guessed from its subnet.
fn dhcp4_of(c: &Config, i: &Interface) -> Dhcp4 {
    c.dhcp4_for(&i.id).cloned().unwrap_or_else(|| {
        let mut d = Dhcp4 { interface: i.id.clone(), enabled: false, ..Dhcp4::default() };
        if let Some((ip, len)) = parse_cidr4(&i.ipv4).filter(|(_, l)| *l <= 24) {
            let net = u32::from(network4(ip, len));
            d.range_start = std::net::Ipv4Addr::from(net + 100).to_string();
            d.range_end = std::net::Ipv4Addr::from(net + 199).to_string();
        }
        d
    })
}

fn dhcp4_mut<'a>(c: &'a mut Config, id: &str) -> &'a mut Dhcp4 {
    if c.dhcp4_for(id).is_none() {
        let i = c.iface(id).cloned().unwrap_or_default();
        let d = dhcp4_of(c, &i);
        c.dhcp4.push(d);
    }
    c.dhcp4.iter_mut().find(|d| d.interface == id).unwrap()
}

fn dhcp6_mut<'a>(c: &'a mut Config, id: &str) -> &'a mut Dhcp6 {
    if c.dhcp6_for(id).is_none() {
        c.dhcp6.push(Dhcp6 { interface: id.to_string(), ..Dhcp6::default() });
    }
    c.dhcp6.iter_mut().find(|d| d.interface == id).unwrap()
}

fn dhcp_form(c: &Config, i: &Interface, d: &Dhcp4, errs: &[String]) -> Markup {
    let base = format!("/services/dhcp/{}", i.id);
    html! {
        (lan_tabs(c, "/services/dhcp", &base))
        (errors(errs))
        @if i.net4().is_none() { div.alert.alert-info { (i.label()) " has no static IPv4 address. A DHCP server requires one. " a href={ "/interfaces/" (i.id) } { "Configure the interface" } } }
        form method="post" {
            (panel(&format!("DHCP Server on {} ({})", i.label(), i.ipv4), html! {
                (check_field("Enable", "enabled", d.enabled, &format!("Enable the DHCP server on {}", i.label()), ""))
                (text_field("Range start", "range_start", &d.range_start, ""))
                (text_field("Range end", "range_end", &d.range_end, ""))
                (number_field("Lease time (seconds)", "lease_secs", d.lease_secs, "Default lease duration. Example: 86400 (one day)."))
                (textarea_field_link("DNS servers", "dns_servers", &d.dns_servers.join("\n"), 3,
                    "IPv4 DNS servers sent to clients. When blank, the firewall's own address is sent. IPv6 DNS servers are set on the DHCPv6 page:",
                    ("IPv6 DNS servers", &format!("/services/dhcpv6/{}#row-dns_servers", i.id))))
                (text_field("Domain name", "domain", &d.domain, "Domain name sent to clients. When blank, the system domain is used."))
                (text_field("Domain search list", "domain_search", &d.domain_search.join(", "), "Comma-separated list of domains."))
            }))
            (panel("Network Boot (PXE)", html! {
                (check_field("Enable", "pxe_enabled", d.pxe_enabled, "Enable network booting", "When disabled, no boot options are sent. The settings below are retained."))
                (text_field("TFTP server", "pxe_server", &d.pxe_server, "IPv4 address of the TFTP server that holds the boot files."))
                (text_field("BIOS boot file", "pxe_bios", &d.pxe_bios, ""))
                (text_field("UEFI 32-bit boot file", "pxe_uefi32", &d.pxe_uefi32, ""))
                (text_field("UEFI 64-bit boot file", "pxe_uefi64", &d.pxe_uefi64, ""))
                (text_field("ARM64 UEFI boot file", "pxe_arm64", &d.pxe_arm64, ""))
            }))
            (save_bar(""))
        }
        (panel_flush("Static Mappings", html! {
            table.table {
                thead { tr { th { "MAC address" } th { "IP address" } th { "Hostname" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if d.static_maps.is_empty() { (empty_row(5, "No static mappings are defined.")) }
                    @for (n, m) in d.static_maps.iter().enumerate() {
                        tr {
                            td.mono { (m.mac) } td.mono { (m.ip) } td { (m.hostname) }
                            td { (m.description) @if !m.dns_servers.is_empty() { span.muted { " · DNS " (m.dns_servers.join(", ")) } } }
                            td.actions { (edit_link(format!("{base}/static/{n}"))) (del_btn(format!("{base}/static/{n}/delete"), "mapping")) }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href={ (base) "/static/new" } { (PreEscaped(ICON_ADD)) " Add static mapping" } }
    }
}

pub async fn dhcp(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id).filter(|i| !i.is_wan()) else { return not_found() };
    html(page(&ctx, &["Services", "DHCP Server", &i.label()], dhcp_form(&c, i, &dhcp4_of(&c, i), &[])))
}

pub async fn dhcp_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let dns = flist(&f, "dns_servers");
            if dns.iter().any(|d| !is_ipv4(d)) {
                e.push("DNS servers must be IPv4 addresses.".into());
            }
            let pxe = fget(&f, "pxe_server");
            if !pxe.is_empty() && !is_ipv4(&pxe) {
                e.push("TFTP server must be an IPv4 address.".into());
            }
            if fon(&f, "pxe_enabled") && pxe.is_empty() {
                e.push("Network booting requires a TFTP server address.".into());
            }
            let lease = fnum(&f, "lease_secs").unwrap_or(0);
            if lease < 120 {
                e.push("Lease time must be at least 120 seconds.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                return Err(vec!["A DHCP server can run only on a LAN interface.".into()]);
            }
            let d = dhcp4_mut(c, &id);
            d.enabled = fon(&f, "enabled");
            d.range_start = fget(&f, "range_start");
            d.range_end = fget(&f, "range_end");
            d.lease_secs = lease;
            d.dns_servers = dns;
            d.domain = fget(&f, "domain");
            d.domain_search = flist(&f, "domain_search");
            d.pxe_enabled = fon(&f, "pxe_enabled");
            d.pxe_server = pxe;
            d.pxe_bios = fget(&f, "pxe_bios");
            d.pxe_uefi32 = fget(&f, "pxe_uefi32");
            d.pxe_uefi64 = fget(&f, "pxe_uefi64");
            d.pxe_arm64 = fget(&f, "pxe_arm64");
            let d = d.clone();
            e.extend(validate_dhcp4(c, &d));
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    let to = format!("/services/dhcp/{id}");
    match r {
        Ok(()) => back(&st, &s, &to, "success", "DHCP settings saved."),
        Err(e) => back(&st, &s, &to, "danger", e.join("\n")),
    }
}

fn static4_form(m: &StaticMap4, errs: &[String], cancel: &str) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Static DHCP Mapping", html! {
                (text_field("MAC address", "mac", &m.mac, "Format: aa:bb:cc:dd:ee:ff."))
                (text_field("IP address", "ip", &m.ip, "Reserved IPv4 address. When blank, an address is assigned from the pool."))
                (text_field("Hostname", "hostname", &m.hostname, "Hostname registered in the DNS forwarder."))
                (text_field("Description", "description", &m.description, ""))
                (text_field("DNS servers", "dns_servers", &m.dns_servers.join(", "), "DNS servers sent to this client only. When blank, the pool's DNS servers are sent."))
                (number_field("Lease time (seconds)", "lease_secs", m.lease_secs, "Lease duration for this client. 0 uses the pool's lease time."))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn static4_edit(
    State(st): State<S>,
    Extension(s): Extension<Sess>,
    Path((id, idx)): Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id) else { return not_found() };
    match lookup(&dhcp4_of(&c, i).static_maps, &idx) {
        Some(mut m) => {
            // New mapping from Status > DHCP Leases: start from the lease.
            if idx == "new" {
                let g = |k: &str| q.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
                (m.mac, m.ip, m.hostname) = (g("mac"), g("ip"), g("hostname"));
            }
            html(page(&ctx, &["Services", "DHCP Server", &i.label(), "Static Mapping"], static4_form(&m, &[], &format!("/services/dhcp/{id}"))))
        }
        None => not_found(),
    }
}

pub async fn static4_save(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, idx)): Path<(String, String)>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let m = StaticMap4 {
        mac: fget(&f, "mac").to_ascii_lowercase(),
        ip: fget(&f, "ip"),
        hostname: fget(&f, "hostname"),
        description: fget(&f, "description"),
        dns_servers: flist(&f, "dns_servers"),
        lease_secs: fnum(&f, "lease_secs").unwrap_or(0),
    };
    let to = format!("/services/dhcp/{id}");
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            if !is_mac(&m.mac) {
                e.push("MAC address must use the format aa:bb:cc:dd:ee:ff.".into());
            }
            if !m.ip.is_empty() && !is_ipv4(&m.ip) {
                e.push("Invalid IP address.".into());
            }
            if let (false, Some(net)) = (m.ip.is_empty(), c.iface(&id).and_then(|i| i.net4())) {
                if is_ipv4(&m.ip) && !in_net4(&m.ip, &net) {
                    e.push(format!("{} is outside the interface subnet {net}.", m.ip));
                }
            }
            if !m.hostname.is_empty() && !is_hostname(&m.hostname) {
                e.push("Hostname must contain only letters, digits and hyphens.".into());
            }
            if m.dns_servers.iter().any(|d| !is_ipv4(d)) {
                e.push("DNS servers must be IPv4 addresses.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("A DHCP server can run only on a LAN interface.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            let d = dhcp4_mut(c, &id);
            if d.static_maps.iter().enumerate().any(|(j, x)| x.mac == m.mac && !matches!(idx, Idx::At(i) if i == j)) {
                return Err(vec!["The MAC address is already assigned to another mapping.".into()]);
            }
            put(&mut d.static_maps, &idx, m.clone())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, &to, "success", "Static mapping saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Services", "DHCP Server", "Static Mapping"], static4_form(&m, &e, &to)))
        }
    }
}

pub async fn static4_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, i)): Path<(String, usize)>) -> Response {
    let r = st
        .mutate(|c| match c.dhcp4.iter_mut().find(|d| d.interface == id) {
            Some(d) => remove(&mut d.static_maps, i),
            None => Err(vec!["The entry does not exist.".into()]),
        })
        .await;
    after(&st, &s, r, &format!("/services/dhcp/{id}"), "Static mapping deleted.").await
}

// ---------- DHCPv6 & RA ----------

const RA_MODES: &[(&str, &str)] = &[
    ("assisted", "Assisted: SLAAC and DHCPv6 addressing"),
    ("managed", "Managed: DHCPv6 addressing only"),
    ("stateless", "Stateless: SLAAC addressing; DHCPv6 for DNS options only"),
    ("slaac", "SLAAC only"),
    ("disabled", "Disabled: no router advertisements are sent"),
];

fn dhcp6_form(c: &Config, i: &Interface, d: &Dhcp6, errs: &[String]) -> Markup {
    let base = format!("/services/dhcpv6/{}", i.id);
    html! {
        (lan_tabs(c, "/services/dhcpv6", &base))
        (errors(errs))
        @if !c.has_ipv6_prefix(i) {
            div.alert.alert-info { (i.label()) " has no IPv6 prefix. These settings take effect only when a prefix is configured. " a href={ "/interfaces/" (i.id) } { "Configure the interface" } }
        }
        form method="post" {
            (panel(&format!("DHCPv6 Server & Router Advertisements on {}", i.label()), html! {
                (check_field("Enable DHCPv6", "enabled", d.enabled, &format!("Enable the DHCPv6 server on {}", i.label()), "When disabled, clients can still configure addresses through SLAAC if router advertisements allow it."))
                (select_field("Router advertisements", "ra_mode", &d.ra_mode, RA_MODES, "Address configuration method advertised to clients."))
                (text_field("Range start", "range_start", &d.range_start, "Interface identifier appended to the prefix. Example: ::1000."))
                (text_field("Range end", "range_end", &d.range_end, "Example: ::2000."))
                (number_field("Lease time (seconds)", "lease_secs", d.lease_secs, ""))
                (textarea_field_link("DNS servers", "dns_servers", &d.dns_servers.join("\n"), 3,
                    "IPv6 DNS servers sent to clients, by DHCPv6 and in the router advertisements. When blank, the firewall's own address is sent. The domain of System > General Setup is sent as the search domain. IPv4 DNS servers are set on the DHCP page:",
                    ("IPv4 DNS servers", &format!("/services/dhcp/{}#row-dns_servers", i.id))))
            }))
            (panel("Router Advertisement Timing", html! {
                (select_field("Router priority", "ra_priority", &d.ra_priority, &[("high", "High"), ("medium", "Medium"), ("low", "Low")],
                    "Which router clients prefer when several advertise on the network."))
                (number_field("Interval (seconds)", "ra_interval", d.ra_interval,
                    "Most time between unsolicited advertisements. 0: the default, 600. Range: 4-1800."))
                (text_field("Router lifetime (seconds)", "ra_lifetime", &d.ra_lifetime.map(|l| l.to_string()).unwrap_or_default(),
                    "How long clients use this firewall as their default router. Blank: three times the interval. 0: advertise the prefix but not a default route."))
            }))
            (save_bar(""))
        }
        (panel_flush("Static Mappings", html! {
            table.table {
                thead { tr { th { "DUID" } th { "IPv6 address" } th { "Hostname" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if d.static_maps.is_empty() { (empty_row(5, "No static mappings are defined.")) }
                    @for (n, m) in d.static_maps.iter().enumerate() {
                        tr {
                            td.mono.small { (m.duid) } td.mono { (m.ip) } td { (m.hostname) } td { (m.description) }
                            td.actions { (edit_link(format!("{base}/static/{n}"))) (del_btn(format!("{base}/static/{n}/delete"), "mapping")) }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href={ (base) "/static/new" } { (PreEscaped(ICON_ADD)) " Add static mapping" } }
    }
}

pub async fn dhcp6(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id).filter(|i| !i.is_wan()) else { return not_found() };
    let d = c.dhcp6_for(&id).cloned().unwrap_or(Dhcp6 { interface: id.clone(), ..Dhcp6::default() });
    html(page(&ctx, &["Services", "DHCPv6 & RA", &i.label()], dhcp6_form(&c, i, &d, &[])))
}

pub async fn dhcp6_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let mode = fget(&f, "ra_mode");
            if !RA_MODES.iter().any(|(m, _)| *m == mode) {
                e.push("Invalid router advertisement mode.".into());
            }
            let (a, b) = (fget(&f, "range_start"), fget(&f, "range_end"));
            if !a.is_empty() && !is_ipv6(&a) || !b.is_empty() && !is_ipv6(&b) {
                e.push("Range start and end must use the format ::1000.".into());
            }
            let dns = flist(&f, "dns_servers");
            if dns.iter().any(|d| !is_ipv6(d)) {
                e.push("DNS servers must be IPv6 addresses.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("A DHCPv6 server can run only on a LAN interface.".into());
            }
            let life = fget(&f, "ra_lifetime");
            let timing = Dhcp6 {
                ra_priority: fget(&f, "ra_priority"),
                ra_interval: fnum(&f, "ra_interval").unwrap_or(u32::MAX),
                ra_lifetime: if life.is_empty() { None } else { Some(life.parse().unwrap_or(u32::MAX)) },
                ..Dhcp6::default()
            };
            e.extend(crate::model::validate_ra(&timing));
            if !e.is_empty() {
                return Err(e);
            }
            let d = dhcp6_mut(c, &id);
            d.enabled = fon(&f, "enabled");
            d.ra_mode = mode;
            d.range_start = a;
            d.range_end = b;
            d.lease_secs = fnum(&f, "lease_secs").unwrap_or(7200).max(120);
            d.dns_servers = dns;
            (d.ra_priority, d.ra_interval, d.ra_lifetime) = (timing.ra_priority, timing.ra_interval, timing.ra_lifetime);
            Ok(())
        })
        .await;
    let to = format!("/services/dhcpv6/{id}");
    match r {
        Ok(()) => back(&st, &s, &to, "success", "DHCPv6 settings saved."),
        Err(e) => back(&st, &s, &to, "danger", e.join("\n")),
    }
}

fn static6_form(m: &StaticMap6, errs: &[String], cancel: &str) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Static DHCPv6 Mapping", html! {
                (text_field("DUID", "duid", &m.duid, "DHCP Unique Identifier of the client. Example: 00:01:00:01:…"))
                (text_field("IPv6 address", "ip", &m.ip, "Interface identifier appended to the prefix. Example: ::53."))
                (text_field("Hostname", "hostname", &m.hostname, ""))
                (text_field("Description", "description", &m.description, ""))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn static6_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let maps = c.dhcp6_for(&id).map(|d| d.static_maps.clone()).unwrap_or_default();
    match lookup(&maps, &idx) {
        Some(m) => html(page(&ctx, &["Services", "DHCPv6 & RA", "Static Mapping"], static6_form(&m, &[], &format!("/services/dhcpv6/{id}")))),
        None => not_found(),
    }
}

pub async fn static6_save(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, idx)): Path<(String, String)>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let m = StaticMap6 {
        duid: fget(&f, "duid").to_ascii_lowercase(),
        ip: fget(&f, "ip"),
        hostname: fget(&f, "hostname"),
        description: fget(&f, "description"),
    };
    let to = format!("/services/dhcpv6/{id}");
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            if !is_duid(&m.duid) {
                e.push("DUID must consist of hexadecimal bytes separated by colons.".into());
            }
            if !m.ip.is_empty() && !is_ipv6(&m.ip) {
                e.push("IPv6 address must use the format ::53.".into());
            }
            if !m.hostname.is_empty() && !is_hostname(&m.hostname) {
                e.push("Hostname must contain only letters, digits and hyphens.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("A DHCPv6 server can run only on a LAN interface.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            put(&mut dhcp6_mut(c, &id).static_maps, &idx, m.clone())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, &to, "success", "Static mapping saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Services", "DHCPv6 & RA", "Static Mapping"], static6_form(&m, &e, &to)))
        }
    }
}

pub async fn static6_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, i)): Path<(String, usize)>) -> Response {
    let r = st
        .mutate(|c| match c.dhcp6.iter_mut().find(|d| d.interface == id) {
            Some(d) => remove(&mut d.static_maps, i),
            None => Err(vec!["The entry does not exist.".into()]),
        })
        .await;
    after(&st, &s, r, &format!("/services/dhcpv6/{id}"), "Static mapping deleted.").await
}

// ---------- DNS forwarder ----------

/// unbound configuration for a secondary of the local domain's zone.
fn unbound_secondary(c: &Config) -> String {
    let d = &c.system.domain;
    let mut s = format!("auth-zone:\n    name: \"{d}.\"\n");
    for ip in c.lans().filter(|i| i.enabled).filter_map(|i| i.ip4()) {
        s.push_str(&format!("    primary: {ip}\n"));
    }
    s.push_str(&format!(
        "    zonefile: \"/var/lib/unbound/{d}.zone\"\n    for-downstream: yes\n    for-upstream: yes\n    fallback-enabled: yes\n"
    ));
    s
}

fn dns_form(c: &Config, errs: &[String]) -> Markup {
    let d = &c.dns;
    let unbound = std::path::Path::new("/usr/sbin/unbound").exists();
    html! {
        (errors(errs))
        form method="post" {
            (panel("DNS Forwarder", html! {
                (check_field("Enable", "enabled", d.enabled, "Enable the DNS forwarder on LAN interfaces", ""))
                (select_field("Upstream", "upstream", &d.upstream, DNS_UPSTREAMS,
                    "Where names the forwarder does not know are looked up. Domain overrides always go to their own servers."))
                div.form-row { span.label { "System DNS servers" } div.field.static-value {
                    @if c.system.dns_servers.is_empty() { span.text-danger { "None configured. " } }
                    @else { span.mono { (c.system.dns_servers.join(", ")) } " " }
                    a href="/system/general" { "Configured in System › General Setup" }
                    div.help { "Used with plain DNS, and by the firewall itself when the forwarder is off." }
                } }
                (textarea_field("DNS over TLS servers", "tls_servers",
                    &d.tls_servers.iter().map(|s| if s.name.is_empty() { s.address.clone() } else { format!("{} {}", s.address, s.name) }).collect::<Vec<_>>().join("\n"), 3,
                    "One server per line: address, then the name its certificate carries. Examples: 9.9.9.9 dns.quad9.net, 1.1.1.1 cloudflare-dns.com, 2620:fe::fe dns.quad9.net. Queries go to port 853; the first server that answers is used until it fails."))
                (check_field("DNSSEC", "dnssec", d.dnssec, "Validate answers with DNSSEC (resolver only)", ""))
                @if !unbound {
                    div.form-row { span.label {} div.field.help {
                        "The resolver needs the unbound and dns-root-data packages, which are not installed (about 1.2 MB to download; unbound also installs libpython3.13). Install them with: " span.mono { "apt install unbound dns-root-data" }
                    } }
                }
                (check_field("Register DHCP clients", "register_dhcp", d.register_dhcp, "Register DHCP client hostnames in DNS", ""))
                (check_field("Private reverse lookups", "bogus_priv", d.bogus_priv, "Do not forward reverse lookups for private addresses to upstream servers", ""))
                (check_field("Rebind protection", "rebind_protection", d.rebind_protection, "Discard upstream responses that resolve to private addresses", "Mitigates DNS rebinding attacks."))
                (textarea_field("Rebind exceptions", "rebind_ok_domains", &d.rebind_ok_domains.join("\n"), 2, "Domains exempt from rebind protection, one per line. Example: plex.direct."))
                (textarea_field("Custom options", "custom_options", &d.custom_options.join("\n"), 3, "Additional dnsmasq directives, one per line, passed through unchanged. Syntax is verified when changes are applied."))
            }))
            (panel("Secondary DNS Servers", html! {
                (textarea_field("Secondary servers", "secondaries", &d.secondaries.join("\n"), 2,
                    "Addresses of DNS servers allowed to copy the local domain's zone (host overrides, static mappings and DHCP client names) by zone transfer, one per line. They then answer local names themselves, also while this firewall is down. Reverse (PTR) lookups are not part of the copy: keep forwarding those to this firewall. Leave blank for no zone transfers."))
                (number_field("Zone refresh (seconds)", "zone_refresh", d.zone_refresh,
                    "How often the secondaries check for changes; a new DHCP name reaches them within this time. 30 to 86400."))
                @if c.lans().filter(|i| i.enabled).count() > 1 && !d.secondaries.is_empty() {
                    div.form-row { span.label {} div.field.help {
                        "With zone transfers on, the firewall's own name resolves to all of its LAN addresses, not only the one on the asking client's interface: dnsmasq cannot transfer zones while it answers per interface."
                    } }
                }
                @if !d.secondaries.is_empty() {
                    @if c.system.domain.is_empty() {
                        div.form-row { span.label {} div.field { span.text-danger { "No domain is set in System › General Setup, so there is no zone to transfer." } } }
                    } @else {
                        div.form-row { span.label { "Secondary setup" } div.field {
                            div.help { "On each secondary running unbound, in place of a forward-zone for " span.mono { (c.system.domain) } ":" }
                            pre.code { (unbound_secondary(c)) }
                        } }
                    }
                }
            }))
            (save_bar(""))
        }
        (panel_flush("Host Overrides", html! {
            table.table {
                thead { tr { th { "Host" } th { "Domain" } th { "IP" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if d.host_overrides.is_empty() { (empty_row(5, "No host overrides.")) }
                    @for (i, h) in d.host_overrides.iter().enumerate() {
                        tr {
                            td { (h.host) } td { (h.domain) } td.mono { (h.ip) } td { (h.description) }
                            td.actions { (edit_link(format!("/services/dns/host/{i}"))) (del_btn(format!("/services/dns/host/{i}/delete"), "host override")) }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/services/dns/host/new" { (PreEscaped(ICON_ADD)) " Add host override" } }
        (panel_flush("Domain Overrides", html! {
            table.table {
                thead { tr { th { "Domain" } th { "Server" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if d.domain_overrides.is_empty() { (empty_row(4, "No domain overrides.")) }
                    @for (i, o) in d.domain_overrides.iter().enumerate() {
                        tr {
                            td { (o.domain) } td.mono { (o.server) } td { (o.description) }
                            td.actions { (edit_link(format!("/services/dns/domain/{i}"))) (del_btn(format!("/services/dns/domain/{i}/delete"), "domain override")) }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/services/dns/domain/new" { (PreEscaped(ICON_ADD)) " Add domain override" } }
    }
}

fn domain_form(o: &DomainOverride, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Domain Override", html! {
                (text_field("Domain", "domain", &o.domain, "Names in this domain, and below it, are asked of the server below instead of the upstream servers. For reverse lookups use the in-addr.arpa form, e.g. 1.168.192.in-addr.arpa."))
                (text_field("Server", "server", &o.server, "IP address of the server, optionally followed by #port (e.g. 10.0.0.53#5353). Its answers may contain private addresses; rebind protection does not apply to this domain."))
                (text_field("Description", "description", &o.description, ""))
            }))
            (save_bar("/services/dns"))
        }
    }
}

pub async fn domain_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(o) = lookup(&c.dns.domain_overrides, &idx) else { return not_found() };
    html(page(&ctx, &["Services", "DNS Forwarder", "Domain Override"], domain_form(&o, &[])))
}

pub async fn domain_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let o = DomainOverride {
        domain: fget(&f, "domain").trim_end_matches('.').to_lowercase(),
        server: fget(&f, "server"),
        description: fget(&f, "description"),
    };
    let r = st
        .mutate(|c| {
            let mut e = validate_domain_override(&o);
            let dup = c.dns.domain_overrides.iter().enumerate().any(|(i, x)| x.domain == o.domain && !matches!(idx, Idx::At(j) if j == i));
            if dup {
                e.push(format!("{} already has an override.", o.domain));
            }
            if !e.is_empty() {
                return Err(e);
            }
            put(&mut c.dns.domain_overrides, &idx, o.clone())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/services/dns", "success", "Domain override saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Services", "DNS Forwarder", "Domain Override"], domain_form(&o, &e)))
        }
    }
}

pub async fn domain_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(i): Path<usize>) -> Response {
    let r = st.mutate(|c| remove(&mut c.dns.domain_overrides, i)).await;
    after(&st, &s, r, "/services/dns", "Domain override deleted.").await
}

pub async fn dns(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    html(page(&ctx, &["Services", "DNS Forwarder"], dns_form(&c, &[])))
}

pub async fn dns_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let doms = flist(&f, "rebind_ok_domains");
            if let Some(bad) = doms.iter().find(|d| !is_domain(d)) {
                return Err(vec![format!("'{bad}' is not a valid domain name.")]);
            }
            let custom: Vec<String> = fget(&f, "custom_options").lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            // dnsmasq options can run programs as root (dhcp-script).
            if !s.admin && custom != c.dns.custom_options {
                return Err(vec!["Only administrators can change the custom options.".into()]);
            }
            let tls: Vec<DotServer> = flist(&f, "tls_servers")
                .iter()
                .map(|l| {
                    let mut w = l.split_whitespace();
                    DotServer { address: w.next().unwrap_or("").to_string(), name: w.next().unwrap_or("").trim_end_matches('.').to_lowercase() }
                })
                .collect();
            let upstream = fget(&f, "upstream");
            if upstream == "resolver" && !std::path::Path::new("/usr/sbin/unbound").exists() {
                return Err(vec!["The resolver needs the unbound package, which is not installed.".into()]);
            }
            if upstream == "resolver" && fon(&f, "dnssec") && !std::path::Path::new(crate::confgen::misc::ROOT_KEY).exists() {
                return Err(vec![format!("DNSSEC needs the root key from the dns-root-data package ({}), which is not installed.", crate::confgen::misc::ROOT_KEY)]);
            }
            let d = &mut c.dns;
            d.upstream = upstream;
            d.tls_servers = tls;
            d.dnssec = fon(&f, "dnssec");
            d.enabled = fon(&f, "enabled");
            d.register_dhcp = fon(&f, "register_dhcp");
            d.bogus_priv = fon(&f, "bogus_priv");
            d.rebind_protection = fon(&f, "rebind_protection");
            d.rebind_ok_domains = doms;
            d.custom_options = custom;
            d.secondaries = flist(&f, "secondaries");
            d.zone_refresh = fnum(&f, "zone_refresh").unwrap_or(60);
            let e = validate_dns_upstream(d);
            if !e.is_empty() {
                return Err(e);
            }
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/services/dns", "success", "DNS settings saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Services", "DNS Forwarder"], dns_form(&c, &e)))
        }
    }
}

fn host_form(h: &HostOverride, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Host Override", html! {
                (text_field("Host", "host", &h.host, "Hostname without the domain. When blank, the override applies to the entire domain."))
                (text_field("Domain", "domain", &h.domain, ""))
                (text_field("IP address", "ip", &h.ip, "IPv4 or IPv6 address returned for this name."))
                (text_field("Description", "description", &h.description, ""))
            }))
            (save_bar("/services/dns"))
        }
    }
}

pub async fn host_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let mut h = match lookup(&c.dns.host_overrides, &idx) {
        Some(h) => h,
        None => return not_found(),
    };
    if h.domain.is_empty() {
        h.domain = c.system.domain.clone();
    }
    html(page(&ctx, &["Services", "DNS Forwarder", "Host Override"], host_form(&h, &[])))
}

pub async fn host_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let h = HostOverride { host: fget(&f, "host"), domain: fget(&f, "domain"), ip: fget(&f, "ip"), description: fget(&f, "description") };
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            if !h.host.is_empty() && !is_hostname(&h.host) {
                e.push("Host must contain only letters, digits and hyphens.".into());
            }
            if !is_domain(&h.domain) {
                e.push("Invalid domain name.".into());
            }
            if !is_ipv4(&h.ip) && !is_ipv6(&h.ip) {
                e.push("Invalid IP address.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            put(&mut c.dns.host_overrides, &idx, h.clone())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/services/dns", "success", "Host override saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Services", "DNS Forwarder", "Host Override"], host_form(&h, &e)))
        }
    }
}

pub async fn host_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(i): Path<usize>) -> Response {
    let r = st.mutate(|c| remove(&mut c.dns.host_overrides, i)).await;
    after(&st, &s, r, "/services/dns", "Host override deleted.").await
}

// ---------- Dynamic DNS ----------

pub async fn ddns(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let status = crate::ddns::status();
    let body = html! {
        form method="post" action="/services/ddns/service" {
            (panel("Dynamic DNS", html! {
                (check_field("Enable", "ddns_enabled", c.ddns_enabled, "Enable the Dynamic DNS service",
                    "When disabled, no updates are sent for any client, regardless of the client's own setting. Keep this disabled while another device is updating the same hostnames."))
            }))
            (save_bar(""))
        }
        @if !c.ddns_enabled && c.ddns.iter().any(|d| d.enabled) {
            div.alert.alert-info { "The Dynamic DNS service is disabled. No client updates are sent, including for clients switched On below." }
        }
        (panel_flush("Dynamic DNS Clients", html! {
            div.table-wrap { table.table {
                thead { tr { th { "Updates" } th { "Hostname" } th { "Service" } th { "IP from" } th { "Status" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.ddns.is_empty() { (empty_row(7, "No Dynamic DNS clients are defined.")) }
                    @for (i, d) in c.ddns.iter().enumerate() {
                        @let href = format!("/services/ddns/edit/{i}");
                        @let key = format!("{}|{}|{}", d.provider, crate::ddns::fqdn(&d.host, &d.domain), d.record);
                        @let st = status.iter().find(|x| x.key == key);
                        tr class=[(!d.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit client" {
                            td {
                                (switch_btn(&format!("/services/ddns/{i}/toggle"), d.enabled, "updates for this hostname", None))
                            }
                            td { strong { (crate::ddns::fqdn(&d.host, &d.domain)) } " " span.badge.badge-muted { (d.record) } }
                            td { (crate::ddns::provider(&d.provider).map(|p| p.name).unwrap_or(d.provider.as_str())) }
                            td { (if d.ip_source == "web" { "External IP check".to_string() } else { format!("{} address", c.iface(&d.interface).map(|i| i.label()).unwrap_or_else(|| d.interface.clone())) }) }
                            td {
                                @match st {
                                    _ if !(c.ddns_enabled && d.enabled) => span.muted { "Off" },
                                    None => span.muted { "Not applied yet" },
                                    Some(x) if !x.error.is_empty() => {
                                        span.badge.badge-bad title=(x.error) { "Error" } " " span.small { (x.error) }
                                    }
                                    Some(x) if !x.published.is_empty() => {
                                        span.badge.badge-ok { "Up to date" } " " span.mono { (x.published) }
                                        @if x.last_ok > 0 { br; span.small.muted { "Updated " time data-ts=(x.last_ok) { (x.last_ok) } } }
                                    }
                                    Some(_) => span.muted { "Waiting" },
                                }
                            }
                            td { (d.description) }
                            td.actions {
                                (edit_link(href.clone()))
                                (post_btn(&format!("/services/ddns/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this client?")))
                            }
                        }
                    }
                }
            } }
        }))
        div.form-actions {
            a.btn.btn-success href="/services/ddns/edit/new" { (PreEscaped(ICON_ADD)) " Add client" }
            @if c.ddns_enabled && c.ddns.iter().any(|d| d.enabled) {
                form.inline method="post" action="/services/ddns/update-now" {
                    button.btn.btn-default type="submit" title="Send every enabled record now, whether or not the address changed" { "Update now" }
                }
            }
        }
    };
    html(page(&ctx, &["Services", "Dynamic DNS"], body))
}

/// Services by name; the generic ones (other dyndns2 service, custom URL) last.
fn providers_sorted() -> Vec<&'static crate::ddns::Provider> {
    let mut v: Vec<_> = crate::ddns::PROVIDERS.iter().collect();
    v.sort_by_key(|p| (matches!(p.id, "dyndns2" | "custom"), p.name.to_lowercase()));
    v
}

fn ddns_form(c: &Config, d: &Ddns, errs: &[String], is_new: bool) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    let cur = crate::ddns::provider(&d.provider);
    // Labels for the selected service; app.js switches them when the service changes.
    let lbl = |f: fn(&crate::ddns::Provider) -> Option<&'static str>, def: &'static str| cur.map(|p| f(p).unwrap_or("")).unwrap_or(def);
    let keep = if is_new { "" } else { " When blank, the stored value is retained." };
    html! {
        (errors(errs))
        form method="post" {
            (panel("Dynamic DNS Client", html! {
                (check_field("Enable", "enabled", d.enabled, "Enable updates for this hostname", ""))
                div.form-row {
                    label for="provider" { "Service" }
                    div.field {
                        select #provider name="provider" data-ddns {
                            @if cur.is_none() { option value=(d.provider) selected { (d.provider) " (not supported)" } }
                            @for p in providers_sorted() {
                                option value=(p.id) selected[p.id == d.provider]
                                    data-user=(p.user.unwrap_or("")) data-pass=(p.pass) data-zone=(p.zone.unwrap_or(""))
                                    data-secret=(p.secret.unwrap_or("")) data-extra=(p.extra.unwrap_or("")) data-v6=(if p.v6 { "1" } else { "" }) data-help=(p.help) { (p.name) }
                            }
                        }
                        div.help #provider-help { (cur.map(|p| p.help).unwrap_or("")) }
                    }
                }
                (text_field("Host", "host", &d.host, "The record to update; see the service's note above."))
                div.form-row #row-domain hidden[lbl(|p| p.zone, "Domain").is_empty()] {
                    label for="domain" #lbl-domain { (lbl(|p| p.zone, "Domain")) }
                    div.field { input #domain type="text" name="domain" value=(d.domain); }
                }
                div.form-row #row-username hidden[lbl(|p| p.user, "Username").is_empty()] {
                    label for="username" #lbl-username { (lbl(|p| p.user, "Username")) }
                    div.field { input #username type="text" name="username" value=(d.username) autocomplete="off"; }
                }
                div.form-row {
                    label for="password" #lbl-password { (cur.map(|p| p.pass).unwrap_or("Password")) }
                    div.field {
                        input #password type="password" name="password" autocomplete="new-password";
                        div.help { "Stored in the configuration and sent only to the service." (keep) }
                    }
                }
                div.form-row #row-secret hidden[lbl(|p| p.secret, "Update URL").is_empty()] {
                    label for="secret" #lbl-secret { (lbl(|p| p.secret, "Update URL")) }
                    div.field { input #secret type="text" name="secret" value=(d.secret) autocomplete="off"; }
                }
                div.form-row #row-extra hidden[lbl(|p| p.extra, "").is_empty()] {
                    label for="extra" #lbl-extra { (lbl(|p| p.extra, "")) }
                    div.field { input #extra type="text" name="extra" value=(d.extra) autocomplete="off"; }
                }
                div #row-rfc2136 hidden[d.provider != "rfc2136"] {
                    (select_field("Key algorithm", "algorithm", &d.algorithm,
                        &[("hmac-sha256", "HMAC-SHA256"), ("hmac-sha512", "HMAC-SHA512"), ("hmac-sha384", "HMAC-SHA384"), ("hmac-sha224", "HMAC-SHA224"), ("hmac-sha1", "HMAC-SHA1"), ("hmac-md5", "HMAC-MD5 (legacy)")],
                        "The algorithm in the key definition on the server. The server's reply must carry a valid signature with the same key; an unsigned or wrongly signed reply counts as a failed update."))
                    (number_field("TTL", "ttl", d.ttl, "Seconds."))
                    @let sources: Vec<(String, String)> = std::iter::once((String::new(), "Automatic (by the routing table)".to_string())).chain(c.active().map(|i| (i.id.clone(), i.label()))).collect();
                    (select_field("Source address", "source", &d.source, &as_opts(&sources),
                        "The update is sent from this interface's address, for servers that accept updates from one address only."))
                }
                (select_field("Record", "record", &d.record, &[("A", "A (IPv4 address)"), ("AAAA", "AAAA (IPv6 address)")], "IPv6 records are available for services that support them."))
                (select_field("Interface", "interface", &d.interface, &as_opts(&wans), "WAN interface whose address is published."))
                (select_field("IP address from", "ip_source", &d.ip_source,
                    &[("interface", "Interface address"), ("web", "External IP check (use when the WAN is behind another NAT device)")], ""))
                (text_field("Description", "description", &d.description, ""))
            }))
            (save_bar("/services/ddns"))
        }
    }
}

pub async fn ddns_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    match lookup(&c.ddns, &idx) {
        Some(mut d) => {
            if idx == "new" {
                d.interface = c.wans().next().map(|w| w.id.clone()).unwrap_or_default();
            }
            html(page(&ctx, &["Services", "Dynamic DNS", "Edit"], ddns_form(&c, &d, &[], idx == "new")))
        }
        None => not_found(),
    }
}

pub async fn ddns_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx_s): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx_s) else { return not_found() };
    let mut d = Ddns {
        enabled: fon(&f, "enabled"),
        provider: fget(&f, "provider"),
        host: fget(&f, "host"),
        domain: fget(&f, "domain"),
        username: fget(&f, "username"),
        password: f.get("password").cloned().unwrap_or_default(),
        secret: fget(&f, "secret"),
        extra: fget(&f, "extra"),
        record: fget(&f, "record"),
        algorithm: fget(&f, "algorithm"),
        ttl: fget(&f, "ttl").trim().parse().unwrap_or(0),
        source: fget(&f, "source"),
        interface: fget(&f, "interface"),
        ip_source: fget(&f, "ip_source"),
        description: fget(&f, "description"),
    };
    // Fields the selected service does not use are not kept.
    if let Some(p) = crate::ddns::provider(&d.provider) {
        if p.zone.is_none() {
            d.domain.clear();
        }
        if p.user.is_none() {
            d.username.clear();
        }
        if p.secret.is_none() {
            d.secret.clear();
        }
        if p.extra.is_none() {
            d.extra.clear();
        }
        if d.provider != "rfc2136" {
            d.algorithm = Ddns::default().algorithm;
            d.ttl = Ddns::default().ttl;
            d.source.clear();
        }
    }
    let r = st
        .mutate(|c| {
            if let (Idx::At(i), true) = (&idx, d.password.is_empty()) {
                d.password = c.ddns.get(*i).map(|x| x.password.clone()).unwrap_or_default();
            }
            let mut e = vec![];
            if !c.iface(&d.interface).is_some_and(|i| i.is_wan()) {
                e.push("Select a WAN interface.".into());
            }
            e.extend(validate_ddns(&d).into_iter().map(|m| {
                let mut m = m;
                if let Some(f) = m.get(0..1) {
                    m.replace_range(0..1, &f.to_uppercase());
                }
                m
            }));
            if !e.is_empty() {
                return Err(e);
            }
            put(&mut c.ddns, &idx, d.clone())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/services/ddns", "success", "Dynamic DNS client saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            d.password.clear();
            html(page(&ctx, &["Services", "Dynamic DNS", "Edit"], ddns_form(&c, &d, &e, idx_s == "new")))
        }
    }
}

/// Update now: asks vsfw-ddns (root) to send every record, through a file in
/// the state directory, and waits for it to finish.
pub async fn ddns_update_now(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    const TO: &str = "/services/ddns";
    let c = st.config().await;
    if !c.ddns_enabled || !c.ddns.iter().any(|d| d.enabled) {
        return back(&st, &s, TO, "danger", "No updates are sent: the Dynamic DNS service or every client is disabled.");
    }
    let active = std::process::Command::new("systemctl").args(["is-active", "--quiet", "vsfw-ddns.service"]).status().is_ok_and(|x| x.success());
    if !active {
        return back(&st, &s, TO, "danger", "The Dynamic DNS service is not running. Apply the configuration to start it.");
    }
    let f = st.state_dir().join("ddns-update-now");
    if let Err(e) = std::fs::write(&f, b"") {
        return back(&st, &s, TO, "danger", format!("The update could not be requested: {e}"));
    }
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        if !f.exists() {
            let status = crate::ddns::status();
            let failed = status.iter().filter(|x| !x.error.is_empty()).count();
            return if failed == 0 {
                let n = status.len();
                back(&st, &s, TO, "success", if n == 1 { "Update sent. The record is up to date.".to_string() } else { format!("Update sent. All {n} records are up to date.") })
            } else {
                back(&st, &s, TO, "danger", format!("{failed} of {} record(s) could not be updated. The Status column shows the reason.", status.len()))
            };
        }
    }
    let _ = std::fs::remove_file(&f);
    back(&st, &s, TO, "info", "The update did not finish within 30 seconds. The Status column shows the latest result.")
}

pub async fn ddns_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((i, op)): Path<(usize, String)>) -> Response {
    let r = st
        .mutate(|c| match op.as_str() {
            "toggle" => {
                let d = c.ddns.get_mut(i).ok_or(vec!["The client does not exist.".to_string()])?;
                d.enabled = !d.enabled;
                Ok(())
            }
            "delete" => remove(&mut c.ddns, i),
            _ => Err(vec!["Unknown action.".into()]),
        })
        .await;
    match r {
        Ok(()) => Redirect::to("/services/ddns").into_response(),
        Err(e) => back(&st, &s, "/services/ddns", "danger", e.join("\n")),
    }
}

// ---------- UPnP ----------

pub async fn upnp(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let u = &c.upnp;
    let wans = iface_choices(&c, |i| i.is_wan());
    let body = html! {
        form method="post" {
            (panel("UPnP & NAT-PMP", html! {
                (check_field("Enable", "enabled", u.enabled, "Enable automatic port mapping for internal clients", "Required by some game consoles, conferencing and peer-to-peer applications."))
                (check_field("UPnP", "upnp", u.upnp, "Allow UPnP port mapping", ""))
                (check_field("NAT-PMP", "natpmp", u.natpmp, "Allow NAT-PMP / PCP port mapping", ""))
                (check_field("Secure mode", "secure_mode", u.secure_mode, "Restrict mappings to the requesting client's own address", "Recommended."))
                (select_field("External interface", "ext_interface", &u.ext_interface, &as_opts(&wans), "WAN interface on which mapped ports are opened."))
                div.form-row { span.label { "Internal interfaces" } div.field {
                    @for i in c.lans() {
                        label.check { input type="checkbox" name={ "in_" (i.id) } checked[u.interfaces.contains(&i.id)]; " " (i.label()) } br;
                    }
                    div.help { "Clients on the selected interfaces can create mappings for ports 1024-65535." }
                } }
                div.form-row { span.label { "Current mappings" } div.field.static-value {
                    a href="/status/upnp" { (super::upnp::count(st.state_dir())) " (Status › UPnP Mappings)" }
                } }
                (select_field("WAN address", "wan_address", &u.wan_address, &[
                    ("public", "Public: map ports only while the WAN address is public"),
                    ("private", "Private allowed: the WAN is behind another router that forwards to it"),
                    ("stun", "Detect by STUN: learn the public address from a STUN server"),
                ], "With a private or CGNAT WAN address (10.x, 172.16-31.x, 192.168.x, 100.64-127.x), miniupnpd turns port mapping off unless one of the other two is chosen. STUN maps ports only when the upstream NAT lets unsolicited traffic through."))
                (text_field("STUN server", "stun_host", &u.stun_host, "Used with Detect by STUN."))
                (number_field("STUN port", "stun_port", u.stun_port, ""))
            }))
            (save_bar(""))
        }
    };
    html(page(&ctx, &["Services", "UPnP & NAT-PMP"], body))
}

pub async fn upnp_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let inside: Vec<String> = c.lans().filter(|i| fon(&f, &format!("in_{}", i.id))).map(|i| i.id.clone()).collect();
            c.upnp = Upnp {
                enabled: fon(&f, "enabled"),
                upnp: fon(&f, "upnp"),
                natpmp: fon(&f, "natpmp"),
                secure_mode: fon(&f, "secure_mode"),
                ext_interface: fget(&f, "ext_interface"),
                interfaces: inside,
                wan_address: fget(&f, "wan_address"),
                stun_host: fget(&f, "stun_host").trim().to_string(),
                stun_port: fnum(&f, "stun_port").and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).unwrap_or(3478),
            };
            let mut errs = Vec::new();
            if c.upnp.enabled && c.upnp.interfaces.is_empty() {
                errs.push("Select at least one internal interface.".into());
            }
            if !["public", "private", "stun"].contains(&c.upnp.wan_address.as_str()) {
                errs.push("Choose how the WAN address is treated.".into());
            }
            if c.upnp.wan_address == "stun" && !is_hostname_or_ip(&c.upnp.stun_host) {
                errs.push("Enter the STUN server's host name or address.".into());
            }
            if !errs.is_empty() {
                return Err(errs);
            }
            Ok(())
        })
        .await;
    after(&st, &s, r, "/services/upnp", "UPnP settings saved.").await
}

pub async fn ddns_service(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let on = fon(&f, "ddns_enabled");
    let r = st
        .mutate(|c| {
            c.ddns_enabled = on;
            Ok(())
        })
        .await;
    after(&st, &s, r, "/services/ddns", if on { "Dynamic DNS service enabled. Updates begin after the changes are applied." } else { "Dynamic DNS service disabled." }).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbound_snippet_names_the_zone_and_primaries() {
        let c = crate::confgen::tests::sample();
        let s = unbound_secondary(&c);
        assert!(s.starts_with("auth-zone:\n    name: \"example.test.\"\n    primary: 10.20.30.1\n    primary: 10.40.0.1\n"));
        assert!(s.contains("zonefile: \"/var/lib/unbound/example.test.zone\""));
    }
}
