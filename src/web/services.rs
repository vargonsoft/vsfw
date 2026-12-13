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
        Idx::At(i) => *list.get_mut(*i).ok_or(vec!["That entry no longer exists.".to_string()])? = item,
    }
    Ok(())
}

fn remove<T>(list: &mut Vec<T>, i: usize) -> Result<(), Vec<String>> {
    if i >= list.len() {
        return Err(vec!["That entry no longer exists.".into()]);
    }
    list.remove(i);
    Ok(())
}

async fn after(st: &S, s: &Sess, r: Result<(), Vec<String>>, to: &str, ok: &str) -> Response {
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
        @if i.net4().is_none() { div.alert.alert-info { (i.label()) " has no static IPv4 address, so it can't run a DHCP server. " a href={ "/interfaces/" (i.id) } { "Set one" } } }
        form method="post" {
            (panel(&format!("DHCP Server on {} ({})", i.label(), i.ipv4), html! {
                (check_field("Enable", "enabled", d.enabled, &format!("Run the DHCP server on {}", i.label()), ""))
                (text_field("Range start", "range_start", &d.range_start, ""))
                (text_field("Range end", "range_end", &d.range_end, ""))
                (number_field("Lease time (seconds)", "lease_secs", d.lease_secs, "e.g. 86400 for one day."))
                (textarea_field("DNS servers", "dns_servers", &d.dns_servers.join("\n"), 3, "Given to clients. Empty = this firewall."))
                (text_field("Domain name", "domain", &d.domain, "Empty = the system domain."))
                (text_field("Domain search list", "domain_search", &d.domain_search.join(", "), "Comma-separated."))
            }))
            (panel("Network Boot (PXE)", html! {
                (check_field("Enable", "pxe_enabled", d.pxe_enabled, "Offer network boot to clients", "The settings below are kept when this is off."))
                (text_field("TFTP server", "pxe_server", &d.pxe_server, "Address of the server with the boot files."))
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
                    @if d.static_maps.is_empty() { (empty_row(5, "No static mappings.")) }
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
                e.push("Network boot needs a TFTP server address.".into());
            }
            let lease = fnum(&f, "lease_secs").unwrap_or(0);
            if lease < 120 {
                e.push("Lease time must be at least 120 seconds.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                return Err(vec!["DHCP servers only run on LAN interfaces.".into()]);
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
                (text_field("MAC address", "mac", &m.mac, "e.g. aa:bb:cc:dd:ee:ff"))
                (text_field("IP address", "ip", &m.ip, "Fixed address. Empty = any address from the pool."))
                (text_field("Hostname", "hostname", &m.hostname, "Also registered in DNS."))
                (text_field("Description", "description", &m.description, ""))
                (text_field("DNS servers", "dns_servers", &m.dns_servers.join(", "), "Only for this device. Empty = the pool's DNS servers."))
                (number_field("Lease time (seconds)", "lease_secs", m.lease_secs, "0 = the pool's lease time."))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn static4_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((id, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id) else { return not_found() };
    match lookup(&dhcp4_of(&c, i).static_maps, &idx) {
        Some(m) => html(page(&ctx, &["Services", "DHCP Server", &i.label(), "Static Mapping"], static4_form(&m, &[], &format!("/services/dhcp/{id}")))),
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
                e.push("MAC address must look like aa:bb:cc:dd:ee:ff.".into());
            }
            if !m.ip.is_empty() && !is_ipv4(&m.ip) {
                e.push("IP address isn't valid.".into());
            }
            if let (false, Some(net)) = (m.ip.is_empty(), c.iface(&id).and_then(|i| i.net4())) {
                if is_ipv4(&m.ip) && !in_net4(&m.ip, &net) {
                    e.push(format!("{} isn't in this interface's subnet {net}.", m.ip));
                }
            }
            if !m.hostname.is_empty() && !is_hostname(&m.hostname) {
                e.push("Hostname may only contain letters, digits and hyphens.".into());
            }
            if m.dns_servers.iter().any(|d| !is_ipv4(d)) {
                e.push("DNS servers must be IPv4 addresses.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("DHCP servers only run on LAN interfaces.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            let d = dhcp4_mut(c, &id);
            if d.static_maps.iter().enumerate().any(|(j, x)| x.mac == m.mac && !matches!(idx, Idx::At(i) if i == j)) {
                return Err(vec!["Another mapping already uses this MAC address.".into()]);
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
            None => Err(vec!["That entry no longer exists.".into()]),
        })
        .await;
    after(&st, &s, r, &format!("/services/dhcp/{id}"), "Static mapping deleted.").await
}

// ---------- DHCPv6 & RA ----------

const RA_MODES: &[(&str, &str)] = &[
    ("assisted", "Assisted: SLAAC and DHCPv6 addresses"),
    ("managed", "Managed: DHCPv6 addresses only"),
    ("stateless", "Stateless: SLAAC, DHCPv6 for DNS only"),
    ("slaac", "SLAAC only"),
    ("disabled", "Disabled: no router advertisements"),
];

fn dhcp6_form(c: &Config, i: &Interface, d: &Dhcp6, errs: &[String]) -> Markup {
    let base = format!("/services/dhcpv6/{}", i.id);
    html! {
        (lan_tabs(c, "/services/dhcpv6", &base))
        (errors(errs))
        @if !c.has_ipv6_prefix(i) {
            div.alert.alert-info { (i.label()) " has no IPv6 prefix, so these settings aren't used. " a href={ "/interfaces/" (i.id) } { "Set one" } }
        }
        form method="post" {
            (panel(&format!("DHCPv6 Server & Router Advertisements on {}", i.label()), html! {
                (check_field("Enable DHCPv6", "enabled", d.enabled, &format!("Run the DHCPv6 server on {}", i.label()), "When off, devices still get addresses by SLAAC."))
                (select_field("Router advertisements", "ra_mode", &d.ra_mode, RA_MODES, "How devices get IPv6 addresses."))
                (text_field("Range start", "range_start", &d.range_start, "Host part added to the prefix, e.g. ::1000."))
                (text_field("Range end", "range_end", &d.range_end, "e.g. ::2000"))
                (number_field("Lease time (seconds)", "lease_secs", d.lease_secs, ""))
                (textarea_field("DNS servers", "dns_servers", &d.dns_servers.join("\n"), 3, "IPv6 addresses given to clients. Empty = this firewall."))
            }))
            (save_bar(""))
        }
        (panel_flush("Static Mappings", html! {
            table.table {
                thead { tr { th { "DUID" } th { "IPv6 address" } th { "Hostname" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if d.static_maps.is_empty() { (empty_row(5, "No static mappings.")) }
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
                e.push("Unknown router advertisement mode.".into());
            }
            let (a, b) = (fget(&f, "range_start"), fget(&f, "range_end"));
            if !a.is_empty() && !is_ipv6(&a) || !b.is_empty() && !is_ipv6(&b) {
                e.push("Range start and end must look like ::1000.".into());
            }
            let dns = flist(&f, "dns_servers");
            if dns.iter().any(|d| !is_ipv6(d)) {
                e.push("DNS servers must be IPv6 addresses.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("DHCPv6 servers only run on LAN interfaces.".into());
            }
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
                (text_field("DUID", "duid", &m.duid, "The device's DHCPv6 identifier, e.g. 00:01:00:01:…"))
                (text_field("IPv6 address", "ip", &m.ip, "Host part added to the prefix, e.g. ::53."))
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
                e.push("DUID must be hex bytes separated by colons.".into());
            }
            if !m.ip.is_empty() && !is_ipv6(&m.ip) {
                e.push("IPv6 address must look like ::53.".into());
            }
            if !m.hostname.is_empty() && !is_hostname(&m.hostname) {
                e.push("Hostname may only contain letters, digits and hyphens.".into());
            }
            if c.iface(&id).is_none_or(|i| i.is_wan()) {
                e.push("DHCPv6 servers only run on LAN interfaces.".into());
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
            None => Err(vec!["That entry no longer exists.".into()]),
        })
        .await;
    after(&st, &s, r, &format!("/services/dhcpv6/{id}"), "Static mapping deleted.").await
}

// ---------- DNS forwarder ----------

fn dns_form(c: &Config, errs: &[String]) -> Markup {
    let d = &c.dns;
    html! {
        (errors(errs))
        form method="post" {
            (panel("DNS Forwarder", html! {
                (check_field("Enable", "enabled", d.enabled, "Answer DNS queries from LAN devices", ""))
                div.form-row { span.label { "Upstream servers" } div.field {
                    @if c.system.dns_servers.is_empty() { span.text-danger { "None set. " } }
                    @else { span.mono { (c.system.dns_servers.join(", ")) } " " }
                    a href="/system/general" { "Change in System › General Setup" }
                } }
                (check_field("Register DHCP clients", "register_dhcp", d.register_dhcp, "Put DHCP clients' hostnames in DNS", ""))
                (check_field("Private reverse lookups", "bogus_priv", d.bogus_priv, "Don't send reverse lookups for private addresses upstream", ""))
                (check_field("Rebind protection", "rebind_protection", d.rebind_protection, "Reject upstream answers that point to private addresses", "Protects against DNS rebinding attacks."))
                (textarea_field("Rebind exceptions", "rebind_ok_domains", &d.rebind_ok_domains.join("\n"), 2, "Domains allowed to answer with private addresses, e.g. plex.direct. One per line."))
                (textarea_field("Custom options", "custom_options", &d.custom_options.join("\n"), 3, "Extra dnsmasq lines, used as-is. Checked when you apply."))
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
    }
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
                return Err(vec![format!("'{bad}' isn't a domain name.")]);
            }
            let custom: Vec<String> = fget(&f, "custom_options").lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            let d = &mut c.dns;
            d.enabled = fon(&f, "enabled");
            d.register_dhcp = fon(&f, "register_dhcp");
            d.bogus_priv = fon(&f, "bogus_priv");
            d.rebind_protection = fon(&f, "rebind_protection");
            d.rebind_ok_domains = doms;
            d.custom_options = custom;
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
                (text_field("Host", "host", &h.host, "Name without the domain. Leave empty to override the whole domain."))
                (text_field("Domain", "domain", &h.domain, ""))
                (text_field("IP address", "ip", &h.ip, "IPv4 or IPv6 address to answer with."))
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
                e.push("Host may only contain letters, digits and hyphens.".into());
            }
            if !is_domain(&h.domain) {
                e.push("Domain isn't valid.".into());
            }
            if !is_ipv4(&h.ip) && !is_ipv6(&h.ip) {
                e.push("IP address isn't valid.".into());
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
    let body = html! {
        form method="post" action="/services/ddns/service" {
            (panel("Dynamic DNS", html! {
                (check_field("Enable", "ddns_enabled", c.ddns_enabled, "Enable the Dynamic DNS service",
                    "When disabled, no updates are sent for any client, regardless of the client's own setting. Keep this disabled while another device is updating the same hostnames."))
            }))
            (save_bar(""))
        }
        @if !c.ddns_enabled && c.ddns.iter().any(|d| d.enabled) {
            div.alert.alert-info { "The Dynamic DNS service is disabled. No client updates are sent." }
        }
        (panel_flush("Dynamic DNS Clients", html! {
            table.table {
                thead { tr { th.w-icon {} th { "Service" } th { "Hostname" } th { "IP from" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.ddns.is_empty() { (empty_row(6, "No dynamic DNS clients.")) }
                    @for (i, d) in c.ddns.iter().enumerate() {
                        tr class=[(!d.enabled).then_some("disabled")] {
                            td { @if d.enabled { span.badge.badge-ok { "on" } } @else { span.badge.badge-muted { "off" } } }
                            td { (d.provider) }
                            td { (if d.host == "@" { d.domain.clone() } else { format!("{}.{}", d.host, d.domain) }) }
                            td { (if d.ip_source == "web" { "Public IP check".to_string() } else { format!("{} address", c.iface(&d.interface).map(|i| i.label()).unwrap_or_else(|| d.interface.clone())) }) }
                            td { (d.description) }
                            td.actions {
                                (edit_link(format!("/services/ddns/edit/{i}")))
                                (post_btn(&format!("/services/ddns/{i}/toggle"), ICON_TOGGLE, if d.enabled { "Disable" } else { "Enable" }, "", None))
                                (post_btn(&format!("/services/ddns/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this client?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/services/ddns/edit/new" { (PreEscaped(ICON_ADD)) " Add client" } }
    };
    html(page(&ctx, &["Services", "Dynamic DNS"], body))
}

fn ddns_form(c: &Config, d: &Ddns, errs: &[String], is_new: bool) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    html! {
        (errors(errs))
        form method="post" {
            (panel("Dynamic DNS Client", html! {
                (check_field("Enable", "enabled", d.enabled, "Keep this name updated", ""))
                (select_field("Service", "provider", &d.provider, &[("namecheap", "Namecheap")], "More services are coming."))
                (text_field("Host", "host", &d.host, "Name to update, or @ for the domain itself."))
                (text_field("Domain", "domain", &d.domain, ""))
                (password_field("Password", "password", if is_new { "The Dynamic DNS password from Namecheap." } else { "Leave empty to keep the current password." }))
                (select_field("Interface", "interface", &d.interface, &as_opts(&wans), "The WAN connection whose address is published."))
                (select_field("IP address from", "ip_source", &d.ip_source,
                    &[("interface", "The interface's own address"), ("web", "Public IP check (when the WAN is behind another router)")], ""))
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
        password: f.get("password").cloned().unwrap_or_default(),
        interface: fget(&f, "interface"),
        ip_source: fget(&f, "ip_source"),
        description: fget(&f, "description"),
    };
    let r = st
        .mutate(|c| {
            if let (Idx::At(i), true) = (&idx, d.password.is_empty()) {
                d.password = c.ddns.get(*i).map(|x| x.password.clone()).unwrap_or_default();
            }
            let mut e = vec![];
            if !c.iface(&d.interface).is_some_and(|i| i.is_wan()) {
                e.push("Choose a WAN interface.".into());
            }
            if d.provider != "namecheap" {
                e.push("Unknown service.".into());
            }
            if d.host != "@" && !is_hostname(&d.host) && !is_domain(&d.host) {
                e.push("Host must be a name or @.".into());
            }
            if !is_domain(&d.domain) {
                e.push("Domain isn't valid.".into());
            }
            if d.password.is_empty() {
                e.push("A password is required.".into());
            }
            if d.password.contains('\'') || d.password.contains('\n') {
                e.push("The password can't contain quotes or line breaks.".into());
            }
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

pub async fn ddns_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((i, op)): Path<(usize, String)>) -> Response {
    let r = st
        .mutate(|c| match op.as_str() {
            "toggle" => {
                let d = c.ddns.get_mut(i).ok_or(vec!["That client no longer exists.".to_string()])?;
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
                (check_field("Enable", "enabled", u.enabled, "Let LAN devices open ports automatically", "Used by game consoles, some video calls and peer-to-peer apps."))
                (check_field("UPnP", "upnp", u.upnp, "Allow UPnP port mapping", ""))
                (check_field("NAT-PMP", "natpmp", u.natpmp, "Allow NAT-PMP / PCP port mapping", ""))
                (check_field("Secure mode", "secure_mode", u.secure_mode, "Devices may only open ports to themselves", "Recommended."))
                (select_field("External interface", "ext_interface", &u.ext_interface, &as_opts(&wans), "The WAN connection ports are opened on."))
                div.form-row { span.label { "Internal interfaces" } div.field {
                    @for i in c.lans() {
                        label.check { input type="checkbox" name={ "in_" (i.id) } checked[u.interfaces.contains(&i.id)]; " " (i.label()) } br;
                    }
                    div.help { "Devices on these interfaces may open ports, only 1024-65535." }
                } }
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
            };
            if c.upnp.enabled && c.upnp.interfaces.is_empty() {
                return Err(vec!["Choose at least one internal interface.".into()]);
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
