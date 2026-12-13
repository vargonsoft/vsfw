//! Dashboard, System > General, and Interfaces.

use super::ui::*;
use super::*;
use crate::model::*;
use crate::sysinfo::{self, fmt_kb, fmt_uptime};
use axum::extract::Path;
use axum::Extension;
use maud::{Markup, PreEscaped, html};

const SERVICES: &[&str] = &["systemd-networkd", "nftables", "vsfw-dnsmasq", "miniupnpd", "ddclient", "ssh"];

fn bar(pct: f64) -> Markup {
    let cls = if pct > 90.0 { "bar danger" } else if pct > 75.0 { "bar warn" } else { "bar" };
    html! {
        div.progress { div class=(cls) style={ "width:" (format!("{:.0}", pct.clamp(0.0, 100.0))) "%" } {} }
        span.progress-label { (format!("{pct:.0}%")) }
    }
}

pub async fn dashboard(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let cfg = st.config().await;
    let si = tokio::task::spawn_blocking(|| sysinfo::gather(SERVICES)).await.unwrap_or_default();
    let mem_used = si.mem_total_kb.saturating_sub(si.mem_avail_kb);
    let mem_pct = if si.mem_total_kb > 0 { mem_used as f64 * 100.0 / si.mem_total_kb as f64 } else { 0.0 };
    let disk_pct = if si.disk_total_kb > 0 { si.disk_used_kb as f64 * 100.0 / si.disk_total_kb as f64 } else { 0.0 };
    let role = |name: &str| cfg.interfaces.iter().find(|i| i.enabled && i.device == name).map(|i| i.label());

    let body = html! {
        div.dash {
            div.dash-col {
                (panel_flush("System Information", html! {
                    table.table.kv {
                        tr { th { "Name" } td { (si.hostname) } }
                        tr { th { "User" } td { (s.user) } }
                        tr { th { "System" } td { (si.os) } }
                        tr { th { "Kernel" } td { (si.kernel) } }
                        tr { th { "Version" } td { "vsfw " (env!("CARGO_PKG_VERSION")) } }
                        tr { th { "CPU" } td { (si.cpu_model) br; span.muted { (si.cpus) " CPUs" } } }
                        tr { th { "Uptime" } td { (fmt_uptime(si.uptime_secs)) } }
                        tr { th { "Load average" } td { (format!("{:.2}, {:.2}, {:.2}", si.load[0], si.load[1], si.load[2])) } }
                        tr { th { "Memory usage" } td { (bar(mem_pct)) div.muted { (fmt_kb(mem_used)) " of " (fmt_kb(si.mem_total_kb)) } } }
                        tr { th { "Disk usage (/)" } td { (bar(disk_pct)) div.muted { (fmt_kb(si.disk_used_kb)) " of " (fmt_kb(si.disk_total_kb)) } } }
                    }
                }))
            }
            div.dash-col {
                (panel_flush("Interfaces", html! {
                    table.table {
                        thead { tr { th { "Interface" } th { "Status" } th { "Addresses" } } }
                        tbody {
                            @for i in &si.ifaces {
                                tr {
                                    td {
                                        @if let Some(r) = role(&i.name) { strong { (r) } br; }
                                        span.muted { (i.name) }
                                    }
                                    td {
                                        @if i.up { span.badge.badge-ok { "up" } } @else { span.badge.badge-bad { "down" } }
                                    }
                                    td.mono {
                                        @if i.addrs.is_empty() { span.muted { "none" } }
                                        @for a in &i.addrs { div { (a) } }
                                    }
                                }
                            }
                        }
                    }
                }))
                (panel_flush("Gateways", html! {
                    table.table.kv {
                        tr { th { "IPv4" } td.mono { (si.gateway4.as_deref().unwrap_or("none")) } }
                        tr { th { "IPv6" } td.mono { (si.gateway6.as_deref().unwrap_or("none")) } }
                    }
                }))
                (panel_flush("Services", html! {
                    table.table {
                        tbody {
                            @for (name, state) in &si.services {
                                tr {
                                    td { (name) }
                                    td {
                                        @match state.as_str() {
                                            "active" => span.badge.badge-ok { "running" },
                                            "inactive" => span.badge.badge-muted { "stopped" },
                                            "failed" => span.badge.badge-bad { "failed" },
                                            other => span.badge.badge-muted { (other) },
                                        }
                                    }
                                }
                            }
                        }
                    }
                }))
            }
        }
    };
    html(page(&ctx, &["Status", "Dashboard"], body))
}

// ---------- System > General ----------

fn general_form(c: &Config, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("System", html! {
                (text_field("Hostname", "hostname", &c.system.hostname, "Name of the firewall, without the domain."))
                (text_field("Domain", "domain", &c.system.domain, "Local domain, e.g. home.example.com."))
                (text_field("Timezone", "timezone", &c.system.timezone, "e.g. America/New_York"))
                (textarea_field("DNS servers", "dns_servers", &c.system.dns_servers.join("\n"), 3,
                    "Upstream servers the DNS forwarder sends queries to. One per line."))
            }))
            (panel("Management Access", html! {
                (check_field("SSH", "ssh", c.management.ssh, "Allow SSH to the firewall", ""))
                (number_field("Web UI port", "webui_port", c.management.webui_port, "HTTPS port for this web interface. Takes effect after a restart."))
                (textarea_field("Allow from WAN", "wan_allow_from", &c.management.wan_allow_from.join("\n"), 3,
                    "Networks that may reach SSH and the web UI from the WAN side, one per line. Leave empty to block all WAN management (recommended when the WAN is the internet)."))
            }))
            (save_bar(""))
        }
    }
}

pub async fn general(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    html(page(&ctx, &["System", "General Setup"], general_form(&c, &[])))
}

pub async fn general_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let host = fget(&f, "hostname");
            let domain = fget(&f, "domain");
            if !is_hostname(&host) {
                e.push("Hostname may only contain letters, digits and hyphens.".into());
            }
            if !is_domain(&domain) {
                e.push("Domain isn't valid.".into());
            }
            let dns = flist(&f, "dns_servers");
            for d in &dns {
                if !is_ipv4(d) && !is_ipv6(d) {
                    e.push(format!("DNS server '{d}' isn't an IP address."));
                }
            }
            let allow = flist(&f, "wan_allow_from");
            for a in &allow {
                if !is_ip_or_net(a) {
                    e.push(format!("'{a}' isn't an address or network."));
                }
            }
            let port = fget(&f, "webui_port").parse::<u16>().unwrap_or(0);
            if port == 0 {
                e.push("Web UI port must be 1-65535.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            c.system.hostname = host;
            c.system.domain = domain;
            c.system.timezone = fget(&f, "timezone");
            c.system.dns_servers = dns;
            c.management.ssh = fon(&f, "ssh");
            c.management.webui_port = port;
            c.management.wan_allow_from = allow;
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/general", "success", "Saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let mut c = st.config().await;
            c.system.hostname = fget(&f, "hostname");
            c.system.domain = fget(&f, "domain");
            html(page(&ctx, &["System", "General Setup"], general_form(&c, &e)))
        }
    }
}

// ---------- Interfaces ----------

/// Physical network devices on this system, plus the current one if it's missing.
fn device_options(current: &str, ifs: &[sysinfo::IfInfo]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = ifs
        .iter()
        .filter(|i| !i.name.contains('.'))
        .map(|i| (i.name.clone(), format!("{} ({})", i.name, i.mac)))
        .collect();
    if !current.is_empty() && !v.iter().any(|(n, _)| n == current) {
        v.insert(0, (current.to_string(), format!("{current} (not on this system)")));
    }
    v
}

fn role_badge(i: &Interface) -> Markup {
    html! {
        @if i.is_wan() { span.badge.badge-warn { "WAN" } } @else { span.badge.badge-info { "LAN" } }
    }
}

pub async fn assignments(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
    let used: Vec<&str> = c.interfaces.iter().flat_map(|i| [i.device.as_str(), i.vlan_parent.as_str()]).collect();
    let free: Vec<&sysinfo::IfInfo> = ifs.iter().filter(|i| !i.name.contains('.') && !used.contains(&i.name.as_str())).collect();
    let devs = device_options("", &ifs);
    let body = html! {
        (panel_flush("Interface Assignments", html! {
            table.table {
                thead { tr {
                    th { "Interface" } th { "Type" } th { "Network port" } th { "IPv4" } th { "IPv6" } th { "Status" } th.actions { "Actions" }
                } }
                tbody {
                    @for i in &c.interfaces {
                        tr class=[(!i.enabled).then_some("disabled")] {
                            td { strong { (i.label()) } br; span.muted.mono { (i.id) } }
                            td { (role_badge(i)) }
                            td.mono {
                                (i.device)
                                @if i.is_vlan() { br; span.muted { "VLAN " (i.vlan_tag) " on " (i.vlan_parent) } }
                            }
                            td.mono { (i.ipv4) }
                            td.mono { @if i.ipv6 == "track" { "track " (i.track_interface) } @else { (i.ipv6) } }
                            td { @if i.enabled { span.badge.badge-ok { "enabled" } } @else { span.badge.badge-muted { "disabled" } } }
                            td.actions {
                                a.icon-btn href={ "/interfaces/" (i.id) } title="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/interfaces/{}/delete", i.id), ICON_DELETE, "Delete", "danger",
                                    Some(&format!("Delete interface {}?", i.label()))))
                            }
                        }
                    }
                }
            }
        }))
        form method="post" {
            (panel("Add Interface", html! {
                (text_field("Description", "description", "", "e.g. GUEST, IOT, WAN2."))
                (select_field("Type", "role", "lan", &[("lan", "LAN: an internal network"), ("wan", "WAN: an internet connection")], ""))
                (select_field("Network port", "device", free.first().map(|i| i.name.as_str()).unwrap_or(""), &as_opts(&devs), ""))
                (number_field("VLAN tag", "vlan_tag", 0, "1-4094 to make a VLAN on that port; 0 for the port itself."))
            }))
            div.form-actions { button.btn.btn-success type="submit" { (PreEscaped(ICON_ADD)) " Add interface" } }
        }
        @if !free.is_empty() {
            p.help { "Ports not used yet: " @for (n, i) in free.iter().enumerate() { @if n > 0 { ", " } span.mono { (i.name) } } "." }
        }
    };
    html(page(&ctx, &["Interfaces", "Assignments"], body))
}

/// Device name for a port, or a VLAN on it.
fn vlan_device(port: &str, tag: u16) -> String {
    let name = format!("{port}.{tag}");
    if name.len() <= 15 { name } else { format!("vlan{tag}") }
}

pub async fn iface_add(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let port = fget(&f, "device");
    let tag = fnum(&f, "vlan_tag").unwrap_or(u32::MAX);
    let role = if fget(&f, "role") == "wan" { "wan" } else { "lan" };
    let mut new_id = String::new();
    let r = st
        .mutate(|c| {
            if tag > 4094 {
                return Err(vec!["VLAN tag must be 0-4094.".into()]);
            }
            let id = c.next_opt_id();
            let mut i = Interface { id: id.clone(), description: fget(&f, "description"), role: role.into(), ..Interface::default() };
            if i.description.is_empty() {
                i.description = id.to_uppercase();
            }
            if tag > 0 {
                i.vlan_parent = port.clone();
                i.vlan_tag = tag as u16;
                i.device = vlan_device(&port, tag as u16);
            } else {
                i.device = port.clone();
            }
            if i.is_wan() {
                i.ipv4 = "dhcp".into();
                i.block_private = true;
                i.block_bogons = true;
            }
            let mut e = validate_interface(c, &i);
            if c.active().any(|x| x.device == i.device) {
                e.push(format!("{} is already assigned to another interface.", i.device));
            }
            if !e.is_empty() {
                return Err(e);
            }
            new_id = id;
            c.interfaces.push(i);
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, &format!("/interfaces/{new_id}"), "success", "Interface added. Set its addresses below, then add firewall rules for it: new interfaces block everything until you do."),
        Err(e) => back(&st, &s, "/interfaces", "danger", e.join("\n")),
    }
}

pub async fn iface_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let r = st
        .mutate(|c| {
            let Some(i) = c.iface(&id) else { return Err(vec!["That interface no longer exists.".into()]) };
            if i.is_wan() && c.wans().filter(|w| w.id != id).count() == 0 && i.enabled {
                return Err(vec!["This is the only WAN interface; it can't be deleted.".into()]);
            }
            let refs = c.iface_references(&id);
            if !refs.is_empty() {
                return Err(vec![format!("{} is still used by {}. Change or delete those first.", i.label(), refs.join(", "))]);
            }
            c.interfaces.retain(|x| x.id != id);
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/interfaces", "success", "Interface deleted."),
        Err(e) => back(&st, &s, "/interfaces", "danger", e.join("\n")),
    }
}

fn iface_form(c: &Config, i: &Interface, ifs: &[sysinfo::IfInfo], errs: &[String]) -> Markup {
    let port = if i.is_vlan() { &i.vlan_parent } else { &i.device };
    let devs = device_options(port, ifs);
    let mode4 = match i.ipv4.as_str() {
        "dhcp" => "dhcp",
        "none" => "none",
        _ => "static",
    };
    let mode6 = match i.ipv6.as_str() {
        "dhcp6" | "track" | "none" => i.ipv6.as_str(),
        _ => "static",
    };
    let v4_modes: &[(&str, &str)] =
        if i.is_wan() { &[("dhcp", "DHCP"), ("static", "Static IPv4"), ("none", "None")] } else { &[("static", "Static IPv4"), ("none", "None")] };
    let v6_modes: &[(&str, &str)] = if i.is_wan() {
        &[("dhcp6", "DHCPv6"), ("static", "Static IPv6"), ("none", "None")]
    } else {
        &[("track", "Track a WAN interface (use part of its delegated prefix)"), ("static", "Static IPv6"), ("none", "None")]
    };
    let trackable = iface_choices(c, |w| w.is_wan() && w.ipv6 == "dhcp6");
    html! {
        (errors(errs))
        form method="post" {
            (panel("General Configuration", html! {
                (check_field("Enable", "enabled", i.enabled, "Enable this interface", ""))
                (text_field("Description", "description", &i.description, ""))
                div.form-row { span.label { "Identifier" } div.field { span.mono { (i.id) } div.help { "Used in rules, e.g. " span.mono { (i.id) "-net" } " is this interface's subnet." } } }
                (select_field("Type", "role", &i.role, &[("wan", "WAN: an internet connection"), ("lan", "LAN: an internal network")],
                    "WAN interfaces get outbound NAT, reserved-network blocking and a default route. Changing the type changes the address choices below after you save."))
                (select_field("Network port", "device", port, &as_opts(&devs), ""))
                (number_field("VLAN tag", "vlan_tag", i.vlan_tag, "1-4094 to use a VLAN on that port; 0 for the port itself."))
                (number_field("MTU", "mtu", i.mtu, "0 = the default."))
            }))
            (panel("IPv4", html! {
                (select_field("IPv4 configuration", "ipv4_mode", mode4, v4_modes, ""))
                (text_field("IPv4 address", "ipv4_static", if mode4 == "static" { &i.ipv4 } else { "" }, "With prefix length, e.g. 192.168.10.1/24."))
                @if i.is_wan() {
                    (text_field("Gateway", "gateway4", &i.gateway4, "For a static address: the upstream router."))
                    (text_field("DHCP hostname", "dhcp_hostname", &i.dhcp_hostname, "Sent to the ISP's DHCP server. Some ISPs need a specific value."))
                    (text_field("Reject leases from", "dhcp_reject_from", &i.dhcp_reject_from.join(", "),
                        "Ignore offers from these DHCP servers, e.g. a modem that hands out a private address while it boots."))
                }
            }))
            (panel("IPv6", html! {
                (select_field("IPv6 configuration", "ipv6_mode", mode6, v6_modes, ""))
                (text_field("IPv6 address", "ipv6_static", if mode6 == "static" { &i.ipv6 } else { "" }, "With prefix length, e.g. 2001:db8:1::1/64."))
                @if i.is_wan() {
                    (number_field("Delegated prefix length", "pd_length", i.pd_length, "Prefix size to request from the ISP, e.g. 56. 0 = don't request one."))
                    (check_field("Prefix only", "ipv6_prefix_only", i.ipv6_prefix_only, "Request only a prefix, no address on this interface", ""))
                } @else {
                    @if trackable.is_empty() {
                        div.form-row { span.label { "Track interface" } div.field { span.muted { "No WAN interface uses DHCPv6." } } }
                    } @else {
                        (select_field("Track interface", "track_interface", &i.track_interface, &as_opts(&trackable), ""))
                    }
                    (number_field("Prefix ID", "track_prefix_id", i.track_prefix_id, "Which /64 of the delegated prefix to use. Give each LAN interface its own."))
                }
            }))
            (panel("Reserved Networks", html! {
                (check_field("Block private networks", "block_private", i.block_private, "Block traffic from private and CGNAT addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7)", "Usually on for WAN interfaces only."))
                (check_field("Block bogon networks", "block_bogons", i.block_bogons, "Block traffic from reserved and unassigned address ranges", ""))
            }))
            (save_bar("/interfaces"))
        }
    }
}

pub async fn interface(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id) else { return not_found() };
    let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
    html(page(&ctx, &["Interfaces", &i.label()], iface_form(&c, i, &ifs, &[])))
}

fn iface_from_form(f: &F, old: &Interface) -> Result<Interface, Vec<String>> {
    let mut e = vec![];
    let mut i = old.clone();
    i.enabled = fon(f, "enabled");
    i.description = fget(f, "description");
    i.role = if fget(f, "role") == "wan" { "wan".into() } else { "lan".into() };
    let port = fget(f, "device");
    let tag = fnum(f, "vlan_tag").unwrap_or(u32::MAX);
    if tag > 4094 {
        e.push("VLAN tag must be 0-4094.".into());
    } else if tag > 0 {
        i.vlan_parent = port.clone();
        i.vlan_tag = tag as u16;
        i.device = vlan_device(&port, tag as u16);
    } else {
        i.vlan_parent.clear();
        i.vlan_tag = 0;
        i.device = port;
    }
    i.mtu = fnum(f, "mtu").unwrap_or(1);
    // The form showed the choices for the old type; a type change falls back to sensible values.
    i.ipv4 = match fget(f, "ipv4_mode").as_str() {
        "static" => fget(f, "ipv4_static"),
        "dhcp" if i.is_wan() => "dhcp".into(),
        "none" => "none".into(),
        _ if i.is_wan() => "dhcp".into(),
        _ => "none".into(),
    };
    if old.is_wan() {
        i.gateway4 = fget(f, "gateway4");
        i.dhcp_hostname = fget(f, "dhcp_hostname");
        i.dhcp_reject_from = flist(f, "dhcp_reject_from");
        i.pd_length = fnum(f, "pd_length").unwrap_or(999).min(255) as u8;
        i.ipv6_prefix_only = fon(f, "ipv6_prefix_only");
    } else {
        i.track_interface = fget(f, "track_interface");
        i.track_prefix_id = fnum(f, "track_prefix_id").unwrap_or(0);
    }
    i.ipv6 = match (fget(f, "ipv6_mode").as_str(), i.is_wan()) {
        ("static", _) => fget(f, "ipv6_static"),
        ("dhcp6", true) => "dhcp6".into(),
        ("track", false) if !i.track_interface.is_empty() => "track".into(),
        _ => "none".into(),
    };
    i.block_private = fon(f, "block_private");
    i.block_bogons = fon(f, "block_bogons");
    if i.ipv4 != "dhcp" && i.ipv4 != "none" && !is_cidr4(&i.ipv4) {
        e.push("IPv4 address must include the prefix length, e.g. 192.168.10.1/24.".into());
    }
    if e.is_empty() { Ok(i) } else { Err(e) }
}

pub async fn interface_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Form(f): Form<F>) -> Response {
    let mut shown: Option<Interface> = None;
    let r = st
        .mutate(|c| {
            let old = c.iface(&id).cloned().ok_or(vec!["That interface no longer exists.".to_string()])?;
            let i = iface_from_form(&f, &old)?;
            shown = Some(i.clone());
            let mut e = if i.enabled { validate_interface(c, &i) } else { vec![] };
            if i.enabled && c.active().any(|x| x.id != i.id && x.device == i.device) {
                e.push(format!("{} is already assigned to another interface.", i.device));
            }
            if !i.is_wan() && old.is_wan() && !c.wans().any(|w| w.id != i.id) {
                e.push("This is the only WAN interface; it can't become a LAN interface.".into());
            }
            if !i.enabled && old.enabled && old.is_wan() && !c.wans().any(|w| w.id != i.id) {
                e.push("This is the only WAN interface; it can't be disabled.".into());
            }
            if i.is_wan() && !old.is_wan() {
                let n = c.dhcp4.iter().filter(|d| d.interface == id && d.enabled).count();
                if n > 0 {
                    e.push("Turn off this interface's DHCP server before making it a WAN interface.".into());
                }
            }
            if !i.is_wan() && old.is_wan() && c.nat.port_forwards.iter().any(|p| p.interface == id) {
                e.push("Port forwards use this interface; move or delete them before making it a LAN interface.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            *c.iface_mut(&id).unwrap() = i;
            Ok(())
        })
        .await;
    let to = format!("/interfaces/{id}");
    match r {
        Ok(()) => back(&st, &s, &to, "success", "Saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let Some(old) = c.iface(&id) else { return not_found() };
            let i = shown.unwrap_or_else(|| old.clone());
            let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
            html(page(&ctx, &["Interfaces", &old.label()], iface_form(&c, &i, &ifs, &e)))
        }
    }
}
