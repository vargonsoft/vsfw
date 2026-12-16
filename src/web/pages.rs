//! Dashboard, System > General, and Interfaces.

use super::ui::*;
use super::*;
use crate::model::*;
use crate::sysinfo::{self, fmt_kb, fmt_uptime};
use super::services::after;
use axum::extract::{Path, Query};
use axum::Extension;
use maud::{Markup, PreEscaped, html};

/// Dashboard services: unit and what it does. vsfw-* units exist only when the
/// configuration uses them (Apply installs or removes their unit files).
const SERVICES: &[(&str, &str)] = &[
    ("systemd-networkd", "Interfaces"),
    ("nftables", "Firewall"),
    ("vsfw-dnsmasq", "DNS and DHCP"),
    ("vsfw-dnswatch", "Upstream DNS tracking"),
    ("vsfw-gwmon", "Gateway monitoring"),
    ("vsfw-chrony", "Time (NTP)"),
    ("vsfw-ddns", "Dynamic DNS"),
    ("vsfw-miniupnpd", "UPnP and NAT-PMP"),
    ("vsfw-syslog", "Remote syslog"),
    ("vsfw-sqm", "Traffic shaper (SQM)"),
    ("ssh", "SSH"),
];

const UNIT_NAMES: &[&str] = &["systemd-networkd", "nftables", "vsfw-dnsmasq", "vsfw-dnswatch", "vsfw-gwmon", "vsfw-chrony", "vsfw-ddns", "vsfw-miniupnpd", "vsfw-syslog", "vsfw-sqm", "ssh"];

/// running | off (not used by the configuration) | not installed | stopped | failed
fn service_state(unit: &str, active: &str) -> &'static str {
    match active {
        "active" | "activating" | "reloading" => return "running",
        "failed" => return "failed",
        _ => {}
    }
    if let Some((_, program)) = crate::apply::UNITS.iter().find(|(u, _)| *u == unit) {
        if !std::path::Path::new(&format!("/etc/systemd/system/{unit}.service")).exists() {
            return "off";
        }
        if !std::path::Path::new(program).exists() {
            return "not installed";
        }
    }
    "stopped"
}

fn bar(pct: f64) -> Markup {
    let cls = if pct > 90.0 { "bar danger" } else if pct > 75.0 { "bar warn" } else { "bar" };
    html! {
        div.progress { div class=(cls) style={ "width:" (format!("{:.0}", pct.clamp(0.0, 100.0))) "%" } {} }
        span.progress-label { (format!("{pct:.0}%")) }
    }
}

pub async fn dashboard(State(st): State<S>, Extension(s): Extension<Sess>, headers: axum::http::HeaderMap) -> Response {
    let ctx = st.ctx(&s).await;
    let cfg = st.config().await;
    let si = tokio::task::spawn_blocking(|| sysinfo::gather(UNIT_NAMES)).await.unwrap_or_default();
    let mem_used = si.mem_total_kb.saturating_sub(si.mem_avail_kb);
    let mem_pct = if si.mem_total_kb > 0 { mem_used as f64 * 100.0 / si.mem_total_kb as f64 } else { 0.0 };
    let disk_pct = if si.disk_total_kb > 0 { si.disk_used_kb as f64 * 100.0 / si.disk_total_kb as f64 } else { 0.0 };
    let gw_rows = { let c = cfg.clone(); tokio::task::spawn_blocking(move || super::routing::gateway_rows(&c)).await.unwrap_or_default() };
    let role = |name: &str| cfg.interfaces.iter().find(|i| i.enabled && i.device == name).map(|i| i.label());
    // WANs that ask for a delegated prefix: device and the prefixes received.
    let pd: Vec<(String, Vec<String>)> = {
        let devs: Vec<String> = cfg.wans().filter(|w| w.ipv6 == "dhcp6" && w.pd_length > 0).map(|w| w.device.clone()).collect();
        tokio::task::spawn_blocking(move || devs.into_iter().map(|d| { let p = sysinfo::delegated(&d); (d, p) }).collect()).await.unwrap_or_default()
    };

    // Opening or reloading the page checks GitHub (with the cooldown); the page's own
    // refresh every 5 seconds never does, so an open dashboard does not poll GitHub.
    if !headers.contains_key("x-vsfw-live") {
        super::updates::check_release_now(&st).await;
    }
    let rel = crate::updates::read_release_state();
    let body = html! {
        div.dash {
            div.dash-col {
                (panel_flush("System Information", html! {
                    table.table.kv {
                        tr { th { "Name" } td { (si.hostname) } }
                        tr { th { "User" } td { (s.user) } }
                        tr { th { "System" } td { (si.os) } }
                        tr { th { "Kernel" } td { (si.kernel) } }
                        tr { th { "Version" } td {
                            "vsfw " (env!("VSFW_VERSION"))
                            @if let Some(r) = rel.update() {
                                br; a href="/system/updates" { span.badge.badge-warn { "vsfw " (r.version) " is available" } }
                            } @else if rel.latest.is_some() && rel.error.is_empty() {
                                " " span.muted.small { "(up to date)" }
                            }
                        } }
                        tr { th { "CPU" } td { (si.cpu_model) br; span.muted { (si.cpus) " CPUs" } } }
                        tr { th { "CPU usage" } td {
                            @match st.cpu_percent() {
                                Some(p) => { (bar(p)) div.muted.small { "Last " (super::CPU_WINDOW) " seconds" } }
                                None => span.muted { "Measuring…" }
                            }
                        } }
                        tr { th { "Uptime" } td {
                            (fmt_uptime(si.uptime_secs))
                            @if ctx.user_rec.as_ref().is_some_and(|u| u.is_admin()) {
                                div.dash-power { (super::power::restart_button()) " " a.small href="/system/power" { "More…" } }
                            }
                        } }
                        tr { th { "Load average" } td { (format!("{:.2}, {:.2}, {:.2}", si.load[0], si.load[1], si.load[2])) } }
                        tr { th { "Memory usage" } td { (bar(mem_pct)) div.muted { (fmt_kb(mem_used)) " of " (fmt_kb(si.mem_total_kb)) } } }
                        @if si.swap_total_kb > 0 {
                            @let used = si.swap_total_kb.saturating_sub(si.swap_free_kb);
                            tr { th { "Swap usage" } td { (bar(used as f64 * 100.0 / si.swap_total_kb as f64)) div.muted { (fmt_kb(used)) " of " (fmt_kb(si.swap_total_kb)) } } }
                        }
                        tr { th { "Disk usage (/)" } td { (bar(disk_pct)) div.muted { (fmt_kb(si.disk_used_kb)) " of " (fmt_kb(si.disk_total_kb)) } } }
                        // Connections the firewall tracks: when the table is full, new ones are dropped.
                        @if let Some((n, max)) = crate::sysinfo::conntrack() {
                            tr { th { "State table" } td {
                                (bar(n as f64 * 100.0 / max.max(1) as f64))
                                div.muted { (crate::sysinfo::fmt_count(n)) " of " (crate::sysinfo::fmt_count(max)) " connections " a.small href="/diagnostics/states" { "States" } }
                            } }
                        }
                    }
                }))
                @for i in cfg.interfaces.iter().filter(|i| i.enabled) {
                    (panel(&format!("Traffic: {} (last 5 minutes)", i.label()), super::traffic::chart(&st, &i.device, &i.label(), "live", true)))
                }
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
                                        @if !i.mac.is_empty() { br; span.mono.muted.small title="MAC address" { (i.mac) } }
                                    }
                                    td {
                                        @if i.up { span.badge.badge-ok { "up" } } @else { span.badge.badge-bad { "down" } }
                                    }
                                    td.mono {
                                        @if i.addrs.is_empty() { span.muted { "none" } }
                                        @for a in &i.addrs { div { (a) } }
                                        @if let Some((_, p)) = pd.iter().find(|(d, _)| *d == i.name) {
                                            @if p.is_empty() { div.muted.small { "No IPv6 prefix delegated yet" } }
                                            @for x in p { div.small { span.muted { "Delegated " } (x) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }))
                (panel_flush("Gateways", super::routing::gateway_table(&gw_rows, false)))
                (panel_flush("Services", html! {
                    table.table {
                        tbody {
                            @for (unit, active) in &si.services {
                                @let what = SERVICES.iter().find(|(u, _)| u == unit).map(|(_, w)| *w).unwrap_or(unit.as_str());
                                tr {
                                    td { (what) br; span.muted.small { (unit) } }
                                    td {
                                        @match service_state(unit, active) {
                                            "running" => span.badge.badge-ok { "Running" },
                                            "off" => span.badge.badge-muted title="Not used by the configuration." { "Off" },
                                            "not installed" => span.badge.badge-warn title="The program is not installed." { "Not installed" },
                                            "failed" => span.badge.badge-bad { "Failed" },
                                            _ => span.badge.badge-bad { "Stopped" },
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

/// Time zone select, grouped by region ("America", "Europe", ...).
fn timezone_field(value: &str) -> Markup {
    let zones = crate::sysinfo::timezones();
    let mut groups: Vec<(&str, Vec<&str>)> = vec![];
    for z in zones {
        let region = z.split_once('/').map(|(r, _)| r).unwrap_or("Other");
        match groups.iter_mut().find(|(r, _)| *r == region) {
            Some((_, v)) => v.push(z),
            None => groups.push((region, vec![z])),
        }
    }
    let known = zones.iter().any(|z| z == value);
    html! {
        div.form-row {
            label for="timezone" { "Time zone" }
            div.field {
                select #timezone name="timezone" {
                    @if !known { option value=(value) selected { (value) " (not known to this system)" } }
                    @for (region, list) in &groups {
                        optgroup label=(region) {
                            @for z in list { option value=(z) selected[*z == value] { (z.split_once('/').map(|(_, c)| c).unwrap_or(z).replace('_', " ")) } }
                        }
                    }
                }
                (help("Time zone used for logs and scheduled tasks."))
            }
        }
    }
}

fn general_form(c: &Config, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("System", html! {
                (text_field("Hostname", "hostname", &c.system.hostname, "Hostname of the firewall, without the domain."))
                (text_field("Domain", "domain", &c.system.domain, "Local domain name. Example: home.example.com."))
                (timezone_field(&c.system.timezone))
            }))
            (panel("Management Access", html! {
                (check_field("SSH", "ssh", c.management.ssh, "Allow SSH to the firewall", ""))
                (number_field("Web UI port", "webui_port", c.management.webui_port, "HTTPS port of the web interface. Takes effect after the service restarts."))
                (textarea_field("Allow from WAN", "wan_allow_from", &c.management.wan_allow_from.join("\n"), 3,
                    "Networks permitted to reach SSH and the web interface from WAN interfaces, one per line. When blank, management access from WAN interfaces is blocked (recommended when the WAN faces the internet)."))
            }))
            (save_bar(""))
        }
        (dns_servers_panel(c))
    }
}

/// Upstream DNS servers: entered ones and the ISP's, each with an On/Off switch.
fn dns_servers_panel(c: &Config) -> Markup {
    let st = crate::dnswatch::status();
    let off = &c.system.dns_off;
    let enc = |a: &str| a.replace('%', "%25").replace(':', "%3A");
    let iface_of = |dev: &str| c.interfaces.iter().find(|i| i.device == dev).map(|i| i.label()).unwrap_or_else(|| dev.to_string());
    let source_label = |s: &str| match s {
        "DHCPv4" => "DHCP",
        "DHCPv6" => "DHCPv6",
        "NDisc" => "router advertisement",
        x => x,
    }
    .to_string();
    html! {
        (panel_flush("DNS Servers", html! {
            p.panel-note {
                "Upstream servers used by the DNS forwarder and by the firewall itself. Queries go to every server that is switched on. "
                "Servers provided by the ISP are updated automatically when the WAN connection receives new ones. "
                "A link-local IPv6 server is entered with the interface it is reached on, as in fe80::1%lan."
            }
            table.table data-nosort {
                thead { tr { th.w-switch { "On" } th { "Server" } th { "Source" } th.actions { "Actions" } } }
                tbody {
                    @if c.system.dns_servers.is_empty() && st.learned.is_empty() {
                        (empty_row(4, "No DNS servers are configured or received from the ISP."))
                    }
                    @for a in &c.system.dns_servers {
                        tr class=[off.contains(a).then_some("disabled")] {
                            td { (switch_btn(&format!("/system/dns/toggle?addr={}", enc(a)), !off.contains(a), "this DNS server", None)) }
                            td.mono { (a) }
                            td { "Entered" }
                            td.actions { (post_btn(&format!("/system/dns/delete?addr={}", enc(a)), ICON_DELETE, "Delete", "danger", Some("Delete this DNS server?"))) }
                        }
                    }
                    @for l in &st.learned {
                        @let on = c.system.isp_dns && !off.contains(&l.address);
                        tr class=[(!on).then_some("disabled")] {
                            td {
                                @if c.system.isp_dns { (switch_btn(&format!("/system/dns/toggle?addr={}", enc(&l.address)), on, "this DNS server", None)) }
                                @else { span.badge.badge-muted title="Use ISP servers is off (below)" { "Not used" } }
                            }
                            td.mono { (l.address) }
                            td { "ISP (" (source_label(&l.source)) " on " (iface_of(&l.device)) ")" }
                            td.actions {}
                        }
                    }
                    @if st.learned.is_empty() {
                        tr { td {} td.muted colspan="3" {
                            @if st.updated == 0 { "ISP DNS servers are shown after the configuration is applied and the DNS tracking service is running." }
                            @else { "No DNS servers have been received from the ISP." }
                        } }
                    }
                }
            }
        }))
        form method="post" action="/system/dns/add" {
            div.form-actions.inline-add {
                input type="text" name="addr" placeholder="9.9.9.9, 2620:fe::fe or fe80::1%lan" aria-label="DNS server address" required;
                button.btn.btn-success type="submit" { (PreEscaped(ICON_ADD)) " Add DNS server" }
            }
        }
        form method="post" action="/system/dns/isp" {
            (panel("ISP DNS Servers", html! {
                (check_field("Use ISP servers", "isp_dns", c.system.isp_dns, "Use DNS servers provided by the ISP",
                    "When disabled, servers received on WAN interfaces are listed but not used."))
            }))
            (save_bar(""))
        }
    }
}

type Q = Query<std::collections::HashMap<String, String>>;

pub async fn dns_add(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let a = fget(&f, "addr");
    let r = st
        .mutate(|c| {
            if let Some(m) = crate::model::dns_server_error(c, &a) {
                return Err(vec![m]);
            }
            if c.system.dns_servers.contains(&a) {
                return Err(vec![format!("{a} is already in the list.")]);
            }
            c.system.dns_servers.push(a.clone());
            c.system.dns_off.retain(|x| *x != a);
            Ok(())
        })
        .await;
    after(&st, &s, r, "/system/general", "DNS server added.").await
}

pub async fn dns_toggle(State(st): State<S>, Extension(s): Extension<Sess>, Query(q): Q) -> Response {
    let a = q.get("addr").cloned().unwrap_or_default();
    let r = st
        .mutate(|c| {
            if a.is_empty() {
                return Err(vec!["No DNS server was given.".into()]);
            }
            if c.system.dns_off.contains(&a) {
                c.system.dns_off.retain(|x| *x != a);
            } else {
                c.system.dns_off.push(a.clone());
            }
            Ok(())
        })
        .await;
    match r {
        Ok(()) => Redirect::to("/system/general").into_response(),
        Err(e) => back(&st, &s, "/system/general", "danger", e.join("\n")),
    }
}

pub async fn dns_delete(State(st): State<S>, Extension(s): Extension<Sess>, Query(q): Q) -> Response {
    let a = q.get("addr").cloned().unwrap_or_default();
    let r = st
        .mutate(|c| {
            if !c.system.dns_servers.contains(&a) {
                return Err(vec!["The DNS server does not exist.".into()]);
            }
            c.system.dns_servers.retain(|x| *x != a);
            c.system.dns_off.retain(|x| *x != a);
            Ok(())
        })
        .await;
    after(&st, &s, r, "/system/general", "DNS server deleted.").await
}

pub async fn dns_isp(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let on = fon(&f, "isp_dns");
    let r = st
        .mutate(|c| {
            c.system.isp_dns = on;
            Ok(())
        })
        .await;
    after(&st, &s, r, "/system/general", if on { "ISP DNS servers enabled." } else { "ISP DNS servers disabled." }).await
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
                e.push("Hostname must contain only letters, digits and hyphens.".into());
            }
            if !is_domain(&domain) {
                e.push("Invalid domain name.".into());
            }
            let allow = flist(&f, "wan_allow_from");
            for a in &allow {
                if !is_ip_or_net(a) {
                    e.push(format!("'{a}' is not a valid address or network."));
                }
            }
            let tz = fget(&f, "timezone");
            let zones = crate::sysinfo::timezones();
            if !zones.is_empty() && !zones.iter().any(|z| *z == tz) {
                e.push(format!("Unknown time zone '{tz}'."));
            }
            let port = fget(&f, "webui_port").parse::<u16>().unwrap_or(0);
            if port == 0 {
                e.push("Web interface port must be in the range 1-65535.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            c.system.hostname = host;
            c.system.domain = domain;
            c.system.timezone = tz;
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

/// Network devices on this system (not bridge ports) and the configured bridges, plus
/// the current one if it's missing.
fn device_options(c: &Config, current: &str, ifs: &[sysinfo::IfInfo]) -> Vec<(String, String)> {
    let bridged = |n: &str| c.bridges.iter().any(|b| b.device == n || b.members.iter().any(|m| m == n));
    let mut v: Vec<(String, String)> = ifs
        .iter()
        .filter(|i| !i.name.contains('.') && !bridged(&i.name))
        .map(|i| (i.name.clone(), format!("{} ({})", i.name, i.mac)))
        .collect();
    v.extend(c.bridges.iter().map(|b| (b.device.clone(), format!("{} (bridge: {})", b.device, b.members.join(", ")))));
    for r in c.wifi.radios.iter().filter(|r| r.is_client()) {
        let label = format!("{} (WiFi client: {})", r.device, r.client.ssid);
        match v.iter_mut().find(|(d, _)| *d == r.device) {
            Some(x) => x.1 = label,
            None => v.push((r.device.clone(), label)),
        }
    }
    for r in &c.wifi.radios {
        for n in &r.networks {
            if bridged(&n.device) {
                continue;
            }
            let label = format!("{} (WiFi: {})", n.device, n.ssid);
            match v.iter_mut().find(|(d, _)| *d == n.device) {
                Some(x) => x.1 = label,
                None => v.push((n.device.clone(), label)),
            }
        }
    }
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
    let mut used: Vec<&str> = c.interfaces.iter().flat_map(|i| [i.device.as_str(), i.vlan_parent.as_str()]).collect();
    used.extend(c.bridges.iter().flat_map(|b| b.members.iter().map(String::as_str).chain([b.device.as_str()])));
    let free: Vec<&sysinfo::IfInfo> = ifs.iter().filter(|i| !i.name.contains('.') && !used.contains(&i.name.as_str())).collect();
    let devs = device_options(&c, "", &ifs);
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
                                @if let Some(b) = c.bridges.iter().find(|b| b.device == i.device) { br; span.muted { "bridge: " (b.members.join(", ")) } }
                                @if let Some(m) = ifs.iter().find(|x| x.name == i.device).map(|x| &x.mac).filter(|m| !m.is_empty()) {
                                    br; span.muted.small title="MAC address" { (m) }
                                }
                            }
                            td.mono { (i.ipv4) }
                            td.mono { @if i.ipv6 == "track" { "track " (i.track_interface) } @else { (i.ipv6) } }
                            td { (switch_btn(&format!("/interfaces/{}/toggle", i.id), i.enabled, &format!("interface {}", i.label()),
                                Some("Disable this interface? All traffic on it stops when the change is applied."))) }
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
                (text_field("Description", "description", "", "Display name. Example: GUEST, IOT, WAN2."))
                (select_field("Type", "role", "lan", &[("lan", "LAN (internal network)"), ("wan", "WAN (upstream connection)")], ""))
                (select_field("Network port", "device", free.first().map(|i| i.name.as_str()).unwrap_or(""), &as_opts(&devs), ""))
                (number_field("VLAN tag", "vlan_tag", 0, "802.1Q VLAN ID (1-4094). 0 uses the port untagged."))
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
pub(super) fn vlan_device(port: &str, tag: u16) -> String {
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
        Ok(()) => back(&st, &s, &format!("/interfaces/{new_id}"), "success", "Interface added. Configure its addresses, then add firewall rules. All traffic on a new interface is blocked until rules permit it."),
        Err(e) => back(&st, &s, "/interfaces", "danger", e.join("\n")),
    }
}

pub async fn iface_toggle(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let r = st
        .mutate(|c| {
            let Some(i) = c.iface(&id) else { return Err(vec!["The interface does not exist.".into()]) };
            if i.enabled && i.is_wan() && !c.interfaces.iter().any(|w| w.is_wan() && w.enabled && w.id != id) {
                return Err(vec!["The only WAN interface cannot be disabled.".into()]);
            }
            let i = c.iface_mut(&id).unwrap();
            i.enabled = !i.enabled;
            Ok(())
        })
        .await;
    match r {
        Ok(()) => Redirect::to("/interfaces").into_response(),
        Err(e) => back(&st, &s, "/interfaces", "danger", e.join("\n")),
    }
}

pub async fn iface_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let r = st
        .mutate(|c| {
            let Some(i) = c.iface(&id) else { return Err(vec!["The interface does not exist.".into()]) };
            if i.is_wan() && c.wans().filter(|w| w.id != id).count() == 0 && i.enabled {
                return Err(vec!["The only WAN interface cannot be deleted.".into()]);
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
    let devs = device_options(c, port, ifs);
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
        &[("track", "Track interface (subnet of a WAN's delegated prefix)"), ("static", "Static IPv6"), ("none", "None")]
    };
    let trackable = iface_choices(c, |w| w.is_wan() && w.ipv6 == "dhcp6");
    html! {
        (errors(errs))
        form method="post" {
            (panel("General Configuration", html! {
                (check_field("Enable", "enabled", i.enabled, "Enable this interface", ""))
                (text_field("Description", "description", &i.description, ""))
                div.form-row { span.label { "Identifier" } div.field { span.mono { (i.id) } div.help { "Identifier used in rules. Example: " span.mono { (i.id) "-net" } " is this interface's subnet." } } }
                (select_field("Type", "role", &i.role, &[("wan", "WAN (upstream connection)"), ("lan", "LAN (internal network)")],
                    "WAN interfaces receive outbound NAT, reserved-network blocking and a default route. The available address options change after the type is saved."))
                (select_field("Network port", "device", port, &as_opts(&devs), ""))
                (number_field("VLAN tag", "vlan_tag", i.vlan_tag, "802.1Q VLAN ID (1-4094). 0 uses the port untagged."))
                (number_field("MTU", "mtu", i.mtu, "0 uses the default MTU."))
            }))
            (panel("IPv4", html! {
                (select_field("IPv4 configuration", "ipv4_mode", mode4, v4_modes, ""))
                (text_field("IPv4 address", "ipv4_static", if mode4 == "static" { &i.ipv4 } else { "" }, "Address in CIDR notation. Example: 192.168.10.1/24."))
                @if i.is_wan() {
                    (text_field("Gateway", "gateway4", &i.gateway4, "Upstream gateway. Used only with a static address."))
                    (text_field("DHCP hostname", "dhcp_hostname", &i.dhcp_hostname, "Client identifier sent to the upstream DHCP server. Required by some ISPs."))
                    (text_field("Reject leases from", "dhcp_reject_from", &i.dhcp_reject_from.join(", "),
                        "DHCP servers whose offers are ignored. Example: a modem that issues a private address during startup."))
                }
            }))
            (panel("IPv6", html! {
                (select_field("IPv6 configuration", "ipv6_mode", mode6, v6_modes, ""))
                (text_field("IPv6 address", "ipv6_static", if mode6 == "static" { &i.ipv6 } else { "" }, "Address in CIDR notation. Example: 2001:db8:1::1/64."))
                @if i.is_wan() {
                    (text_field("IPv6 gateway", "gateway6", &i.gateway6, "Upstream IPv6 gateway. Used only with a static IPv6 address."))
                    (number_field("Delegated prefix length", "pd_length", i.pd_length, "Delegated prefix length requested from the ISP. Example: 56. 0 disables prefix delegation."))
                    (check_field("Prefix only", "ipv6_prefix_only", i.ipv6_prefix_only, "Request a delegated prefix only (no interface address)", ""))
                    (check_field("One /64 per network", "pd_per_network", i.pd_per_network, "Request a separate /64 for each network that tracks this interface",
                        "For ISPs whose router delegates /64s only, one per request (AT&T Fiber). The network with Prefix ID 0 gets the /64 delegated as usual; each network with Prefix ID 1 and up gets one more /64 of its own."))
                } @else {
                    @if trackable.is_empty() {
                        div.form-row { span.label { "Track interface" } div.field { span.muted { "No WAN interface is configured for DHCPv6." } } }
                    } @else {
                        (select_field("Track interface", "track_interface", &i.track_interface, &as_opts(&trackable), ""))
                    }
                    (number_field("Prefix ID", "track_prefix_id", i.track_prefix_id, "Index of the /64 subnet taken from the delegated prefix. Each LAN interface requires a unique value."))
                }
            }))
            (panel("Reserved Networks", html! {
                (check_field("Block private networks", "block_private", i.block_private, "Block traffic from private and CGNAT addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7)", "Normally enabled on WAN interfaces only."))
                (check_field("Block bogon networks", "block_bogons", i.block_bogons, "Block traffic from reserved and unassigned (bogon) address ranges", ""))
                @if i.is_wan() {
                    input type="hidden" name="nat_shown" value="1";
                    (check_field("Outbound NAT", "outbound_nat", i.outbound_nat, "Translate traffic from LAN interfaces to this interface's address",
                        "Disable only when the upstream network routes the LAN subnets to this firewall."))
                }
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
        i.gateway6 = fget(f, "gateway6");
        i.dhcp_hostname = fget(f, "dhcp_hostname");
        i.dhcp_reject_from = flist(f, "dhcp_reject_from");
        i.pd_length = fnum(f, "pd_length").unwrap_or(999).min(255) as u8;
        i.ipv6_prefix_only = fon(f, "ipv6_prefix_only");
        i.pd_per_network = fon(f, "pd_per_network");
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
    if f.contains_key("nat_shown") {
        i.outbound_nat = fon(f, "outbound_nat");
    }
    if i.ipv4 != "dhcp" && i.ipv4 != "none" && !is_cidr4(&i.ipv4) {
        e.push("IPv4 address must be in CIDR notation. Example: 192.168.10.1/24.".into());
    }
    if e.is_empty() { Ok(i) } else { Err(e) }
}

pub async fn interface_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Form(f): Form<F>) -> Response {
    let mut shown: Option<Interface> = None;
    let r = st
        .mutate(|c| {
            let old = c.iface(&id).cloned().ok_or(vec!["The interface does not exist.".to_string()])?;
            let i = iface_from_form(&f, &old)?;
            shown = Some(i.clone());
            let mut e = if i.enabled { validate_interface(c, &i) } else { vec![] };
            if i.enabled && c.active().any(|x| x.id != i.id && x.device == i.device) {
                e.push(format!("{} is already assigned to another interface.", i.device));
            }
            if !i.is_wan() && old.is_wan() && !c.wans().any(|w| w.id != i.id) {
                e.push("The only WAN interface cannot be changed to a LAN interface.".into());
            }
            if !i.enabled && old.enabled && old.is_wan() && !c.wans().any(|w| w.id != i.id) {
                e.push("The only WAN interface cannot be disabled.".into());
            }
            if i.is_wan() && !old.is_wan() {
                let n = c.dhcp4.iter().filter(|d| d.interface == id && d.enabled).count();
                if n > 0 {
                    e.push("Disable the DHCP server on this interface before changing it to a WAN interface.".into());
                }
            }
            if !i.is_wan() && old.is_wan() && c.nat.port_forwards.iter().any(|p| p.interface == id) {
                e.push("Port forwards reference this interface. Reassign or delete them before changing it to a LAN interface.".into());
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

// ---------- System > Logging ----------

fn logging_form(c: &Config, errs: &[String]) -> Markup {
    let l = &c.logging;
    html! {
        (errors(errs))
        p.lead { "Settings for the firewall log and the system log. Logs are viewed under Status > Logs." }
        form method="post" {
            (panel("Firewall Log", html! {
                (check_field("Default deny", "default_deny", l.default_deny, "Log packets dropped by the default deny rules",
                    "Packets that no rule permits. Rules with Log set are always logged."))
                (check_field("Blocked networks", "protect", l.protect, "Log packets dropped by Block private networks and Block bogon networks", ""))
                (number_field("Rate limit", "rate", l.rate,
                    "Most entries per second for the two settings above. Excess packets are dropped without an entry. Range: 1-1000."))
            }))
            (panel("System Log", html! {
                (number_field("Disk space (MB)", "journal_mb", l.journal_mb,
                    "Most disk space the system log may use. The oldest entries are removed first. Range: 16-4096."))
            }))
            (panel("Remote Syslog", html! {
                (check_field("Enable", "remote_enabled", l.remote.enabled, "Send logs to remote syslog servers", ""))
                (textarea_field("Servers", "remote_servers", &l.remote.servers.join("\n"), 3,
                    "One per line, at most 4: a host name or IP address, with :port when not 514. IPv6 with a port: [2001:db8::5]:514. Every server receives every entry."))
                (select_field("Protocol", "remote_protocol", &l.remote.protocol, &[("udp", "UDP"), ("tcp", "TCP"), ("tls", "TLS (RFC 5425)")],
                    "UDP: entries are lost when the server cannot be reached. TCP: entries are lost only while the connection is down; messages are framed by octet counting (RFC 6587). TLS: as TCP, encrypted, and the server's certificate is checked; the default port is 6514."))
                (text_field("CA file", "remote_ca_file", &l.remote.ca_file, "TLS with a private CA only: a PEM file on the firewall with the CA that signed the servers' certificates. Blank: the system's CAs."))
                @let srcs: Vec<(String, String)> = std::iter::once((String::new(), "Automatic (by the routing table)".to_string())).chain(c.active().map(|i| (i.id.clone(), i.label()))).collect();
                (select_field("Source address", "remote_source", &l.remote.source, &as_opts(&srcs),
                    "Entries are sent from this interface's address, e.g. the LAN address to reach a server through a VPN."))
                (select_field("Format", "remote_format", &l.remote.format, &[("rfc3164", "BSD (RFC 3164)"), ("rfc5424", "syslog (RFC 5424)")],
                    "RFC 5424 carries the year, microseconds and the time zone."))
                div.form-row {
                    span.label { "Logs to send" }
                    div.field {
                        @for src in crate::logs::SOURCES {
                            label.check {
                                input type="checkbox" name={ "remote_src_" (src.id) } checked[l.remote.sources.iter().any(|s| s == src.id)];
                                " " (src.title)
                            }
                            div.help { (src.about) }
                        }
                        div.help { "The categories of Status > Logs. System is every entry, so the others add nothing to it." }
                    }
                }
            }))
            (save_bar(""))
        }
    }
}

pub async fn logging(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    html(page(&ctx, &["System", "Logging"], logging_form(&c, &[])))
}

pub async fn logging_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let rate = fget(&f, "rate").parse::<u32>().unwrap_or(0);
    let mb = fget(&f, "journal_mb").parse::<u32>().unwrap_or(0);
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            if !(1..=1000).contains(&rate) {
                e.push("Rate limit must be in the range 1-1000.".to_string());
            }
            if !(16..=4096).contains(&mb) {
                e.push("Disk space must be in the range 16-4096 MB.".to_string());
            }
            if !e.is_empty() {
                return Err(e);
            }
            let remote = RemoteSyslog {
                enabled: fon(&f, "remote_enabled"),
                servers: fget(&f, "remote_servers").lines().map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
                protocol: fget(&f, "remote_protocol").to_string(),
                format: fget(&f, "remote_format").to_string(),
                sources: crate::logs::SOURCES.iter().filter(|s| fon(&f, &format!("remote_src_{}", s.id))).map(|s| s.id.to_string()).collect(),
                source: fget(&f, "remote_source").to_string(),
                ca_file: fget(&f, "remote_ca_file").to_string(),
            };
            e.extend(validate_remote_syslog(&remote));
            if !e.is_empty() {
                return Err(e);
            }
            c.logging = Logging { default_deny: fon(&f, "default_deny"), protect: fon(&f, "protect"), rate, journal_mb: mb, remote };
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/logging", "success", "Saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["System", "Logging"], logging_form(&c, &e)))
        }
    }
}
