//! Dashboard, System > General, and Interfaces.

use super::ui::*;
use super::*;
use crate::model::*;
use crate::sysinfo::{self, fmt_kb, fmt_uptime};
use axum::extract::Path;
use axum::Extension;
use maud::{Markup, html};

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
    let role = |name: &str| {
        if name == cfg.interfaces.wan.ifname {
            Some(cfg.interfaces.wan.description.clone())
        } else if name == cfg.interfaces.lan.ifname {
            Some(cfg.interfaces.lan.description.clone())
        } else {
            None
        }
    };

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

fn iface_options(current: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = sysinfo::interfaces()
        .into_iter()
        .map(|i| (i.name.clone(), format!("{} ({})", i.name, i.mac)))
        .collect();
    if !current.is_empty() && !v.iter().any(|(n, _)| n == current) {
        v.insert(0, (current.to_string(), format!("{current} (not present on this system)")));
    }
    v
}

fn opts(v: &[(String, String)]) -> Vec<(&str, &str)> {
    v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

fn wan_form(c: &Config, errs: &[String]) -> Markup {
    let w = &c.interfaces.wan;
    let ifs = iface_options(&w.ifname);
    let mode4 = if w.ipv4 == "dhcp" { "dhcp" } else { "static" };
    html! {
        (errors(errs))
        form method="post" {
            (panel("General Configuration", html! {
                (text_field("Description", "description", &w.description, ""))
                (select_field("Network port", "ifname", &w.ifname, &opts(&ifs), "The Linux network interface used for WAN."))
                (select_field("IPv4 configuration", "ipv4_mode", mode4, &[("dhcp", "DHCP"), ("static", "Static IPv4")], ""))
                (select_field("IPv6 configuration", "ipv6", &w.ipv6, &[("dhcp6", "DHCPv6"), ("none", "None")], ""))
                (number_field("MTU", "mtu", w.mtu, "Leave 0 for the default."))
            }))
            (panel("Static IPv4", html! {
                (text_field("IPv4 address", "ipv4_static", if mode4 == "static" { &w.ipv4 } else { "" }, "Address with prefix length, e.g. 203.0.113.10/24."))
                (text_field("Gateway", "gateway4", &w.gateway4, ""))
            }))
            (panel("DHCP Client", html! {
                (text_field("Hostname", "dhcp_hostname", &w.dhcp_hostname, "Sent to the ISP's DHCP server. Some ISPs require a specific value."))
                (text_field("Reject leases from", "dhcp_reject_from", &w.dhcp_reject_from.join(", "),
                    "Ignore offers from these DHCP servers, e.g. a modem that hands out a private address while it boots."))
            }))
            (panel("DHCPv6 Client", html! {
                (number_field("Delegated prefix length", "pd_length", w.pd_length, "Prefix size to request from the ISP, e.g. 64 or 56. 0 = don't request one."))
                (check_field("Prefix only", "ipv6_prefix_only", w.ipv6_prefix_only, "Request only a prefix, no address on the WAN itself", ""))
            }))
            (panel("Reserved Networks", html! {
                (check_field("Block private networks", "block_private", w.block_private, "Block traffic from private and CGNAT addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7)", ""))
                (check_field("Block bogon networks", "block_bogons", w.block_bogons, "Block traffic from reserved and unassigned address ranges", ""))
            }))
            (save_bar(""))
        }
    }
}

fn lan_form(c: &Config, errs: &[String]) -> Markup {
    let l = &c.interfaces.lan;
    let ifs = iface_options(&l.ifname);
    html! {
        (errors(errs))
        form method="post" {
            (panel("General Configuration", html! {
                (text_field("Description", "description", &l.description, ""))
                (select_field("Network port", "ifname", &l.ifname, &opts(&ifs), "The Linux network interface used for LAN."))
                (text_field("IPv4 address", "address", &l.address, "Address with prefix length, e.g. 192.168.1.1/24."))
            }))
            (panel("IPv6", html! {
                (check_field("Track WAN", "ipv6_track_wan", l.ipv6_track_wan, "Use a /64 from the WAN's delegated prefix", ""))
                (number_field("Prefix ID", "ipv6_prefix_id", l.ipv6_prefix_id, "Which /64 of the delegated prefix to use (0 = the first)."))
            }))
            (save_bar(""))
        }
    }
}

pub async fn interface(State(st): State<S>, Extension(s): Extension<Sess>, Path(iface): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    match iface.as_str() {
        "wan" => html(page(&ctx, &["Interfaces", &c.interfaces.wan.description], wan_form(&c, &[]))),
        "lan" => html(page(&ctx, &["Interfaces", &c.interfaces.lan.description], lan_form(&c, &[]))),
        _ => not_found(),
    }
}

pub async fn interface_save(
    State(st): State<S>,
    Extension(s): Extension<Sess>,
    Path(iface): Path<String>,
    Form(f): Form<F>,
) -> Response {
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let ifname = fget(&f, "ifname");
            match iface.as_str() {
                "wan" => {
                    if ifname == c.interfaces.lan.ifname {
                        e.push("WAN and LAN can't use the same network port.".into());
                    }
                    let ipv4 = if fget(&f, "ipv4_mode") == "dhcp" { "dhcp".to_string() } else { fget(&f, "ipv4_static") };
                    if ipv4 != "dhcp" && !is_cidr4(&ipv4) {
                        e.push("Static IPv4 address must look like 203.0.113.10/24.".into());
                    }
                    let gw = fget(&f, "gateway4");
                    if ipv4 != "dhcp" && !is_ipv4(&gw) {
                        e.push("A static WAN needs an IPv4 gateway.".into());
                    }
                    let reject = flist(&f, "dhcp_reject_from");
                    for r in &reject {
                        if !is_ipv4(r) {
                            e.push(format!("'{r}' isn't an IPv4 address."));
                        }
                    }
                    let pd = fnum(&f, "pd_length").unwrap_or(999);
                    if pd > 64 {
                        e.push("Delegated prefix length must be 0-64.".into());
                    }
                    let mtu = fnum(&f, "mtu").unwrap_or(1);
                    if mtu != 0 && !(576..=9216).contains(&mtu) {
                        e.push("MTU must be 0 (default) or 576-9216.".into());
                    }
                    if !e.is_empty() {
                        return Err(e);
                    }
                    let w = &mut c.interfaces.wan;
                    w.description = fget(&f, "description");
                    w.ifname = ifname;
                    w.ipv4 = ipv4;
                    w.gateway4 = gw;
                    w.ipv6 = if fget(&f, "ipv6") == "dhcp6" { "dhcp6".into() } else { "none".into() };
                    w.mtu = mtu;
                    w.dhcp_hostname = fget(&f, "dhcp_hostname");
                    w.dhcp_reject_from = reject;
                    w.pd_length = pd as u8;
                    w.ipv6_prefix_only = fon(&f, "ipv6_prefix_only");
                    w.block_private = fon(&f, "block_private");
                    w.block_bogons = fon(&f, "block_bogons");
                }
                "lan" => {
                    if ifname == c.interfaces.wan.ifname {
                        e.push("WAN and LAN can't use the same network port.".into());
                    }
                    let addr = fget(&f, "address");
                    if !is_cidr4(&addr) {
                        e.push("IPv4 address must look like 192.168.1.1/24.".into());
                    }
                    if !e.is_empty() {
                        return Err(e);
                    }
                    let l = &mut c.interfaces.lan;
                    l.description = fget(&f, "description");
                    l.ifname = ifname;
                    l.address = addr;
                    l.ipv6_track_wan = fon(&f, "ipv6_track_wan");
                    l.ipv6_prefix_id = fnum(&f, "ipv6_prefix_id").unwrap_or(0);
                }
                _ => return Err(vec!["Unknown interface.".into()]),
            }
            Ok(())
        })
        .await;
    let to = format!("/interfaces/{iface}");
    match r {
        Ok(()) => back(&st, &s, &to, "success", "Saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let form = if iface == "wan" { wan_form(&c, &e) } else { lan_form(&c, &e) };
            html(page(&ctx, &["Interfaces", &iface.to_uppercase()], form))
        }
    }
}
