//! System > Routing (gateways, static routes) and Status > Routes.

use super::ui::*;
use super::*;
use crate::gwmon::{self, GwStatus};
use crate::model::*;
use axum::extract::Path;
use axum::Extension;
use maud::{Markup, PreEscaped, html};
use serde_json::Value;

const TABS: &[(&str, &str)] = &[("Gateways", "/system/routing"), ("Static Routes", "/system/routing/routes")];

// ---------- gateway status, shared with the dashboard ----------

pub fn status_badge(s: &str) -> Markup {
    let (class, text) = match s {
        "online" => ("badge-ok", "Online"),
        "degraded" => ("badge-warn", "Degraded"),
        "down" => ("badge-bad", "Down"),
        "no gateway" => ("badge-bad", "No gateway"),
        "pending" => ("badge-muted", "Measuring"),
        "off" => ("badge-muted", "Not monitored"),
        _ => ("badge-muted", "Unknown"),
    };
    html! { span class={ "badge " (class) } { (text) } }
}

fn fmt_ms(v: Option<f64>) -> String {
    match v {
        Some(v) if v < 10.0 => format!("{v:.1} ms"),
        Some(v) => format!("{v:.0} ms"),
        None => "–".into(),
    }
}

fn fmt_pct(v: Option<f64>) -> String {
    v.map(|v| format!("{v:.0}%")).unwrap_or_else(|| "–".into())
}

/// One row per WAN and family: the monitor's view, or the routing table when not monitored.
pub struct GwRow {
    pub iface: Interface,
    pub family: u8,
    pub st: Option<GwStatus>,
    /// Gateway from the routing table, when the monitor has none.
    pub route_gw: Option<String>,
}

pub fn gateway_rows(c: &Config) -> Vec<GwRow> {
    let st = gwmon::status();
    // The monitor's file is stale when the service stopped.
    let fresh = crate::apply::now().saturating_sub(st.updated) < 30;
    let routes4 = ip_routes("-4");
    let routes6 = ip_routes("-6");
    let mut rows = vec![];
    for w in c.wans() {
        for (fam, on, routes) in [(4u8, w.ipv4 != "none", &routes4), (6u8, w.ipv6 != "none", &routes6)] {
            if !on {
                continue;
            }
            let s = if fresh { st.gateways.iter().find(|g| g.interface == w.id && g.family == fam).cloned() } else { None };
            let route_gw = gwmon::parse_gateway(&serde_json::to_string(routes).unwrap_or_default(), &w.device);
            rows.push(GwRow { iface: w.clone(), family: fam, st: s, route_gw });
        }
    }
    rows
}

fn ip_routes(fam: &str) -> Value {
    std::process::Command::new("ip")
        .args(["-j", fam, "route", "show", "table", "main"])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice(&o.stdout).ok())
        .unwrap_or(Value::Array(vec![]))
}

pub fn gateway_table(rows: &[GwRow], with_actions: bool) -> Markup {
    let cols = if with_actions { 7 } else { 5 };
    html! {
        table.table {
            thead { tr {
                th { "Interface" } th { "Gateway" }
                @if with_actions { th { "Monitor" } }
                th { "Status" } th { "Latency" } th { "Loss" }
                @if with_actions { th.actions { "Actions" } }
            } }
            tbody {
                @if rows.is_empty() { (empty_row(cols, "No WAN interface has IPv4 or IPv6 enabled.")) }
                @for r in rows {
                    @let gw = r.st.as_ref().map(|s| s.gateway.clone()).filter(|g| !g.is_empty()).or(r.route_gw.clone());
                    @let status = match (&r.st, r.iface.monitor) { (Some(s), _) => s.status.clone(), (None, false) => "off".into(), (None, true) => "unknown".into() };
                    tr {
                        td { strong { (r.iface.label()) } " " span.muted { "IPv" (r.family) } }
                        td.mono { @match &gw { Some(g) => (g), None => span.muted { "none" } } }
                        @if with_actions {
                            td.mono.small {
                                @if !r.iface.monitor { span.muted { "off" } }
                                @else {
                                    @let ip = if r.family == 4 { &r.iface.monitor_ip4 } else { &r.iface.monitor_ip6 };
                                    @if ip.is_empty() { span.muted { "the gateway" } } @else { (ip) }
                                }
                            }
                        }
                        td {
                            (status_badge(&status))
                            @if let Some(s) = &r.st { @if !s.reason.is_empty() { " " span.muted.small { (s.reason) } } }
                            @if status == "unknown" { br; span.muted.small { "The monitor is not running. Apply the configuration to start it." } }
                        }
                        td.mono { (fmt_ms(r.st.as_ref().and_then(|s| s.latency_ms))) }
                        td.mono { (fmt_pct(r.st.as_ref().and_then(|s| s.loss_pct))) }
                        @if with_actions {
                            td.actions { a.icon-btn href={ "/system/routing/gateway/" (r.iface.id) } title="Edit" { (PreEscaped(ICON_EDIT)) } }
                        }
                    }
                }
            }
        }
    }
}

// ---------- System > Routing > Gateways ----------

fn thresholds_form(c: &Config, errs: &[String]) -> Markup {
    let g = &c.gateway_monitor;
    html! {
        (errors(errs))
        form method="post" action="/system/routing" {
            (panel("Default Gateway", html! {
                @let wans: Vec<(String, String)> = std::iter::once((String::new(), "First WAN in the interface list".to_string())).chain(c.wans().map(|w| (w.id.clone(), w.label()))).collect();
                (select_field("IPv4", "default_wan4", &c.default_wan4, &as_opts(&wans), "The WAN whose gateway carries the internet traffic. The other WANs' gateways are backups: their default routes stay installed with a lower priority, in interface order."))
                (select_field("IPv6", "default_wan6", &c.default_wan6, &as_opts(&wans), ""))
            }))
            (panel("Monitoring Thresholds", html! {
                p.muted.small { "Each monitored gateway is pinged once per second. Latency and loss are averaged over the last 60 seconds. After a start (a boot, a new gateway), lost pings and replies slower than the high latency threshold are not counted until 5 prompt replies come in a row, for up to 30 pings." }
                (number_field("Degraded latency (ms)", "latency_high", g.latency_high, "Average latency at which a gateway is shown as degraded."))
                (number_field("Down latency (ms)", "latency_down", g.latency_down, "Average latency at which a gateway is shown as down."))
                (number_field("Degraded loss (%)", "loss_high", g.loss_high, "Packet loss at which a gateway is shown as degraded."))
                (number_field("Down loss (%)", "loss_down", g.loss_down, "Packet loss at which a gateway is shown as down."))
            }))
            (save_bar(""))
        }
    }
}

async fn gateways_page(st: &S, s: &Sess, errs: &[String]) -> Response {
    let ctx = st.ctx(s).await;
    let c = st.config().await;
    let rows = { let c = c.clone(); tokio::task::spawn_blocking(move || gateway_rows(&c)).await.unwrap_or_default() };
    let body = html! {
        (tabs(TABS, "/system/routing"))
        p.lead {
            "A gateway is the upstream router of a WAN interface. Gateways come from DHCP and router advertisements, or from the static address settings of the interface. "
            "Monitoring pings each gateway, or another address beyond it, to measure latency and packet loss."
        }
        (panel_flush("Gateways", gateway_table(&rows, true)))
        (thresholds_form(&c, errs))
    };
    html(page(&ctx, &["System", "Routing", "Gateways"], body))
}

pub async fn gateways(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    gateways_page(&st, &s, &[]).await
}

pub async fn thresholds_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let n = |k: &str| fget(&f, k).parse::<u32>().unwrap_or(0);
    let g = GatewayMonitor { latency_high: n("latency_high"), latency_down: n("latency_down"), loss_high: n("loss_high"), loss_down: n("loss_down") };
    let (d4, d6) = (fget(&f, "default_wan4"), fget(&f, "default_wan6"));
    let r = st
        .mutate(|c| {
            for (fam, id) in [("IPv4", &d4), ("IPv6", &d6)] {
                if !id.is_empty() && c.iface(id).is_none_or(|i| !i.is_wan() || !i.enabled) {
                    return Err(vec![format!("Default {fam} gateway: choose an enabled WAN interface.")]);
                }
            }
            c.gateway_monitor = g.clone();
            (c.default_wan4, c.default_wan6) = (d4.clone(), d6.clone());
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/routing", "success", "Saved."),
        Err(e) => gateways_page(&st, &s, &e).await,
    }
}

fn gateway_form(i: &Interface, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel(&format!("Gateway of {}", i.label()), html! {
                @if is_cidr4(&i.ipv4) || is_cidr6(&i.ipv6) {
                    p.muted.small {
                        "Static gateway addresses are set on the interface page: "
                        a href={ "/interfaces/" (i.id) } { (i.label()) } "."
                    }
                }
                (check_field("Monitoring", "monitor", i.monitor, "Ping the gateway to measure latency and packet loss", ""))
                (text_field("IPv4 monitor address", "monitor_ip4", &i.monitor_ip4,
                    "Address pinged in place of the IPv4 gateway. When blank, the gateway itself is pinged. Example: 1.1.1.1 (tests the path beyond the ISP's first router)."))
                (text_field("IPv6 monitor address", "monitor_ip6", &i.monitor_ip6,
                    "Address pinged in place of the IPv6 gateway. When blank, the gateway itself is pinged. Example: 2606:4700:4700::1111."))
            }))
            (save_bar("/system/routing"))
        }
    }
}

pub async fn gateway_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(i) = c.iface(&id).filter(|i| i.is_wan()) else { return not_found() };
    html(page(&ctx, &["System", "Routing", "Gateways", &i.label()], gateway_form(i, &[])))
}

pub async fn gateway_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Form(f): Form<F>) -> Response {
    let (on, ip4, ip6) = (fon(&f, "monitor"), fget(&f, "monitor_ip4"), fget(&f, "monitor_ip6"));
    let r = st
        .mutate(|c| {
            let Some(i) = c.iface_mut(&id).filter(|i| i.is_wan()) else { return Err(vec!["The interface does not exist.".into()]) };
            i.monitor = on;
            i.monitor_ip4 = ip4.clone();
            i.monitor_ip6 = ip6.clone();
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/routing", "success", "Saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let Some(mut i) = c.iface(&id).cloned() else { return not_found() };
            (i.monitor, i.monitor_ip4, i.monitor_ip6) = (on, ip4, ip6);
            html(page(&ctx, &["System", "Routing", "Gateways", &i.label()], gateway_form(&i, &e)))
        }
    }
}

// ---------- System > Routing > Static Routes ----------

pub async fn routes(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        (tabs(TABS, "/system/routing/routes"))
        p.lead {
            "A static route sends traffic for a network to a router other than the default gateway. "
            "Example: a lab network 10.50.0.0/16 behind a second router at 192.168.1.2 on the LAN."
        }
        (panel_flush("Static Routes", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Network" } th { "Gateway" } th { "Interface" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.routes.is_empty() { (empty_row(6, "No static routes.")) }
                    @for (n, r) in c.routes.iter().enumerate() {
                        tr class=[(!r.enabled).then_some("disabled")] data-href={ "/system/routing/routes/edit/" (n) } {
                            td { (switch_btn(&format!("/system/routing/routes/{n}/toggle"), r.enabled, "this route", None)) }
                            td.mono { (r.network) }
                            td.mono { @if r.gateway.is_empty() { span.muted { "directly connected" } } @else { (r.gateway) } }
                            td { (c.iface(&r.interface).map(|i| i.label()).unwrap_or_else(|| r.interface.clone())) }
                            td { (r.description) }
                            td.actions {
                                a.icon-btn href={ "/system/routing/routes/edit/" (n) } title="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/system/routing/routes/{n}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this route?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/system/routing/routes/edit/new" { (PreEscaped(ICON_ADD)) " Add route" } }
    };
    html(page(&ctx, &["System", "Routing", "Static Routes"], body))
}

fn route_form(c: &Config, r: &StaticRoute, errs: &[String]) -> Markup {
    let ifaces = iface_choices(c, |_| true);
    html! {
        (errors(errs))
        form method="post" {
            (panel("Static Route", html! {
                (check_field("Enabled", "enabled", r.enabled, "Install this route", ""))
                (text_field("Network", "network", &r.network, "Destination network in CIDR notation. Example: 10.50.0.0/16 or 2001:db8:50::/48."))
                (select_field("Interface", "interface", &r.interface, &as_opts(&ifaces), "Interface the traffic leaves through."))
                (text_field("Gateway", "gateway", &r.gateway,
                    "Router that forwards the traffic, on the selected interface's network. When blank, the network is reached directly on the interface. dhcp: the gateway a WAN learns automatically (DHCP for IPv4 networks, router advertisements for IPv6 networks)."))
                (text_field("Description", "description", &r.description, ""))
            }))
            (save_bar("/system/routing/routes"))
        }
    }
}

pub async fn route_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let r = match parse_idx(&idx) {
        Some(Idx::New) => StaticRoute { interface: c.interfaces.iter().find(|i| !i.is_wan() && i.enabled).map(|i| i.id.clone()).unwrap_or_default(), ..Default::default() },
        Some(Idx::At(i)) => match c.routes.get(i) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    let title = if idx == "new" { "Add Route" } else { "Edit Route" };
    html(page(&ctx, &["System", "Routing", "Static Routes", title], route_form(&c, &r, &[])))
}

pub async fn route_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let r = StaticRoute {
        enabled: fon(&f, "enabled"),
        network: fget(&f, "network"),
        gateway: fget(&f, "gateway"),
        interface: fget(&f, "interface"),
        description: fget(&f, "description"),
    };
    let res = st
        .mutate(|c| {
            let e = validate_route(c, &r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.routes.push(r.clone()),
                Idx::At(i) => *c.routes.get_mut(i).ok_or(vec!["The route does not exist.".to_string()])? = r.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/system/routing/routes", "success", "Route saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["System", "Routing", "Static Routes", "Edit Route"], route_form(&c, &r, &e)))
        }
    }
}

pub async fn route_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let r = st
        .mutate(|c| {
            if idx >= c.routes.len() {
                return Err(vec!["The route does not exist.".into()]);
            }
            match op.as_str() {
                "toggle" => c.routes[idx].enabled = !c.routes[idx].enabled,
                "delete" => {
                    c.routes.remove(idx);
                }
                _ => return Err(vec!["Unknown operation.".into()]),
            }
            Ok(())
        })
        .await;
    match (r, op.as_str()) {
        (Ok(()), "delete") => back(&st, &s, "/system/routing/routes", "success", "Route deleted."),
        (Ok(()), _) => Redirect::to("/system/routing/routes").into_response(),
        (Err(e), _) => back(&st, &s, "/system/routing/routes", "danger", e.join("\n")),
    }
}

// ---------- Status > Routes ----------

fn proto_label(p: &str) -> &str {
    match p {
        "kernel" => "Connected",
        "dhcp" => "DHCP",
        "static" | "boot" => "Static",
        "ra" => "Router advertisement",
        "redirect" => "ICMP redirect",
        x => x,
    }
}

fn route_table(c: &Config, v: &Value) -> Markup {
    let label = |dev: &str| c.interfaces.iter().find(|i| i.device == dev && i.enabled).map(|i| i.label());
    let rows: Vec<&Value> = v.as_array().map(|a| a.iter().filter(|r| r["type"].as_str().map(|t| t == "unicast").unwrap_or(true)).collect()).unwrap_or_default();
    html! {
        div.table-wrap {
            table.table {
                thead { tr { th { "Destination" } th { "Gateway" } th { "Interface" } th { "Source" } th { "Metric" } th { "Preferred source" } } }
                tbody {
                    @if rows.is_empty() { (empty_row(6, "No routes.")) }
                    @for r in rows {
                        @let dev = r["dev"].as_str().unwrap_or("");
                        @let dst = r["dst"].as_str().unwrap_or("");
                        tr {
                            td.mono { @if dst == "default" { strong { "default" } } @else { (dst) } }
                            td.mono { @match r["gateway"].as_str() { Some(g) => (g), None => span.muted { "directly connected" } } }
                            td { @match label(dev) { Some(l) => { (l) " " span.muted { (dev) } }, None => (dev) } }
                            td { (proto_label(r["protocol"].as_str().unwrap_or("kernel"))) }
                            td.mono { @if let Some(m) = r["metric"].as_u64() { (m) } }
                            td.mono { (r["prefsrc"].as_str().unwrap_or("")) }
                        }
                    }
                }
            }
        }
    }
}

pub async fn status_routes(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let (v4, v6) = tokio::task::spawn_blocking(|| (ip_routes("-4"), ip_routes("-6"))).await.unwrap_or_default();
    let body = html! {
        p.lead {
            "The routing tables in use. Connected routes come from interface addresses; DHCP and router advertisement routes come from the ISP. "
            "Static routes are set under " a href="/system/routing/routes" { "System > Routing" } "."
        }
        (panel_flush("IPv4 Routes", route_table(&c, &v4)))
        (panel_flush("IPv6 Routes", route_table(&c, &v6)))
    };
    html(page(&ctx, &["Status", "Routes"], body))
}
