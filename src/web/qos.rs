//! Firewall > Traffic Shaper: the Priorities, Limits and Status tabs (the Shaper tab is
//! src/web/shaper.rs).

use super::shaper::{mbit, parse_mbit};
use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

const PRIO: &str = "/firewall/shaper/priorities";
const LIMITS: &str = "/firewall/shaper/limits";
const STATUS: &str = "/firewall/shaper/status";

pub fn shaper_tabs(active: &str) -> Markup {
    tabs(&[("Shaper", "/firewall/shaper"), ("Priorities", PRIO), ("Limits", LIMITS), ("Status", STATUS)], active)
}

fn prio_label(k: &str) -> &'static str {
    QOS_PRIORITIES.iter().find(|p| p.0 == k).map(|p| p.1.split(':').next().unwrap_or(p.1)).unwrap_or("?")
}

fn prio_badge(k: &str) -> Markup {
    let class = match k {
        "highest" => "badge-ok",
        "high" => "badge-info",
        "low" => "badge-muted",
        _ => "badge-muted",
    };
    html! { span class={ "badge " (class) } { (prio_label(k)) } }
}

fn proto_port(r: &QosRule) -> String {
    let p = match r.protocol.as_str() {
        "any" | "" => "Any".to_string(),
        "tcp/udp" => "TCP and UDP".into(),
        x => x.to_uppercase(),
    };
    if r.port.is_empty() { p } else { format!("{p} {}", r.port) }
}

fn shaped(c: &Config) -> bool {
    c.sqm.iter().any(|q| q.enabled && c.iface(&q.interface).is_some_and(|i| i.enabled && i.is_wan()))
}

fn rate(kbit: u32) -> String {
    if kbit == 0 { "—".into() } else { format!("{} Mbit/s", mbit(kbit)) }
}

// ---------- Priorities ----------

pub async fn priorities(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let n = c.qos.rules.len();
    let body = html! {
        (shaper_tabs(PRIO))
        p.lead {
            "Priorities decide which traffic goes first when a WAN is busy. The first matching rule sets a connection's priority, in both directions; other traffic is Normal. "
            "Highest is for small, delay-sensitive traffic: CAKE gives it precedence up to a quarter of the line. Low gives way to everything else."
        }
        @if !shaped(&c) {
            div.alert.alert-warning { "Priorities take effect only on a WAN with the shaper on. " a href="/firewall/shaper" { "Shaper" } }
        }
        (panel_flush("Priority Rules", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Priority" } th { "Local hosts" } th { "Remote hosts" } th { "Protocol and port" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.qos.rules.is_empty() { (empty_row(7, "No priority rules: all traffic is Normal.")) }
                    @for (i, r) in c.qos.rules.iter().enumerate() {
                        @let href = format!("{PRIO}/edit/{i}");
                        tr class=[(!r.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit rule" {
                            td { (switch_btn(&format!("{PRIO}/{i}/toggle"), r.enabled, "this rule", None)) }
                            td { (prio_badge(&r.priority)) }
                            td { (addr_label(&c, if r.local.is_empty() { "any" } else { &r.local })) }
                            td { (addr_label(&c, if r.remote.is_empty() { "any" } else { &r.remote })) }
                            td { (proto_port(r)) }
                            td { (r.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                @if i > 0 { (post_btn(&format!("{PRIO}/{i}/up"), ICON_UP, "Move up", "", None)) } @else { span.icon-btn {} }
                                @if i + 1 < n { (post_btn(&format!("{PRIO}/{i}/down"), ICON_DOWN, "Move down", "", None)) } @else { span.icon-btn {} }
                                (post_btn(&format!("{PRIO}/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this rule?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href=(format!("{PRIO}/edit/new")) { (PreEscaped(ICON_ADD)) " Add rule" } }
    };
    html(page(&ctx, &["Firewall", "Traffic Shaper", "Priorities"], body))
}

fn prio_form(c: &Config, r: &QosRule, errs: &[String]) -> Markup {
    let prios: Vec<(&str, &str)> = QOS_PRIORITIES.iter().map(|p| (p.0, p.1)).collect();
    html! {
        (errors(errs))
        form method="post" {
            (panel("Priority Rule", html! {
                (check_field("Disabled", "disabled", !r.enabled, "Disable this rule", ""))
                (select_field("Priority", "priority", &r.priority, &prios, ""))
                (addr_picker(c, "Local hosts", "local", &r.local, "The LAN side: hosts, a network or an alias. Any for every host.", AddrChoices { firewall: false, interfaces: true }))
                (addr_picker(c, "Remote hosts", "remote", &r.remote, "The internet side. Normally Any.", AddrChoices { firewall: false, interfaces: false }))
                (select_field("Protocol", "protocol", &r.protocol, &[("any", "Any"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP and UDP")], ""))
                (port_picker(c, "Port", "port", &r.port, "The remote service's port (443, 3478-3481), or the local port of a forwarded service. TCP and UDP only.", true, true))
                (text_field("Description", "description", &r.description, ""))
            }))
            (save_bar(PRIO))
        }
    }
}

pub async fn prio_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let r = match parse_idx(&idx) {
        Some(Idx::New) => QosRule { enabled: true, priority: "highest".into(), protocol: "any".into(), ..Default::default() },
        Some(Idx::At(i)) => match c.qos.rules.get(i) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Traffic Shaper", "Priorities", if idx == "new" { "Add" } else { "Edit" }], prio_form(&c, &r, &[])))
}

fn any_to_empty(s: String) -> String {
    if s == "any" { String::new() } else { s }
}

pub async fn prio_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let r = QosRule {
        enabled: !fon(&f, "disabled"),
        priority: fget(&f, "priority"),
        local: any_to_empty(fpick(&f, "local")),
        remote: any_to_empty(fpick(&f, "remote")),
        protocol: fget(&f, "protocol"),
        port: fpick(&f, "port").trim().to_string(),
        description: fget(&f, "description").trim().to_string(),
    };
    let res = st
        .mutate(|c| {
            let e = validate_qos_rule(c, &r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.qos.rules.push(r.clone()),
                Idx::At(i) => *c.qos.rules.get_mut(i).ok_or(vec!["The rule does not exist.".to_string()])? = r.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, PRIO, "success", "Priority rule saved. Apply the change to use it."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Traffic Shaper", "Priorities", "Edit"], prio_form(&c, &r, &e)))
        }
    }
}

/// toggle, delete, up, down on a list entry.
fn list_op<T>(l: &mut Vec<T>, idx: usize, op: &str, on: impl FnOnce(&mut T)) -> std::result::Result<(), Vec<String>> {
    if idx >= l.len() {
        return Err(vec!["The entry does not exist.".into()]);
    }
    match op {
        "toggle" => on(&mut l[idx]),
        "delete" => {
            l.remove(idx);
        }
        "up" if idx > 0 => l.swap(idx, idx - 1),
        "down" if idx + 1 < l.len() => l.swap(idx, idx + 1),
        "up" | "down" => {}
        _ => return Err(vec!["Unknown action.".into()]),
    }
    Ok(())
}

pub async fn prio_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st.mutate(|c| list_op(&mut c.qos.rules, idx, &op, |r| r.enabled = !r.enabled)).await;
    match res {
        Ok(()) => Redirect::to(PRIO).into_response(),
        Err(e) => back(&st, &s, PRIO, "danger", e.join("\n")),
    }
}

// ---------- Limits ----------

pub async fn limits(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        (shaper_tabs(LIMITS))
        p.lead {
            "Limits cap the internet traffic of hosts: each host on its own (every guest gets 20 Mbit/s), or all of them together (the guest network shares 20 Mbit/s). "
            "Traffic over the limit is dropped, which slows TCP down to the limit. Traffic between local networks is not limited."
        }
        (panel_flush("Bandwidth Limits", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Hosts" } th { "Applies to" } th { "Download" } th { "Upload" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.qos.limits.is_empty() { (empty_row(7, "No bandwidth limits.")) }
                    @for (i, l) in c.qos.limits.iter().enumerate() {
                        @let href = format!("{LIMITS}/edit/{i}");
                        tr class=[(!l.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit limit" {
                            td { (switch_btn(&format!("{LIMITS}/{i}/toggle"), l.enabled, "this limit", None)) }
                            td { (addr_label(&c, if l.target.is_empty() { "any" } else { &l.target })) }
                            td { @if l.per_host { "Each host" } @else { "All together" } }
                            td.nowrap { (rate(l.download_kbit)) }
                            td.nowrap { (rate(l.upload_kbit)) }
                            td { (l.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("{LIMITS}/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this limit?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href=(format!("{LIMITS}/edit/new")) { (PreEscaped(ICON_ADD)) " Add limit" } }
    };
    html(page(&ctx, &["Firewall", "Traffic Shaper", "Limits"], body))
}

fn limit_form(c: &Config, l: &BandwidthLimit, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Bandwidth Limit", html! {
                (check_field("Disabled", "disabled", !l.enabled, "Disable this limit", ""))
                (addr_picker(c, "Hosts", "target", &l.target, "A host, a network, an interface's subnet (a guest network) or an alias.", AddrChoices { firewall: false, interfaces: true }))
                (select_field("Applies to", "per_host", if l.per_host { "each" } else { "all" }, &[("each", "Each host: every host gets these speeds"), ("all", "All together: the hosts share these speeds")], ""))
                (text_field("Download (Mbit/s)", "download", &mbit(l.download_kbit), "From the internet to the hosts. Blank: not limited."))
                (text_field("Upload (Mbit/s)", "upload", &mbit(l.upload_kbit), "From the hosts to the internet. Blank: not limited."))
                (text_field("Description", "description", &l.description, ""))
            }))
            (save_bar(LIMITS))
        }
    }
}

pub async fn limit_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let l = match parse_idx(&idx) {
        Some(Idx::New) => BandwidthLimit { enabled: true, per_host: true, ..Default::default() },
        Some(Idx::At(i)) => match c.qos.limits.get(i) {
            Some(l) => l.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Traffic Shaper", "Limits", if idx == "new" { "Add" } else { "Edit" }], limit_form(&c, &l, &[])))
}

pub async fn limit_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let mut errs = vec![];
    let mut speed = |name: &str, what: &str| {
        parse_mbit(&fget(&f, name)).unwrap_or_else(|| {
            errs.push(format!("The {what} limit must be a number of Mbit/s."));
            0
        })
    };
    let l = BandwidthLimit {
        enabled: !fon(&f, "disabled"),
        target: any_to_empty(fpick(&f, "target")),
        per_host: fget(&f, "per_host") != "all",
        download_kbit: speed("download", "download"),
        upload_kbit: speed("upload", "upload"),
        description: fget(&f, "description").trim().to_string(),
    };
    let res = st
        .mutate(|c| {
            let mut e = errs.clone();
            if e.is_empty() {
                e = validate_bandwidth_limit(c, &l);
            }
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.qos.limits.push(l.clone()),
                Idx::At(i) => *c.qos.limits.get_mut(i).ok_or(vec!["The limit does not exist.".to_string()])? = l.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, LIMITS, "success", "Bandwidth limit saved. Apply the change to use it."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Traffic Shaper", "Limits", "Edit"], limit_form(&c, &l, &e)))
        }
    }
}

pub async fn limit_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st.mutate(|c| list_op(&mut c.qos.limits, idx, &op, |l| l.enabled = !l.enabled)).await;
    match res {
        Ok(()) => Redirect::to(LIMITS).into_response(),
        Err(e) => back(&st, &s, LIMITS, "danger", e.join("\n")),
    }
}

// ---------- Status ----------

fn delay(us: u64) -> String {
    match us {
        0 => "0 ms".into(),
        u if u < 10_000 => format!("{:.1} ms", u as f64 / 1000.0),
        u => format!("{} ms", u / 1000),
    }
}

fn status_body(c: &Config, queues: &[crate::sqm::Queue], counters: &HashMap<String, (u64, u64)>) -> Markup {
    let label = |dev: &str| c.interfaces.iter().find(|i| i.device == dev).map(|i| i.label()).unwrap_or_else(|| dev.to_string());
    html! {
        (shaper_tabs(STATUS))
        div.live-panels {
            @if queues.is_empty() {
                div.alert.alert-info { "The shaper is not running on any WAN. " a href="/firewall/shaper" { "Shaper" } }
            }
            @for q in queues {
                @let total: u64 = q.tins.iter().map(|t| t.1).sum();
                (panel_flush(&format!("{} {}", label(&q.dev), if q.upload { "Upload" } else { "Download" }), html! {
                    p.panel-note {
                        "Now " strong { (super::traffic::fmt_bps(total as f64)) } " of " (super::traffic::fmt_bps(q.rate as f64)) "."
                        @if q.mode != "diffserv4" { " One class per priority needs priority rules." }
                    }
                    table.table.no-stack {
                        thead { tr { th { "Priority" } th { "Now" } th { "Sent" } th { "Average delay" } th { "Peak delay" } th { "Dropped" } th { "ECN marked" } th { "Flows" } } }
                        tbody {
                            @for (t, r) in q.tins.iter().rev() {
                                tr {
                                    td { (t.name) }
                                    td.nowrap { (super::traffic::fmt_bps(*r as f64)) }
                                    td.nowrap { (super::usage::bytes(t.sent_bytes)) }
                                    td.nowrap { (delay(t.avg_delay_us)) }
                                    td.nowrap { (delay(t.peak_delay_us)) }
                                    td { (t.drops) }
                                    td { (t.ecn_marks) }
                                    td { (t.flows) }
                                }
                            }
                        }
                    }
                }))
            }
            @if !c.qos.rules.is_empty() {
                (panel_flush("Priority Rules", html! {
                    table.table {
                        thead { tr { th { "#" } th { "Priority" } th { "Rule" } th { "Packets" } th { "Bytes" } } }
                        tbody {
                            @for (i, r) in c.qos.rules.iter().enumerate() {
                                @let (p, b) = counters.get(&format!("priority {}", i + 1)).copied().unwrap_or_default();
                                tr class=[(!r.enabled).then_some("disabled")] {
                                    td { (i + 1) } td { (prio_badge(&r.priority)) }
                                    td { @if r.description.is_empty() { (proto_port(r)) } @else { (r.description) } }
                                    td { (p) } td.nowrap { (super::usage::bytes(b)) }
                                }
                            }
                        }
                    }
                }))
            }
            @if !c.qos.limits.is_empty() {
                (panel_flush("Bandwidth Limits", html! {
                    table.table {
                        thead { tr { th { "#" } th { "Hosts" } th { "Dropped downloading" } th { "Dropped uploading" } } }
                        tbody {
                            @for (i, l) in c.qos.limits.iter().enumerate() {
                                @let d = counters.get(&format!("limit {}d", i + 1)).copied().unwrap_or_default();
                                @let u = counters.get(&format!("limit {}u", i + 1)).copied().unwrap_or_default();
                                tr class=[(!l.enabled).then_some("disabled")] {
                                    td { (i + 1) }
                                    td { (addr_label(c, if l.target.is_empty() { "any" } else { &l.target })) @if !l.description.is_empty() { " " span.muted { (l.description) } } }
                                    td { (d.0) " packets, " (super::usage::bytes(d.1)) }
                                    td { (u.0) " packets, " (super::usage::bytes(u.1)) }
                                }
                            }
                        }
                    }
                }))
            }
        }
        p.help {
            "Delays are the time packets wait in the shaper's queue: a few milliseconds while the line is busy means the shaper is working. "
            "Drops and ECN marks are how CAKE tells senders to slow down; some are normal. Counters run from the last apply. The page refreshes every few seconds."
        }
    }
}

pub async fn status(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let counters: HashMap<String, (u64, u64)> = if c.qos.rules.is_empty() && c.qos.limits.is_empty() {
        HashMap::new()
    } else {
        st.privileged(&["qos", "counters"]).await.ok().and_then(|t| serde_json::from_str(t.trim()).ok()).unwrap_or_default()
    };
    let queues = tokio::task::spawn_blocking(|| crate::sqm::queues(std::time::Duration::from_secs(1))).await.unwrap_or_default();
    html(page(&ctx, &["Firewall", "Traffic Shaper", "Status"], status_body(&c, &queues, &counters)))
}
