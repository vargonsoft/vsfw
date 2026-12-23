//! Firewall > Rules, Port Forwards and Aliases.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

fn iface_tabs(c: &Config, active: &str) -> Markup {
    let items: Vec<(String, String)> = std::iter::once(("Floating".to_string(), format!("/firewall/rules/{FLOATING}")))
        .chain(c.rule_ifaces().into_iter().map(|i| (if i.enabled { i.label() } else { format!("{} (off)", i.label()) }, format!("/firewall/rules/{}", i.id))))
        .collect();
    let refs: Vec<(&str, &str)> = items.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    tabs(&refs, active)
}

pub async fn rules_first(State(st): State<S>) -> Response {
    let c = st.config().await;
    let id = c.mgmt_lan().or(c.interfaces.first()).map(|i| i.id.clone()).unwrap_or_default();
    Redirect::to(&format!("/firewall/rules/{id}")).into_response()
}

fn action_icon(action: &str, enabled: bool) -> Markup {
    let (icon, cls, title) = match action {
        "pass" => (ICON_PASS, "act-pass", "Allow"),
        "reject" => (ICON_REJECT, "act-reject", "Reject"),
        _ => (ICON_BLOCK, "act-block", "Block"),
    };
    html! { span class={ "act " (cls) @if !enabled { " off" } } title=(title) { (PreEscaped(icon)) } }
}

const ACTIONS: &[(&str, &str)] = &[("pass", "Allow"), ("block", "Block (drop silently)"), ("reject", "Reject (refuse the connection)")];
const FAMILIES: &[(&str, &str)] = &[("inet46", "IPv4 and IPv6"), ("inet", "IPv4 only"), ("inet6", "IPv6 only")];
const PROTOCOLS: &[(&str, &str)] = &[("any", "Any"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP and UDP"), ("icmp", "ICMP (ping)")];

/// "TCP HTTPS (443)", "Any", "ICMP" plus an address family tag.
fn service_cell(c: &Config, r: &Rule) -> Markup {
    let proto = match r.protocol.as_str() {
        "any" => "Any".to_string(),
        "tcp/udp" => "TCP/UDP".into(),
        "icmp" => "ICMP".into(),
        x => x.to_uppercase(),
    };
    html! {
        (proto)
        @if !r.destination_port.is_empty() { " " (port_cell(c, &r.destination_port)) }
        @match r.family.as_str() { "inet" => span.fam { "IPv4" }, "inet6" => span.fam { "IPv6" }, _ => {} }
    }
}

fn from_cell(c: &Config, r: &Rule) -> Markup {
    html! {
        (addr_label(c, &r.source))
        @if !r.source_port.is_empty() { span.muted { " port " (port_cell(c, &r.source_port)) } }
    }
}

fn iface_name(c: &Config, id: &str) -> String {
    if id == FLOATING {
        return "Floating".into();
    }
    c.iface(id).map(|i| i.label()).unwrap_or_else(|| id.to_uppercase())
}

/// Tags after a rule's description: schedule, limits, floating interfaces.
fn rule_tags(c: &Config, r: &Rule) -> Markup {
    let limits: Vec<String> = [
        (r.max_src_conn > 0).then(|| format!("{} per source", r.max_src_conn)),
        (!r.max_src_rate.is_empty()).then(|| format!("{}s per source", r.max_src_rate)),
        (r.max_states > 0).then(|| format!("{} in total", r.max_states)),
    ]
    .into_iter()
    .flatten()
    .collect();
    html! {
        @if !r.schedule.is_empty() {
            @let on = c.schedules.iter().find(|x| x.name == r.schedule).is_some_and(|x| { let (d, m) = crate::syslog::local_week_minute(); x.active(d, m) });
            " " a.log-tag href="/firewall/schedules" title=(if on { "Schedule active now" } else { "Schedule not active now: the rule does not apply" }) { "⏱ " (r.schedule) @if !on { " (off)" } }
        }
        @if !limits.is_empty() { " " span.log-tag title="Connection limits" { "≤ " (limits.join(", ")) } }
    }
}

fn floating_where(c: &Config, r: &Rule) -> String {
    let ifs = if r.interfaces.is_empty() { "any interface".to_string() } else { r.interfaces.iter().map(|i| iface_name(c, i)).collect::<Vec<_>>().join(", ") };
    let dir = match r.direction.as_str() {
        "out" => "out",
        "any" => "in/out",
        _ => "in",
    };
    format!("{dir}: {ifs}")
}

pub async fn rules(State(st): State<S>, Extension(s): Extension<Sess>, Path(iface): Path<String>) -> Response {
    if iface == FLOATING {
        return floating(st, s).await;
    }
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(w) = c.iface(&iface) else { return not_found() };
    let list: Vec<(usize, &Rule)> = c.rules.iter().enumerate().filter(|(_, r)| r.interface == iface).collect();
    let base = format!("/firewall/rules/{iface}");
    let fwd: Vec<(usize, &PortForward)> = c.nat.port_forwards.iter().enumerate().filter(|(_, p)| p.enabled && p.interface == iface).collect();
    let antilockout = c.mgmt_lan().is_some_and(|l| l.id == iface);
    let ipage = format!("/interfaces/{iface}");
    let auto_link = |href: &str, title: &str| html! { a.btn.btn-default.btn-sm href=(href) { (title) } };
    let body = html! {
        (iface_tabs(&c, &base))
        @if !w.enabled { div.alert.alert-info { (w.label()) " is disabled. These rules are not applied. " a href=(ipage) { "Enable the interface" } } }
        p.lead {
            "Rules on this tab control traffic that enters the firewall from " strong { (w.label()) } ", including traffic addressed to the firewall itself. "
            "Rules are evaluated top to bottom and the first match applies. Traffic that matches no rule is blocked. "
            @if w.is_wan() { "Inbound services for internal hosts are configured under " a href="/firewall/forwards" { "Port Forwards" } "." }
            @if iface == TAILSCALE_ID { "Tailnet devices reach nothing here until a rule allows it: the firewall itself, the LANs, or the internet (exit node). Settings: " a href="/vpn/tailscale" { "VPN > Tailscale" } "." }
        }
        @if iface == TAILSCALE_ID { (super::tailscale::default_rule_offer(&ctx, &c)) }
        (panel_flush("Rules", html! {
            table.table.rules {
                thead { tr { th.w-switch { "On" } th.w-icon {} th { "From" } th { "To" } th { "Service" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if w.block_private {
                        tr.auto { td {} td { (action_icon("block", true)) } td { "Private networks" } td { "any" } td { "Any" }
                            td { "Automatic: block private networks" } td.actions { (auto_link(&ipage, "Interface")) } }
                    }
                    @if w.block_bogons {
                        tr.auto { td {} td { (action_icon("block", true)) } td { "Bogon networks" } td { "any" } td { "Any" }
                            td { "Automatic: block bogon networks" } td.actions { (auto_link(&ipage, "Interface")) } }
                    }
                    @for (i, p) in &fwd {
                        tr.auto { td {} td { (action_icon("pass", true)) } td { (addr_label(&c, &p.source)) }
                            td { span.mono { (p.target) } ":" (if p.target_port.is_empty() { &p.dest_port } else { &p.target_port }) }
                            td { (p.protocol.to_uppercase()) " " (port_cell(&c, &p.dest_port)) span.fam { "IPv4" } }
                            td { "Port forward: " (p.description) } td.actions { (auto_link(&format!("/firewall/forwards/edit/{i}"), "Forward")) } }
                    }
                    @if antilockout {
                        tr.auto { td {} td { (action_icon("pass", true)) } td { "any" } td { (w.label()) " address" }
                            td { "TCP " @if c.management.ssh { "22, " } (c.management.webui_port) }
                            td { "Automatic: anti-lockout (management access)" } td.actions {} }
                    }
                    @if list.is_empty() { (empty_row(7, "No user-defined rules. Traffic not permitted above is blocked.")) }
                    (rule_rows(&c, &base, &list, false))
                    tr.auto.default-deny { td {} td { (action_icon("block", true)) } td { "any" } td { "any" } td { "Any" }
                        td { "Automatic: default deny (all unmatched traffic)" } td.actions {} }
                }
            }
        }))
        div.form-actions {
            a.btn.btn-success href={ (base) "/edit/new" } { (PreEscaped(ICON_ADD)) " Add rule" }
            a.btn.btn-default href={ (base) "/separator/new" } { "Add separator" }
        }
    };
    html(page(&ctx, &["Firewall", "Rules", &w.label()], body))
}

/// The user rules of one tab, separators included.
fn rule_rows(c: &Config, base: &str, list: &[(usize, &Rule)], floating: bool) -> Markup {
    let cols = 7;
    html! {
        @for (pos, (i, r)) in list.iter().enumerate() {
            @let moves = html! {
                @if pos > 0 { (post_btn(&format!("{base}/{i}/up"), ICON_UP, "Move up", "", None)) } @else { span.icon-btn {} }
                @if pos + 1 < list.len() { (post_btn(&format!("{base}/{i}/down"), ICON_DOWN, "Move down", "", None)) } @else { span.icon-btn {} }
            };
            @if r.is_separator() {
                @let href = format!("{base}/separator/{i}");
                tr class={ "separator sep-" (r.color) } data-href=(href) tabindex="0" title="Edit separator" {
                    td colspan=(cols - 1) { (r.description) }
                    td.actions {
                        a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                        (moves)
                        (post_btn(&format!("{base}/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this separator?")))
                    }
                }
            } @else {
                @let href = format!("{base}/edit/{i}");
                tr class=[(!r.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit rule" {
                    td { (switch_btn(&format!("{base}/{i}/toggle"), r.enabled, "this rule", None)) }
                    td { (action_icon(&r.action, true)) @if r.log { span.log-tag title="Logged" { "log" } } }
                    td { (from_cell(c, r)) @if floating { div.small.muted { (floating_where(c, r)) } } }
                    td { (addr_label(c, &r.destination)) }
                    td { (service_cell(c, r)) }
                    td { (r.description) (rule_tags(c, r)) }
                    td.actions {
                        a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                        (moves)
                        (post_btn(&format!("{base}/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this rule?")))
                    }
                }
            }
        }
    }
}

async fn floating(st: S, s: Sess) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let base = format!("/firewall/rules/{FLOATING}");
    let list: Vec<(usize, &Rule)> = c.rules.iter().enumerate().filter(|(_, r)| r.is_floating()).collect();
    let body = html! {
        (iface_tabs(&c, &base))
        p.lead {
            "Floating rules apply to several interfaces at once, and to traffic entering (in) or leaving (out) them. They are evaluated before "
            "the rules of the interface tabs; the first match applies. Outbound rules also apply to connections the firewall itself opens."
        }
        (panel_flush("Floating Rules", html! {
            table.table.rules {
                thead { tr { th.w-switch { "On" } th.w-icon {} th { "From" } th { "To" } th { "Service" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if list.is_empty() { (empty_row(7, "No floating rules.")) }
                    (rule_rows(&c, &base, &list, true))
                }
            }
        }))
        div.form-actions {
            a.btn.btn-success href={ (base) "/edit/new" } { (PreEscaped(ICON_ADD)) " Add rule" }
            a.btn.btn-default href={ (base) "/separator/new" } { "Add separator" }
        }
    };
    html(page(&ctx, &["Firewall", "Rules", "Floating"], body))
}

fn rule_form(c: &Config, r: &Rule, errs: &[String], cancel: &str) -> Markup {
    let ifs: Vec<(String, String)> = c.rule_ifaces().into_iter().map(|i| (i.id.clone(), i.label())).collect();
    let scheds: Vec<(String, String)> = std::iter::once((String::new(), "Always".to_string()))
        .chain(c.schedules.iter().map(|x| (x.name.clone(), if x.description.is_empty() { x.name.clone() } else { format!("{} ({})", x.name, x.description) })))
        .collect();
    let limited = r.max_src_conn > 0 || r.max_states > 0 || !r.max_src_rate.is_empty();
    html! {
        (errors(errs))
        form method="post" {
            (panel("Firewall Rule", html! {
                (select_field("Action", "action", &r.action, ACTIONS, "Block discards packets without a response. Reject returns a TCP reset or ICMP unreachable message."))
                (check_field("Disabled", "disabled", !r.enabled, "Disable this rule", "The rule is retained but not applied."))
                @if r.is_floating() {
                    input type="hidden" name="interface" value=(FLOATING);
                    div.form-row {
                        span.label { "Interfaces" }
                        div.field {
                            @for i in c.rule_ifaces() {
                                label.check { input type="checkbox" name={ "if_" (i.id) } checked[r.interfaces.contains(&i.id)]; " " (i.label()) }
                            }
                            div.help { "None checked: every interface." }
                        }
                    }
                    (select_field("Direction", "direction", &r.direction, &[("in", "In: traffic entering the interfaces"), ("out", "Out: traffic leaving the interfaces"), ("any", "Both")], ""))
                } @else {
                    (select_field("Interface", "interface", &r.interface, &as_opts(&ifs), "The rule applies to traffic entering the firewall on this interface."))
                }
                (select_field("Schedule", "schedule", &r.schedule, &as_opts(&scheds), "The rule applies only while the schedule is active (Firewall > Schedules). Connections opened while it was active continue after it ends."))
            }))
            (panel("Traffic", html! {
                (addr_picker(c, "From", "source", &r.source, "Source of the traffic.", AddrChoices { firewall: true, interfaces: true }))
                (addr_picker(c, "To", "destination", &r.destination, "Destination of the traffic. Select This firewall for services on the firewall itself.", AddrChoices { firewall: true, interfaces: true }))
                (select_field("Protocol", "protocol", &r.protocol, PROTOCOLS, ""))
                (port_picker(c, "Destination port", "destination_port", &r.destination_port, "Applies to TCP and UDP only.", true, true))
                (select_field("IP version", "family", &r.family, FAMILIES, ""))
            }))
            details.panel-details open[!r.source_port.is_empty() || r.log || limited] {
                summary { "Advanced options" }
                (panel("Advanced", html! {
                    (port_picker(c, "Source port", "source_port", &r.source_port, "Normally Any. Clients use random source ports.", true, true))
                    (check_field("Log", "log", r.log, "Log packets that match this rule", ""))
                }))
                (panel("Connection Limits", html! {
                    p.muted.small { "Allow rules only. New connections over a limit are dropped. Blank or 0: no limit." }
                    (text_field("Per source", "max_src_conn", &if r.max_src_conn > 0 { r.max_src_conn.to_string() } else { String::new() }, "Most open connections from one source address."))
                    (text_field("Rate per source", "max_src_rate", &r.max_src_rate, "Most new connections from one source address: N/S for N per S seconds, e.g. 10/60."))
                    (text_field("In total", "max_states", &if r.max_states > 0 { r.max_states.to_string() } else { String::new() }, "Most open connections through this rule, per IP version."))
                }))
            }
            (panel("Description", html! {
                (text_field("Description", "description", &r.description, "Shown in the rule list."))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn rule_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((iface, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let r = match parse_idx(&idx) {
        Some(Idx::New) => Rule { interface: iface.clone(), family: "inet46".into(), ..Default::default() },
        Some(Idx::At(i)) if c.rules.get(i).is_some_and(Rule::is_separator) => return Redirect::to(&format!("/firewall/rules/{iface}/separator/{i}")).into_response(),
        Some(Idx::At(i)) => match c.rules.get(i) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    let title = if idx == "new" { "Add Rule" } else { "Edit Rule" };
    html(page(&ctx, &["Firewall", "Rules", &iface_name(&c, &iface), title], rule_form(&c, &r, &[], &format!("/firewall/rules/{iface}"))))
}

fn rule_from_form(c: &Config, f: &F) -> Rule {
    let or_any = |s: String| if s.is_empty() { "any".to_string() } else { s };
    let floating = fget(f, "interface") == FLOATING;
    let num = |k: &str| fget(f, k).trim().parse::<u32>().unwrap_or(0);
    Rule {
        schedule: fget(f, "schedule"),
        max_src_conn: num("max_src_conn"),
        max_src_rate: fget(f, "max_src_rate").replace(' ', ""),
        max_states: num("max_states"),
        interfaces: if floating { c.rule_ifaces().into_iter().filter(|i| fon(f, &format!("if_{}", i.id))).map(|i| i.id.clone()).collect() } else { vec![] },
        direction: if floating { fget(f, "direction") } else { "in".into() },
        color: String::new(),
        enabled: !fon(f, "disabled"),
        action: fget(f, "action"),
        interface: fget(f, "interface"),
        family: fget(f, "family"),
        protocol: fget(f, "protocol"),
        source: or_any(fpick(f, "source")),
        source_port: fpick(f, "source_port"),
        destination: or_any(fpick(f, "destination")),
        destination_port: fpick(f, "destination_port"),
        log: fon(f, "log"),
        description: fget(f, "description"),
    }
}

pub async fn rule_save(
    State(st): State<S>,
    Extension(s): Extension<Sess>,
    Path((iface, idx)): Path<(String, String)>,
    Form(f): Form<F>,
) -> Response {
    let r = rule_from_form(&st.config().await, &f);
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let res = st
        .mutate(|c| {
            let e = validate_rule(c, &r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.rules.push(r.clone()),
                Idx::At(i) => *c.rules.get_mut(i).ok_or(vec!["The rule does not exist.".to_string()])? = r.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, &format!("/firewall/rules/{}", r.interface), "success", "Rule saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Rules", &iface_name(&c, &iface), "Edit Rule"], rule_form(&c, &r, &e, &format!("/firewall/rules/{iface}"))))
        }
    }
}

pub async fn rule_op(
    State(st): State<S>,
    Extension(s): Extension<Sess>,
    Path((iface, idx, op)): Path<(String, usize, String)>,
) -> Response {
    let res = st
        .mutate(|c| {
            let rules = &mut c.rules;
            if idx >= rules.len() {
                return Err(vec!["The rule does not exist.".into()]);
            }
            match op.as_str() {
                "toggle" => rules[idx].enabled = !rules[idx].enabled,
                "delete" => {
                    rules.remove(idx);
                }
                "up" | "down" => {
                    // Swap with the neighbouring rule on the same interface.
                    let same: Vec<usize> = (0..rules.len()).filter(|&j| rules[j].interface == rules[idx].interface).collect();
                    let pos = same.iter().position(|&j| j == idx).unwrap();
                    let other = if op == "up" { pos.checked_sub(1) } else { (pos + 1 < same.len()).then_some(pos + 1) };
                    if let Some(o) = other {
                        rules.swap(idx, same[o]);
                    }
                }
                _ => return Err(vec!["Unknown action.".into()]),
            }
            Ok(())
        })
        .await;
    let to = format!("/firewall/rules/{iface}");
    match res {
        Ok(()) => Redirect::to(&to).into_response(),
        Err(e) => back(&st, &s, &to, "danger", e.join("\n")),
    }
}

// ---------- Separators ----------

fn separator_form(r: &Rule, errs: &[String], cancel: &str) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Separator", html! {
                (text_field("Text", "description", &r.description, "A heading in the rule list; it does not affect traffic."))
                (select_field("Color", "color", &r.color, SEPARATOR_COLORS, ""))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn sep_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((iface, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let r = match parse_idx(&idx) {
        Some(Idx::New) => Rule { action: "separator".into(), interface: iface.clone(), color: "blue".into(), ..Default::default() },
        Some(Idx::At(i)) => match c.rules.get(i).filter(|r| r.is_separator()) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Rules", &iface_name(&c, &iface), "Separator"], separator_form(&r, &[], &format!("/firewall/rules/{iface}"))))
}

pub async fn sep_save(State(st): State<S>, Extension(s): Extension<Sess>, Path((iface, idx)): Path<(String, String)>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let r = Rule { action: "separator".into(), interface: iface.clone(), description: fget(&f, "description"), color: fget(&f, "color"), ..Default::default() };
    let res = st
        .mutate(|c| {
            let e = validate_rule(c, &r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.rules.push(r.clone()),
                Idx::At(i) => match c.rules.get_mut(i).filter(|x| x.is_separator()) {
                    Some(x) => *x = r.clone(),
                    None => return Err(vec!["The separator does not exist.".to_string()]),
                },
            }
            Ok(())
        })
        .await;
    let to = format!("/firewall/rules/{iface}");
    match res {
        Ok(()) => Redirect::to(&to).into_response(),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Rules", &iface_name(&c, &iface), "Separator"], separator_form(&r, &e, &to)))
        }
    }
}

// ---------- Schedules ----------

pub async fn schedules(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let (d, m) = crate::syslog::local_week_minute();
    let body = html! {
        p.lead { "A schedule is a set of weekly time ranges. A rule with a schedule applies only while the schedule is active; the state is checked each minute, in the firewall's time zone." }
        (panel_flush("Schedules", html! {
            table.table {
                thead { tr { th { "Name" } th { "Time ranges" } th { "Now" } th { "Rules" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.schedules.is_empty() { (empty_row(6, "No schedules are defined.")) }
                    @for (i, x) in c.schedules.iter().enumerate() {
                        @let href = format!("/firewall/schedules/edit/{i}");
                        @let used = c.rules.iter().filter(|r| r.schedule == x.name).count();
                        tr data-href=(href) tabindex="0" title="Edit schedule" {
                            td.mono { (x.name) }
                            td { @for r in &x.ranges { div { (r.text()) } } }
                            td { @if x.active(d, m) { span.badge.badge-ok { "active" } } @else { span.badge.badge-muted { "inactive" } } }
                            td { (used) }
                            td { (x.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/firewall/schedules/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this schedule?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/firewall/schedules/edit/new" { (PreEscaped(ICON_ADD)) " Add schedule" } }
    };
    html(page(&ctx, &["Firewall", "Schedules"], body))
}

fn schedule_form(x: &Schedule, ranges: &str, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Schedule", html! {
                (text_field("Name", "name", &x.name, "Letters, digits and _, starting with a letter. Renaming updates the rules that use it."))
                (textarea_field("Time ranges", "ranges", ranges, 4,
                    "One per line: days, then a time range. Examples: Mon-Fri 08:00-17:00, Sat,Sun 10:00-14:00, Daily 22:00-24:00. The end time is not included; ranges cannot cross midnight."))
                (text_field("Description", "description", &x.description, ""))
            }))
            (save_bar("/firewall/schedules"))
        }
    }
}

pub async fn schedule_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let x = match parse_idx(&idx) {
        Some(Idx::New) => Schedule::default(),
        Some(Idx::At(i)) => match c.schedules.get(i) {
            Some(x) => x.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    let ranges = x.ranges.iter().map(TimeRange::text).collect::<Vec<_>>().join("\n");
    html(page(&ctx, &["Firewall", "Schedules", if idx == "new" { "Add" } else { "Edit" }], schedule_form(&x, &ranges, &[])))
}

pub async fn schedule_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let text = fget(&f, "ranges");
    let mut errs = vec![];
    let ranges: Vec<TimeRange> = text.lines().filter(|l| !l.trim().is_empty()).filter_map(|l| TimeRange::parse(l).map_err(|e| errs.push(e)).ok()).collect();
    let x = Schedule { name: fget(&f, "name"), description: fget(&f, "description"), ranges };
    let res = st
        .mutate(|c| {
            let mut e = errs.clone();
            if e.is_empty() {
                e.extend(validate_schedule(&x));
            }
            let other = c.schedules.iter().enumerate().any(|(j, y)| y.name == x.name && !matches!(idx, Idx::At(i) if i == j));
            if other {
                e.push(format!("A schedule named {} already exists.", x.name));
            }
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.schedules.push(x.clone()),
                Idx::At(i) => {
                    let old = c.schedules.get(i).ok_or(vec!["The schedule does not exist.".to_string()])?.name.clone();
                    for r in c.rules.iter_mut().filter(|r| r.schedule == old) {
                        r.schedule = x.name.clone();
                    }
                    c.schedules[i] = x.clone();
                }
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/schedules", "success", "Schedule saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Firewall", "Schedules", "Edit"], schedule_form(&x, &text, &e)))
        }
    }
}

pub async fn schedule_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(i): Path<usize>) -> Response {
    let res = st
        .mutate(|c| {
            let name = c.schedules.get(i).ok_or(vec!["The schedule does not exist.".to_string()])?.name.clone();
            let n = c.rules.iter().filter(|r| r.schedule == name).count();
            if n > 0 {
                return Err(vec![format!("Schedule {name} is used by {n} rules; change them first.")]);
            }
            c.schedules.remove(i);
            Ok(())
        })
        .await;
    match res {
        Ok(()) => Redirect::to("/firewall/schedules").into_response(),
        Err(e) => back(&st, &s, "/firewall/schedules", "danger", e.join(" ")),
    }
}

// ---------- Port forwards ----------

fn nat_tabs(active: &str) -> Markup {
    tabs(&[("Port Forwards", "/firewall/forwards"), ("1:1", "/firewall/nat/onetoone"), ("Outbound", "/firewall/nat/outbound")], active)
}

pub async fn forwards(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        (nat_tabs("/firewall/forwards"))
        p.lead {
            "A port forward makes a service on an internal host reachable from outside. Connections to the external port on a WAN interface "
            "are redirected to the internal host and port. The firewall rule that permits this traffic is created automatically and is shown, "
            "read-only, on the interface's rules tab."
        }
        (panel_flush("Port Forwards", html! {
            table.table {
                thead { tr {
                    th.w-switch { "On" } th { "Interface" } th { "External port" } th { "Internal host" } th { "Allowed sources" } th { "Description" } th.actions { "Actions" }
                } }
                tbody {
                    @if c.nat.port_forwards.is_empty() { (empty_row(7, "No port forwards are defined.")) }
                    @for (i, p) in c.nat.port_forwards.iter().enumerate() {
                        @let href = format!("/firewall/forwards/edit/{i}");
                        tr class=[(!p.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit port forward" {
                            td { (switch_btn(&format!("/firewall/forwards/{i}/toggle"), p.enabled, "this port forward", None)) }
                            td { (iface_name(&c, &p.interface)) }
                            td { (p.protocol.to_uppercase()) " " (port_cell(&c, &p.dest_port)) }
                            td { span.mono { (p.target) } ":" (if p.target_port.is_empty() { &p.dest_port } else { &p.target_port }) }
                            td { (addr_label(&c, &p.source)) }
                            td { (p.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/firewall/forwards/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this port forward?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/firewall/forwards/edit/new" { (PreEscaped(ICON_ADD)) " Add port forward" } }
    };
    html(page(&ctx, &["Firewall", "NAT", "Port Forwards"], body))
}

fn pf_form(c: &Config, p: &PortForward, errs: &[String]) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    html! {
        (errors(errs))
        form method="post" {
            (panel("External Side", html! {
                (check_field("Disabled", "disabled", !p.enabled, "Disable this port forward", "The port forward is retained but not applied."))
                (select_field("Interface", "interface", &p.interface, &as_opts(&wans), "WAN interface on which connections are received."))
                (select_field("Protocol", "protocol", &p.protocol, &[("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP and UDP")], ""))
                (port_picker(c, "External port", "dest_port", &p.dest_port, "Port or range on the WAN interface address.", false, false))
                (addr_picker(c, "Allowed sources", "source", &p.source, "External hosts permitted to connect. Normally Any.", AddrChoices { firewall: false, interfaces: false }))
            }))
            (panel("Internal Side", html! {
                (text_field("Internal host", "target", &p.target, "IPv4 address of the internal host. Example: 192.168.1.20."))
                (text_field("Internal port", "target_port", &p.target_port, "Port on the internal host. When blank, the external port is used."))
                (check_field("NAT reflection", "reflection", p.reflection, "LAN hosts may also use this forward through the WAN address",
                    "Example: a LAN laptop reaching a server by its public name. The internal host sees such connections as coming from the firewall."))
            }))
            (panel("Description", html! {
                (text_field("Description", "description", &p.description, "Shown in the port forward list and on the rules tab."))
            }))
            (save_bar("/firewall/forwards"))
        }
    }
}

pub async fn pf_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let p = match parse_idx(&idx) {
        Some(Idx::New) => PortForward { interface: c.wans().next().map(|w| w.id.clone()).unwrap_or_default(), ..Default::default() },
        Some(Idx::At(i)) => match c.nat.port_forwards.get(i) {
            Some(p) => p.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    let title = if idx == "new" { "Add" } else { "Edit" };
    html(page(&ctx, &["Firewall", "Port Forwards", title], pf_form(&c, &p, &[])))
}

pub async fn pf_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let src = fpick(&f, "source");
    let p = PortForward {
        enabled: !fon(&f, "disabled"),
        interface: fget(&f, "interface"),
        protocol: fget(&f, "protocol"),
        source: if src.is_empty() { "any".into() } else { src },
        dest_port: fpick(&f, "dest_port"),
        target: fget(&f, "target"),
        target_port: fget(&f, "target_port"),
        description: fget(&f, "description"),
        reflection: fon(&f, "reflection"),
    };
    let res = st
        .mutate(|c| {
            let e = validate_port_forward(c, &p);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.nat.port_forwards.push(p.clone()),
                Idx::At(i) => *c.nat.port_forwards.get_mut(i).ok_or(vec!["The port forward does not exist.".to_string()])? = p.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/forwards", "success", "Port forward saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Port Forwards", "Edit"], pf_form(&c, &p, &e)))
        }
    }
}

pub async fn pf_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st
        .mutate(|c| {
            let l = &mut c.nat.port_forwards;
            if idx >= l.len() {
                return Err(vec!["The port forward does not exist.".into()]);
            }
            match op.as_str() {
                "toggle" => l[idx].enabled = !l[idx].enabled,
                "delete" => {
                    l.remove(idx);
                }
                _ => return Err(vec!["Unknown action.".into()]),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => Redirect::to("/firewall/forwards").into_response(),
        Err(e) => back(&st, &s, "/firewall/forwards", "danger", e.join("\n")),
    }
}

pub async fn geoip_save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let g = Geoip { url4: fget(&f, "url4"), url6: fget(&f, "url6") };
    let r = st
        .mutate(|c| {
            let e = validate_geoip(&g);
            if !e.is_empty() {
                return Err(e);
            }
            c.geoip = g.clone();
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/firewall/aliases", "success", "GeoIP source saved."),
        Err(e) => back(&st, &s, "/firewall/aliases", "danger", e.join(" ")),
    }
}

pub async fn aliases_update(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["tables", "--refresh"]).await {
        Ok(out) => back(&st, &s, "/firewall/aliases", "success", out.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ")),
        Err(e) => back(&st, &s, "/firewall/aliases", "danger", format!("Updating the lists failed: {}", e.trim())),
    }
}

// ---------- 1:1 NAT ----------

pub async fn one_to_one(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        (nat_tabs("/firewall/nat/onetoone"))
        p.lead {
            "1:1 NAT maps an external IPv4 address (or network) to an internal one in both directions: connections to the external address reach "
            "the internal host, and the host's own connections leave from the external address. Firewall rules on the WAN must allow the traffic, "
            "with the internal address as the destination. The external address must reach this firewall: its WAN address, or addresses the provider routes to it."
        }
        (panel_flush("1:1 Mappings", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Interface" } th { "External" } th { "Internal" } th { "Remote hosts" } th { "Description" } th.actions { "Actions" } } }
                tbody {
                    @if c.nat.one_to_one.is_empty() { (empty_row(7, "No 1:1 mappings are defined.")) }
                    @for (i, o) in c.nat.one_to_one.iter().enumerate() {
                        @let href = format!("/firewall/nat/onetoone/edit/{i}");
                        tr class=[(!o.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit mapping" {
                            td { (switch_btn(&format!("/firewall/nat/onetoone/{i}/toggle"), o.enabled, "this mapping", None)) }
                            td { (iface_name(&c, &o.interface)) }
                            td.mono { (o.external) }
                            td.mono { (o.internal) }
                            td { (addr_label(&c, &o.destination)) }
                            td { (o.description) }
                            td.actions {
                                a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/firewall/nat/onetoone/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this mapping?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/firewall/nat/onetoone/edit/new" { (PreEscaped(ICON_ADD)) " Add mapping" } }
    };
    html(page(&ctx, &["Firewall", "NAT", "1:1"], body))
}

fn oto_form(c: &Config, o: &OneToOne, errs: &[String]) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    html! {
        (errors(errs))
        form method="post" {
            (panel("1:1 Mapping", html! {
                (check_field("Disabled", "disabled", !o.enabled, "Disable this mapping", ""))
                (select_field("Interface", "interface", &o.interface, &as_opts(&wans), ""))
                (text_field("External", "external", &o.external, "An IPv4 address, or a network such as 198.51.100.16/28."))
                (text_field("Internal", "internal", &o.internal, "The internal address, or a network of the same size."))
                (addr_picker(c, "Remote hosts", "destination", &o.destination, "Normally Any. Otherwise the mapping applies only to traffic with these hosts.", AddrChoices { firewall: false, interfaces: false }))
                (text_field("Description", "description", &o.description, ""))
            }))
            (save_bar("/firewall/nat/onetoone"))
        }
    }
}

pub async fn oto_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let o = match parse_idx(&idx) {
        Some(Idx::New) => OneToOne { interface: c.wans().next().map(|w| w.id.clone()).unwrap_or_default(), ..Default::default() },
        Some(Idx::At(i)) => match c.nat.one_to_one.get(i) {
            Some(o) => o.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "NAT", "1:1", if idx == "new" { "Add" } else { "Edit" }], oto_form(&c, &o, &[])))
}

pub async fn oto_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let dst = fpick(&f, "destination");
    let o = OneToOne {
        enabled: !fon(&f, "disabled"),
        interface: fget(&f, "interface"),
        external: fget(&f, "external"),
        internal: fget(&f, "internal"),
        destination: if dst.is_empty() { "any".into() } else { dst },
        description: fget(&f, "description"),
    };
    let res = st
        .mutate(|c| {
            let e = validate_one_to_one(c, &o);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.nat.one_to_one.push(o.clone()),
                Idx::At(i) => *c.nat.one_to_one.get_mut(i).ok_or(vec!["The mapping does not exist.".to_string()])? = o.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/nat/onetoone", "success", "Mapping saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "NAT", "1:1", "Edit"], oto_form(&c, &o, &e)))
        }
    }
}

pub async fn oto_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st
        .mutate(|c| {
            let l = &mut c.nat.one_to_one;
            if idx >= l.len() {
                return Err(vec!["The mapping does not exist.".into()]);
            }
            match op.as_str() {
                "toggle" => l[idx].enabled = !l[idx].enabled,
                "delete" => {
                    l.remove(idx);
                }
                _ => return Err(vec!["Unknown action.".into()]),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => Redirect::to("/firewall/nat/onetoone").into_response(),
        Err(e) => back(&st, &s, "/firewall/nat/onetoone", "danger", e.join("\n")),
    }
}

// ---------- Outbound NAT ----------

const OUT_MODES: &[(&str, &str)] = &[
    ("automatic", "Automatic: every LAN network leaves through each WAN with its address"),
    ("hybrid", "Hybrid: the rules below first, then automatic"),
    ("manual", "Manual: only the rules below"),
];

fn translation_label(t: &str) -> String {
    match t {
        "interface" => "Interface address".into(),
        "none" => "No NAT".into(),
        ip => ip.to_string(),
    }
}

pub async fn outbound(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let manual = c.nat.outbound_mode != "automatic";
    let lan_nets: Vec<String> = c.lans().filter_map(|i| i.net4()).collect();
    let n = c.nat.outbound.len();
    let body = html! {
        (nat_tabs("/firewall/nat/outbound"))
        p.lead { "Outbound NAT rewrites the source address of connections leaving through a WAN. Rules are evaluated top to bottom; the first match applies." }
        form method="post" action="/firewall/nat/outbound/mode" {
            (panel("Mode", html! {
                (select_field("Mode", "mode", &c.nat.outbound_mode, OUT_MODES, "Outbound NAT can also be turned off per WAN on its interface page."))
            }))
            (save_bar(""))
        }
        @if manual {
            (panel_flush("Rules", html! {
                table.table data-nosort {
                    thead { tr { th.w-switch { "On" } th { "Interface" } th { "Source" } th { "Destination" } th { "Service" } th { "Translation" } th { "Description" } th.actions { "Actions" } } }
                    tbody {
                        @if c.nat.outbound.is_empty() { (empty_row(8, "No rules are defined.")) }
                        @for (i, o) in c.nat.outbound.iter().enumerate() {
                            @let href = format!("/firewall/nat/outbound/edit/{i}");
                            tr class=[(!o.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit rule" {
                                td { (switch_btn(&format!("/firewall/nat/outbound/{i}/toggle"), o.enabled, "this rule", None)) }
                                td { (iface_name(&c, &o.interface)) }
                                td { (addr_label(&c, &o.source)) }
                                td { (addr_label(&c, &o.destination)) }
                                td { @if o.protocol == "any" { "Any" } @else { (o.protocol.to_uppercase()) } @if !o.destination_port.is_empty() { " " (port_cell(&c, &o.destination_port)) } }
                                td { (translation_label(&o.translation)) }
                                td { (o.description) }
                                td.actions {
                                    a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                    @if i > 0 { (post_btn(&format!("/firewall/nat/outbound/{i}/up"), ICON_UP, "Move up", "", None)) } @else { span.icon-btn {} }
                                    @if i + 1 < n { (post_btn(&format!("/firewall/nat/outbound/{i}/down"), ICON_DOWN, "Move down", "", None)) } @else { span.icon-btn {} }
                                    (post_btn(&format!("/firewall/nat/outbound/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this rule?")))
                                }
                            }
                        }
                    }
                }
            }))
            div.form-actions { a.btn.btn-success href="/firewall/nat/outbound/edit/new" { (PreEscaped(ICON_ADD)) " Add rule" } }
        }
        @if c.nat.outbound_mode != "manual" {
            (panel_flush("Automatic Rules", html! {
                table.table {
                    thead { tr { th { "Interface" } th { "Source" } th { "Translation" } } }
                    tbody {
                        @for w in c.wans() {
                            tr.auto {
                                td { (w.label()) }
                                td { @if lan_nets.is_empty() { "(no LAN networks)" } @else { (lan_nets.join(", ")) } }
                                td { @if w.outbound_nat { "Interface address" } @else { "Off (interface setting)" } }
                            }
                        }
                    }
                }
            }))
        }
    };
    html(page(&ctx, &["Firewall", "NAT", "Outbound"], body))
}

pub async fn outbound_mode(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let mode = fget(&f, "mode");
    let res = st
        .mutate(|c| {
            if !OUT_MODES.iter().any(|(k, _)| *k == mode) {
                return Err(vec![format!("Unknown mode '{mode}'.")]);
            }
            c.nat.outbound_mode = mode.clone();
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/nat/outbound", "success", "Mode saved."),
        Err(e) => back(&st, &s, "/firewall/nat/outbound", "danger", e.join(" ")),
    }
}

fn out_form(c: &Config, o: &OutboundNat, errs: &[String]) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    let custom = !["interface", "none"].contains(&o.translation.as_str());
    html! {
        (errors(errs))
        form method="post" {
            (panel("Outbound NAT Rule", html! {
                (check_field("Disabled", "disabled", !o.enabled, "Disable this rule", ""))
                (select_field("Interface", "interface", &o.interface, &as_opts(&wans), "Traffic leaving through this WAN."))
                (addr_picker(c, "Source", "source", &o.source, "The internal hosts or networks.", AddrChoices { firewall: true, interfaces: true }))
                (addr_picker(c, "Destination", "destination", &o.destination, "Normally Any.", AddrChoices { firewall: false, interfaces: true }))
                (select_field("Protocol", "protocol", &o.protocol, &[("any", "Any"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP and UDP")], ""))
                (port_picker(c, "Destination port", "destination_port", &o.destination_port, "TCP and UDP only.", true, true))
                (select_field("Translation", "translation", if custom { "address" } else { &o.translation },
                    &[("interface", "Interface address"), ("address", "Another address (below)"), ("none", "No NAT (keep the source address)")], ""))
                (text_field("Address", "translation_ip", if custom { &o.translation } else { "" }, "For Another address: an IPv4 address that reaches this firewall."))
                (text_field("Description", "description", &o.description, ""))
            }))
            (save_bar("/firewall/nat/outbound"))
        }
    }
}

pub async fn out_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let o = match parse_idx(&idx) {
        Some(Idx::New) => OutboundNat { interface: c.wans().next().map(|w| w.id.clone()).unwrap_or_default(), ..Default::default() },
        Some(Idx::At(i)) => match c.nat.outbound.get(i) {
            Some(o) => o.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "NAT", "Outbound", if idx == "new" { "Add" } else { "Edit" }], out_form(&c, &o, &[])))
}

pub async fn out_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let or_any = |s: String| if s.is_empty() { "any".to_string() } else { s };
    let o = OutboundNat {
        enabled: !fon(&f, "disabled"),
        interface: fget(&f, "interface"),
        source: or_any(fpick(&f, "source")),
        destination: or_any(fpick(&f, "destination")),
        protocol: fget(&f, "protocol"),
        destination_port: fpick(&f, "destination_port"),
        translation: match fget(&f, "translation").as_str() {
            "address" => fget(&f, "translation_ip"),
            t => t.to_string(),
        },
        description: fget(&f, "description"),
    };
    let res = st
        .mutate(|c| {
            let e = validate_outbound_nat(c, &o);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.nat.outbound.push(o.clone()),
                Idx::At(i) => *c.nat.outbound.get_mut(i).ok_or(vec!["The rule does not exist.".to_string()])? = o.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/nat/outbound", "success", "Rule saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "NAT", "Outbound", "Edit"], out_form(&c, &o, &e)))
        }
    }
}

pub async fn out_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st
        .mutate(|c| {
            let l = &mut c.nat.outbound;
            if idx >= l.len() {
                return Err(vec!["The rule does not exist.".into()]);
            }
            match op.as_str() {
                "toggle" => l[idx].enabled = !l[idx].enabled,
                "delete" => {
                    l.remove(idx);
                }
                "up" if idx > 0 => l.swap(idx, idx - 1),
                "down" if idx + 1 < l.len() => l.swap(idx, idx + 1),
                "up" | "down" => {}
                _ => return Err(vec!["Unknown action.".into()]),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => Redirect::to("/firewall/nat/outbound").into_response(),
        Err(e) => back(&st, &s, "/firewall/nat/outbound", "danger", e.join("\n")),
    }
}

// ---------- Aliases ----------

const ALIAS_KINDS: &[(&str, &str)] = &[
    ("host", "Host(s): single addresses"),
    ("network", "Network(s): addresses and networks"),
    ("port", "Port(s): ports and ranges"),
    ("url", "URL table: address lists downloaded from URLs"),
    ("geoip", "GeoIP: the address ranges of countries"),
];

pub async fn aliases(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let tstatus = crate::tables::status(std::path::Path::new(crate::tables::DIR));
    let body = html! {
        p.lead { "An alias is a named set of addresses, networks or ports. Rules can reference an alias, such as " em { "Web_Servers" } ", in place of individual values. Changes to an alias apply to every rule that references it." }
        @if c.aliases.iter().any(Alias::is_dynamic) {
            form method="post" action="/firewall/aliases/update" {
                p.muted.small {
                    "URL table and GeoIP lists are checked each hour and downloaded when due. GeoIP lists come from " span.mono { (c.geoip.url4) } ". "
                    button.btn.btn-default.btn-sm type="submit" { "Download all lists now" }
                }
            }
        }
        (panel_flush("Aliases", html! {
            table.table {
                thead { tr { th { "Name" } th { "Type" } th { "Contents" } th { "Description" } th { "Used by" } th.actions { "Actions" } } }
                tbody {
                    @if c.aliases.is_empty() { (empty_row(6, "No aliases.")) }
                    @for (i, a) in c.aliases.iter().enumerate() {
                        @let refs = c.alias_references(&a.name);
                        tr {
                            td.mono { strong { (a.name) } }
                            td { (a.kind) }
                            td.mono.small {
                                (a.entries.join(", "))
                                @if a.is_dynamic() {
                                    @match tstatus.get(&a.name) {
                                        Some(t) => div.muted {
                                            (t.v4) " IPv4, " (t.v6) " IPv6 entries"
                                            @if !t.ok { br; span.text-danger { "The last download failed; the previous list stays in use. " (t.message) } }
                                            " (" (super::backup::when(t.time)) ")"
                                        },
                                        None => div.muted { "Not downloaded yet: apply the change." },
                                    }
                                }
                            }
                            td { (a.description) }
                            td.muted.small { @if refs.is_empty() { "nothing" } @else { (refs.join(", ")) } }
                            td.actions {
                                a.icon-btn href={ "/firewall/aliases/edit/" (i) } title="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/firewall/aliases/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this alias?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/firewall/aliases/edit/new" { (PreEscaped(ICON_ADD)) " Add alias" } }
        details.panel-details {
            summary { "GeoIP source" }
            form method="post" action="/firewall/aliases/geoip" {
                (panel("GeoIP Source", html! {
                    (text_field("IPv4 lists", "url4", &c.geoip.url4, "{cc} is replaced by the lowercase country code. Blank: no IPv4 lists."))
                    (text_field("IPv6 lists", "url6", &c.geoip.url6, "Blank: no IPv6 lists."))
                    p.muted.small { "The default source is ipdeny.com's aggregated country zones; any source with one network per line works." }
                }))
                (save_bar(""))
            }
        }
    };
    html(page(&ctx, &["Firewall", "Aliases"], body))
}

fn alias_form(a: &Alias, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Edit Alias", html! {
                (text_field("Name", "name", &a.name, "Letters, digits and underscores. Example: Web_Servers. Renaming an alias updates all references to it."))
                (select_field("Type", "kind", &a.kind, ALIAS_KINDS, ""))
                (textarea_field("Contents", "entries", &a.entries.join("\n"), 6,
                    "One entry per line. Host, Network, Port: address (10.0.0.5), network (10.0.0.0/24, 2001:db8::/48), port (443), port range (8000-8080), or the name of another alias of the same type. URL table: URLs of lists with one address or network per line. GeoIP: two-letter country codes (DE, US)."))
                (number_field("Update interval (hours)", "refresh_hours", a.refresh_hours,
                    "URL table and GeoIP: hours between downloads, 1-720. A failed download keeps the previous list."))
                (text_field("Description", "description", &a.description, ""))
            }))
            (save_bar("/firewall/aliases"))
        }
    }
}

pub async fn alias_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let a = match parse_idx(&idx) {
        Some(Idx::New) => Alias::default(),
        Some(Idx::At(i)) => match c.aliases.get(i) {
            Some(a) => a.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Aliases", "Edit"], alias_form(&a, &[])))
}

pub async fn alias_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let a = Alias {
        name: fget(&f, "name"),
        kind: fget(&f, "kind"),
        entries: flist(&f, "entries")
            .into_iter()
            .map(|e| match fget(&f, "kind").as_str() {
                "port" => e.replace(':', "-"),
                "geoip" => e.to_ascii_uppercase(),
                _ => e,
            })
            .collect(),
        description: fget(&f, "description"),
        refresh_hours: fget(&f, "refresh_hours").trim().parse().unwrap_or(24),
    };
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let old = match idx {
                Idx::New => None,
                Idx::At(i) => Some(c.aliases.get(i).cloned().ok_or(vec!["The alias does not exist.".to_string()])?),
            };
            if c.aliases.iter().enumerate().any(|(j, x)| x.name == a.name && !matches!(idx, Idx::At(i) if i == j)) {
                e.push(format!("An alias named {} already exists.", a.name));
            }
            if let Some(o) = &old {
                if (o.kind == "port") != (a.kind == "port") && !c.alias_references(&o.name).is_empty() {
                    e.push("The alias type cannot be changed between address and port while the alias is referenced.".into());
                }
            }
            match (&idx, &old) {
                (Idx::At(i), Some(o)) => {
                    c.rename_alias(&o.name, &a.name);
                    c.aliases[*i] = a.clone();
                }
                _ => c.aliases.push(a.clone()),
            }
            e.extend(validate_alias(c, &a));
            if let Err(m) = c.expand_alias(&a.name) {
                e.push(format!("{} {m}.", a.name));
            }
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/firewall/aliases", "success", "Alias saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Firewall", "Aliases", "Edit"], alias_form(&a, &e)))
        }
    }
}

pub async fn alias_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(i): Path<usize>) -> Response {
    let r = st
        .mutate(|c| {
            let a = c.aliases.get(i).ok_or(vec!["The alias does not exist.".to_string()])?;
            let refs = c.alias_references(&a.name);
            if !refs.is_empty() {
                return Err(vec![format!("{} is used by {}. Change those first.", a.name, refs.join(", "))]);
            }
            c.aliases.remove(i);
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/firewall/aliases", "success", "Alias deleted."),
        Err(e) => back(&st, &s, "/firewall/aliases", "danger", e.join("\n")),
    }
}
