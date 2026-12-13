//! Firewall > Rules and Firewall > NAT.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

fn iface_tabs(c: &Config, active: &str) -> Markup {
    let wan = format!("{} ", c.interfaces.wan.description);
    let lan = format!("{} ", c.interfaces.lan.description);
    tabs(&[(wan.trim(), "/firewall/rules/wan"), (lan.trim(), "/firewall/rules/lan")], active)
}

fn action_icon(action: &str, enabled: bool) -> Markup {
    let (icon, cls, title) = match action {
        "pass" => (ICON_PASS, "act-pass", "Pass"),
        "reject" => (ICON_REJECT, "act-reject", "Reject"),
        _ => (ICON_BLOCK, "act-block", "Block"),
    };
    html! { span class={ "act " (cls) @if !enabled { " off" } } title=(title) { (PreEscaped(icon)) } }
}

fn proto_label(r: &Rule) -> String {
    let fam = match r.family.as_str() {
        "inet6" => "IPv6",
        "inet46" => "IPv4+6",
        _ => "IPv4",
    };
    let p = match r.protocol.as_str() {
        "any" => "*".to_string(),
        "tcp/udp" => "TCP/UDP".into(),
        x => x.to_uppercase(),
    };
    format!("{fam} {p}")
}

pub async fn rules(State(st): State<S>, Extension(s): Extension<Sess>, Path(iface): Path<String>) -> Response {
    if iface != "wan" && iface != "lan" {
        return not_found();
    }
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let list: Vec<(usize, &Rule)> = c.firewall.rules.iter().enumerate().filter(|(_, r)| r.interface == iface).collect();
    let base = format!("/firewall/rules/{iface}");
    let w = &c.interfaces.wan;
    let fwd: Vec<&PortForward> = c.nat.port_forwards.iter().filter(|p| p.enabled && p.filter_rule).collect();

    let body = html! {
        (iface_tabs(&c, &base))
        (panel_flush("Rules (checked top to bottom; the first match wins)", html! {
            table.table.rules {
                thead { tr {
                    th.w-icon {} th { "Protocol" } th { "Source" } th { "Port" } th { "Destination" } th { "Port" }
                    th { "Description" } th.actions { "Actions" }
                } }
                tbody {
                    // Automatic rules, shown like pfSense does, read-only.
                    @if iface == "wan" && w.block_private {
                        tr.auto { td { (action_icon("block", true)) } td { "*" } td { "Private networks" } td { "*" } td { "*" } td { "*" }
                            td { "Block private networks" } td.actions { a href="/interfaces/wan" title="Change on the WAN interface page" { "⚙" } } }
                    }
                    @if iface == "wan" && w.block_bogons {
                        tr.auto { td { (action_icon("block", true)) } td { "*" } td { "Bogon networks" } td { "*" } td { "*" } td { "*" }
                            td { "Block bogon networks" } td.actions { a href="/interfaces/wan" title="Change on the WAN interface page" { "⚙" } } }
                    }
                    @if iface == "wan" {
                        @for p in &fwd {
                            tr.auto { td { (action_icon("pass", true)) } td { "IPv4 " (p.protocol.to_uppercase()) } td { (addr_label(&p.source)) } td { "*" }
                                td { (p.target) } td { (if p.target_port.is_empty() { &p.dest_port } else { &p.target_port }) }
                                td { "NAT " (p.description) } td.actions { a href="/firewall/nat" title="Linked to a port forward" { "⚙" } } }
                        }
                    }
                    @if iface == "lan" {
                        tr.auto { td { (action_icon("pass", true)) } td { "IPv4/6 TCP" } td { "*" } td { "*" } td { "LAN address" }
                            td { "22, " (c.management.webui_port) } td { "Anti-lockout rule" } td.actions {} }
                    }
                    @if list.is_empty() { (empty_row(8, "No rules of your own yet. Anything not allowed above is blocked.")) }
                    @for (pos, (i, r)) in list.iter().enumerate() {
                        tr class=[(!r.enabled).then_some("disabled")] {
                            td { (action_icon(&r.action, r.enabled)) @if r.log { span.log-tag title="Logged" { "log" } } }
                            td { (proto_label(r)) }
                            td { (addr_label(&r.source)) }
                            td { (port_label(&r.source_port)) }
                            td { (addr_label(&r.destination)) }
                            td { (port_label(&r.destination_port)) }
                            td { (r.description) }
                            td.actions {
                                a.icon-btn href={ (base) "/edit/" (i) } title="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("{base}/{i}/toggle"), ICON_TOGGLE, if r.enabled { "Disable" } else { "Enable" }, "", None))
                                @if pos > 0 { (post_btn(&format!("{base}/{i}/up"), ICON_UP, "Move up", "", None)) } @else { span.icon-btn {} }
                                @if pos + 1 < list.len() { (post_btn(&format!("{base}/{i}/down"), ICON_DOWN, "Move down", "", None)) } @else { span.icon-btn {} }
                                (post_btn(&format!("{base}/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this rule?")))
                            }
                        }
                    }
                    tr.auto.default-deny { td { (action_icon("block", true)) } td { "*" } td { "*" } td { "*" } td { "*" } td { "*" }
                        td { "Default deny (anything not matched above)" } td.actions {} }
                }
            }
        }))
        div.form-actions {
            a.btn.btn-success href={ (base) "/edit/new" } { (PreEscaped(ICON_ADD)) " Add rule" }
        }
    };
    let name = if iface == "wan" { &w.description } else { &c.interfaces.lan.description };
    html(page(&ctx, &["Firewall", "Rules", name], body))
}

fn rule_form(r: &Rule, errs: &[String], cancel: &str) -> Markup {
    html! {
        (errors(errs))
        (addr_datalist())
        form method="post" {
            (panel("Edit Firewall Rule", html! {
                (select_field("Action", "action", &r.action, &[("pass", "Pass"), ("block", "Block (drop silently)"), ("reject", "Reject (tell the sender)")], ""))
                (check_field("Disabled", "disabled", !r.enabled, "Disable this rule", "Keep the rule but don't use it."))
                (select_field("Interface", "interface", &r.interface, &[("wan", "WAN"), ("lan", "LAN")], "Rules apply to traffic arriving on this interface."))
                (select_field("Address family", "family", &r.family, &[("inet", "IPv4"), ("inet6", "IPv6"), ("inet46", "IPv4 + IPv6")], ""))
                (select_field("Protocol", "protocol", &r.protocol, &[("any", "Any"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP/UDP"), ("icmp", "ICMP")], ""))
            }))
            (panel("Source", html! {
                (text_field_list("Source", "source", &r.source, "addr-keywords", "any, lan-net, wan-net, lan-address, wan-address, self, an address or a network (10.0.0.0/8)."))
                (text_field("Source port", "source_port", &r.source_port, "Usually empty (any). A port (80) or range (1000-2000)."))
            }))
            (panel("Destination", html! {
                (text_field_list("Destination", "destination", &r.destination, "addr-keywords", "Same choices as the source."))
                (text_field("Destination port", "destination_port", &r.destination_port, "A port (443) or range (1000-2000). TCP/UDP only."))
            }))
            (panel("Extra Options", html! {
                (check_field("Log", "log", r.log, "Log packets that match this rule", ""))
                (text_field("Description", "description", &r.description, ""))
            }))
            (save_bar(cancel))
        }
    }
}

pub async fn rule_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((iface, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let r = match parse_idx(&idx) {
        Some(Idx::New) => Rule { interface: iface.clone(), ..Default::default() },
        Some(Idx::At(i)) => match c.firewall.rules.get(i) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Rules", "Edit"], rule_form(&r, &[], &format!("/firewall/rules/{iface}"))))
}

fn rule_from_form(f: &F) -> Rule {
    let or_any = |s: String| if s.is_empty() { "any".to_string() } else { s };
    Rule {
        enabled: !fon(f, "disabled"),
        action: fget(f, "action"),
        interface: fget(f, "interface"),
        family: fget(f, "family"),
        protocol: fget(f, "protocol"),
        source: or_any(fget(f, "source")),
        source_port: fget(f, "source_port"),
        destination: or_any(fget(f, "destination")),
        destination_port: fget(f, "destination_port"),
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
    let r = rule_from_form(&f);
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let res = st
        .mutate(|c| {
            let e = validate_rule(&r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.firewall.rules.push(r.clone()),
                Idx::At(i) => *c.firewall.rules.get_mut(i).ok_or(vec!["That rule no longer exists.".to_string()])? = r.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, &format!("/firewall/rules/{}", r.interface), "success", "Rule saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Firewall", "Rules", "Edit"], rule_form(&r, &e, &format!("/firewall/rules/{iface}"))))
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
            let rules = &mut c.firewall.rules;
            if idx >= rules.len() {
                return Err(vec!["That rule no longer exists.".into()]);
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

// ---------- NAT ----------

pub async fn nat(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        (panel_flush("Port Forwards", html! {
            table.table {
                thead { tr {
                    th.w-icon {} th { "Interface" } th { "Protocol" } th { "Source" } th { "Dest. Port" }
                    th { "NAT IP" } th { "NAT Port" } th { "Description" } th.actions { "Actions" }
                } }
                tbody {
                    @if c.nat.port_forwards.is_empty() { (empty_row(9, "No port forwards.")) }
                    @for (i, p) in c.nat.port_forwards.iter().enumerate() {
                        tr class=[(!p.enabled).then_some("disabled")] {
                            td { (action_icon("pass", p.enabled)) }
                            td { (p.interface.to_uppercase()) }
                            td { (p.protocol.to_uppercase()) }
                            td { (addr_label(&p.source)) }
                            td { (p.dest_port) }
                            td.mono { (p.target) }
                            td { (if p.target_port.is_empty() { &p.dest_port } else { &p.target_port }) }
                            td { (p.description) @if !p.filter_rule { span.muted { " (no filter rule)" } } }
                            td.actions {
                                a.icon-btn href={ "/firewall/nat/edit/" (i) } title="Edit" { (PreEscaped(ICON_EDIT)) }
                                (post_btn(&format!("/firewall/nat/{i}/toggle"), ICON_TOGGLE, if p.enabled { "Disable" } else { "Enable" }, "", None))
                                (post_btn(&format!("/firewall/nat/{i}/delete"), ICON_DELETE, "Delete", "danger", Some("Delete this port forward?")))
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions { a.btn.btn-success href="/firewall/nat/edit/new" { (PreEscaped(ICON_ADD)) " Add port forward" } }
        form method="post" action="/firewall/nat/outbound" {
            (panel("Outbound NAT", html! {
                (select_field("Mode", "outbound", &c.nat.outbound,
                    &[("automatic", "Automatic: LAN traffic leaving WAN uses the WAN address"), ("disabled", "Disabled")], ""))
            }))
            (save_bar(""))
        }
    };
    html(page(&ctx, &["Firewall", "NAT"], body))
}

pub async fn nat_outbound(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let mode = fget(&f, "outbound");
    let res = st
        .mutate(|c| {
            if mode != "automatic" && mode != "disabled" {
                return Err(vec!["Unknown mode.".into()]);
            }
            c.nat.outbound = mode.clone();
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/nat", "success", "Outbound NAT saved."),
        Err(e) => back(&st, &s, "/firewall/nat", "danger", e.join("\n")),
    }
}

fn pf_form(p: &PortForward, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Edit Port Forward", html! {
                (check_field("Disabled", "disabled", !p.enabled, "Disable this port forward", ""))
                (select_field("Protocol", "protocol", &p.protocol, &[("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP/UDP")], ""))
                (text_field("Source", "source", &p.source, "any, or an IPv4 address/network allowed to use this forward."))
                (text_field("Destination port", "dest_port", &p.dest_port, "Port (or range) on the WAN address, e.g. 443."))
                (text_field("Redirect target IP", "target", &p.target, "LAN device to send the traffic to."))
                (text_field("Redirect target port", "target_port", &p.target_port, "Port on that device. Empty = same as the destination port."))
                (text_field("Description", "description", &p.description, ""))
                (check_field("Filter rule", "filter_rule", p.filter_rule, "Add a matching WAN rule that lets this traffic through", "Without it you need your own WAN rule."))
            }))
            (save_bar("/firewall/nat"))
        }
    }
}

pub async fn pf_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let p = match parse_idx(&idx) {
        Some(Idx::New) => PortForward::default(),
        Some(Idx::At(i)) => match c.nat.port_forwards.get(i) {
            Some(p) => p.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "NAT", "Port Forward"], pf_form(&p, &[])))
}

pub async fn pf_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let p = PortForward {
        enabled: !fon(&f, "disabled"),
        interface: "wan".into(),
        protocol: fget(&f, "protocol"),
        source: if fget(&f, "source").is_empty() { "any".into() } else { fget(&f, "source") },
        dest_port: fget(&f, "dest_port"),
        target: fget(&f, "target"),
        target_port: fget(&f, "target_port"),
        description: fget(&f, "description"),
        filter_rule: fon(&f, "filter_rule"),
    };
    let res = st
        .mutate(|c| {
            let e = validate_port_forward(&p);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.nat.port_forwards.push(p.clone()),
                Idx::At(i) => *c.nat.port_forwards.get_mut(i).ok_or(vec!["That port forward no longer exists.".to_string()])? = p.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, "/firewall/nat", "success", "Port forward saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["Firewall", "NAT", "Port Forward"], pf_form(&p, &e)))
        }
    }
}

pub async fn pf_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((idx, op)): Path<(usize, String)>) -> Response {
    let res = st
        .mutate(|c| {
            let l = &mut c.nat.port_forwards;
            if idx >= l.len() {
                return Err(vec!["That port forward no longer exists.".into()]);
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
        Ok(()) => Redirect::to("/firewall/nat").into_response(),
        Err(e) => back(&st, &s, "/firewall/nat", "danger", e.join("\n")),
    }
}
