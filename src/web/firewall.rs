//! Firewall > Rules and Firewall > NAT.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

fn iface_tabs(c: &Config, active: &str) -> Markup {
    let items: Vec<(String, String)> = c
        .interfaces
        .iter()
        .map(|i| (if i.enabled { i.label() } else { format!("{} (off)", i.label()) }, format!("/firewall/rules/{}", i.id)))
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
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(w) = c.iface(&iface) else { return not_found() };
    let list: Vec<(usize, &Rule)> = c.rules.iter().enumerate().filter(|(_, r)| r.interface == iface).collect();
    let base = format!("/firewall/rules/{iface}");
    let fwd: Vec<&PortForward> = c.nat.port_forwards.iter().filter(|p| p.enabled && p.filter_rule && p.interface == iface).collect();
    let antilockout = c.mgmt_lan().is_some_and(|l| l.id == iface);
    let ipage = format!("/interfaces/{iface}");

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
                    @if w.block_private {
                        tr.auto { td { (action_icon("block", true)) } td { "*" } td { "Private networks" } td { "*" } td { "*" } td { "*" }
                            td { "Block private networks" } td.actions { a href=(ipage) title="Change on the interface page" { "⚙" } } }
                    }
                    @if w.block_bogons {
                        tr.auto { td { (action_icon("block", true)) } td { "*" } td { "Bogon networks" } td { "*" } td { "*" } td { "*" }
                            td { "Block bogon networks" } td.actions { a href=(ipage) title="Change on the interface page" { "⚙" } } }
                    }
                    @for p in &fwd {
                        tr.auto { td { (action_icon("pass", true)) } td { "IPv4 " (p.protocol.to_uppercase()) } td { (addr_label(&c, &p.source)) } td { "*" }
                            td { (p.target) } td { (if p.target_port.is_empty() { &p.dest_port } else { &p.target_port }) }
                            td { "NAT " (p.description) } td.actions { a href="/firewall/nat" title="Linked to a port forward" { "⚙" } } }
                    }
                    @if antilockout {
                        tr.auto { td { (action_icon("pass", true)) } td { "IPv4/6 TCP" } td { "*" } td { "*" } td { (w.label()) " address" }
                            td { @if c.management.ssh { "22, " } (c.management.webui_port) } td { "Anti-lockout rule" } td.actions {} }
                    }
                    @if list.is_empty() { (empty_row(8, "No rules of your own yet. Anything not allowed above is blocked.")) }
                    @for (pos, (i, r)) in list.iter().enumerate() {
                        tr class=[(!r.enabled).then_some("disabled")] {
                            td { (action_icon(&r.action, r.enabled)) @if r.log { span.log-tag title="Logged" { "log" } } }
                            td { (proto_label(r)) }
                            td { (addr_label(&c, &r.source)) }
                            td { (port_cell(&c, &r.source_port)) }
                            td { (addr_label(&c, &r.destination)) }
                            td { (port_cell(&c, &r.destination_port)) }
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
    let body = html! {
        @if !w.enabled { div.alert.alert-info { (w.label()) " is disabled, so these rules aren't used. " a href=(ipage) { "Enable it" } } }
        (body)
    };
    html(page(&ctx, &["Firewall", "Rules", &w.label()], body))
}

fn rule_form(c: &Config, r: &Rule, errs: &[String], cancel: &str) -> Markup {
    let ifs = iface_choices(c, |_| true);
    html! {
        (errors(errs))
        (addr_datalist(c))
        form method="post" {
            (panel("Edit Firewall Rule", html! {
                (select_field("Action", "action", &r.action, &[("pass", "Pass"), ("block", "Block (drop silently)"), ("reject", "Reject (tell the sender)")], ""))
                (check_field("Disabled", "disabled", !r.enabled, "Disable this rule", "Keep the rule but don't use it."))
                (select_field("Interface", "interface", &r.interface, &as_opts(&ifs), "Rules apply to traffic arriving on this interface."))
                (select_field("Address family", "family", &r.family, &[("inet", "IPv4"), ("inet6", "IPv6"), ("inet46", "IPv4 + IPv6")], ""))
                (select_field("Protocol", "protocol", &r.protocol, &[("any", "Any"), ("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP/UDP"), ("icmp", "ICMP")], ""))
            }))
            (panel("Source", html! {
                (text_field_list("Source", "source", &r.source, "addr-keywords", "any, self, an interface's subnet (lan-net) or address (lan-address), an address, a network (10.0.0.0/8), or an alias."))
                (text_field_list("Source port", "source_port", &r.source_port, "port-aliases", "Usually empty (any). A port (80), range (1000-2000) or port alias."))
            }))
            (panel("Destination", html! {
                (text_field_list("Destination", "destination", &r.destination, "addr-keywords", "Same choices as the source."))
                (text_field_list("Destination port", "destination_port", &r.destination_port, "port-aliases", "A port (443), range (1000-2000) or port alias. TCP/UDP only."))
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
        Some(Idx::At(i)) => match c.rules.get(i) {
            Some(r) => r.clone(),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Firewall", "Rules", "Edit"], rule_form(&c, &r, &[], &format!("/firewall/rules/{iface}"))))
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
            let e = validate_rule(c, &r);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.rules.push(r.clone()),
                Idx::At(i) => *c.rules.get_mut(i).ok_or(vec!["That rule no longer exists.".to_string()])? = r.clone(),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, &format!("/firewall/rules/{}", r.interface), "success", "Rule saved."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "Rules", "Edit"], rule_form(&c, &r, &e, &format!("/firewall/rules/{iface}"))))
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
                            td { (c.iface(&p.interface).map(|i| i.label()).unwrap_or_else(|| p.interface.to_uppercase())) }
                            td { (p.protocol.to_uppercase()) }
                            td { (addr_label(&c, &p.source)) }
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
                    &[("automatic", "Automatic: traffic from LAN interfaces leaving a WAN uses that WAN's address"), ("disabled", "Disabled")], ""))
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

fn pf_form(c: &Config, p: &PortForward, errs: &[String]) -> Markup {
    let wans = iface_choices(c, |i| i.is_wan());
    html! {
        (errors(errs))
        (addr_datalist(c))
        form method="post" {
            (panel("Edit Port Forward", html! {
                (check_field("Disabled", "disabled", !p.enabled, "Disable this port forward", ""))
                (select_field("Interface", "interface", &p.interface, &as_opts(&wans), "The WAN interface the traffic arrives on."))
                (select_field("Protocol", "protocol", &p.protocol, &[("tcp", "TCP"), ("udp", "UDP"), ("tcp/udp", "TCP/UDP")], ""))
                (text_field_list("Source", "source", &p.source, "addr-keywords", "any, an IPv4 address or network, or an address alias allowed to use this forward."))
                (text_field("Destination port", "dest_port", &p.dest_port, "Port (or range) on the interface's address, e.g. 443."))
                (text_field("Redirect target IP", "target", &p.target, "Internal device to send the traffic to."))
                (text_field("Redirect target port", "target_port", &p.target_port, "Port on that device. Empty = same as the destination port."))
                (text_field("Description", "description", &p.description, ""))
                (check_field("Filter rule", "filter_rule", p.filter_rule, "Add a matching rule that lets this traffic through", "Without it you need your own rule on that interface."))
            }))
            (save_bar("/firewall/nat"))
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
    html(page(&ctx, &["Firewall", "NAT", "Port Forward"], pf_form(&c, &p, &[])))
}

pub async fn pf_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<String>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let p = PortForward {
        enabled: !fon(&f, "disabled"),
        interface: fget(&f, "interface"),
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
            let e = validate_port_forward(c, &p);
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
            let c = st.config().await;
            html(page(&ctx, &["Firewall", "NAT", "Port Forward"], pf_form(&c, &p, &e)))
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

// ---------- Aliases ----------

const ALIAS_KINDS: &[(&str, &str)] =
    &[("host", "Host(s): single addresses"), ("network", "Network(s): addresses and networks"), ("port", "Port(s): ports and ranges")];

pub async fn aliases(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = html! {
        p.lead { "Aliases name a group of addresses or ports, so rules can say " em { "Web_Servers" } " instead of a list of addresses. Change the alias and every rule using it follows." }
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
                            td.mono.small { (a.entries.join(", ")) }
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
    };
    html(page(&ctx, &["Firewall", "Aliases"], body))
}

fn alias_form(a: &Alias, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel("Edit Alias", html! {
                (text_field("Name", "name", &a.name, "Letters, digits and _, e.g. Web_Servers. Renaming updates the rules that use it."))
                (select_field("Type", "kind", &a.kind, ALIAS_KINDS, ""))
                (textarea_field("Contents", "entries", &a.entries.join("\n"), 6,
                    "One per line: addresses (10.0.0.5), networks (10.0.0.0/24, 2001:db8::/48), ports (443) or ranges (8000-8080), or the names of other aliases of the same kind."))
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
        entries: flist(&f, "entries").into_iter().map(|e| if fget(&f, "kind") == "port" { e.replace(':', "-") } else { e }).collect(),
        description: fget(&f, "description"),
    };
    let r = st
        .mutate(|c| {
            let mut e = vec![];
            let old = match idx {
                Idx::New => None,
                Idx::At(i) => Some(c.aliases.get(i).cloned().ok_or(vec!["That alias no longer exists.".to_string()])?),
            };
            if c.aliases.iter().enumerate().any(|(j, x)| x.name == a.name && !matches!(idx, Idx::At(i) if i == j)) {
                e.push(format!("There's already an alias called {}.", a.name));
            }
            if let Some(o) = &old {
                if (o.kind == "port") != (a.kind == "port") && !c.alias_references(&o.name).is_empty() {
                    e.push("This alias is in use, so it can't switch between addresses and ports.".into());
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
            let a = c.aliases.get(i).ok_or(vec!["That alias no longer exists.".to_string()])?;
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
