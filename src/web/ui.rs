//! Page layout and form helpers: the pfSense-style chrome around every page.

use crate::model::{Addr, Config, Interface, parse_addr};
use maud::{DOCTYPE, Markup, PreEscaped, html};

#[derive(Clone)]
pub struct Flash {
    /// success | danger | warning | info
    pub kind: &'static str,
    pub msg: String,
}

pub struct Ctx {
    pub user: String,
    pub hostname: String,
    pub domain: String,
    pub dirty: bool,
    pub flash: Option<Flash>,
    /// (id, label, enabled) of every interface, for the menu.
    pub ifaces: Vec<(String, String, bool)>,
}

fn menu(ctx: &Ctx) -> Vec<(&'static str, Vec<(String, String)>)> {
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    let mut ifs = vec![s("Assignments", "/interfaces")];
    for (id, label, enabled) in &ctx.ifaces {
        ifs.push((if *enabled { label.clone() } else { format!("{label} (off)") }, format!("/interfaces/{id}")));
    }
    vec![
        ("System", vec![s("General Setup", "/system/general")]),
        ("Interfaces", ifs),
        ("Firewall", vec![s("Aliases", "/firewall/aliases"), s("Rules", "/firewall/rules"), s("NAT", "/firewall/nat")]),
        (
            "Services",
            vec![
                s("DHCP Server", "/services/dhcp"),
                s("DHCPv6 & RA", "/services/dhcpv6"),
                s("DNS Forwarder", "/services/dns"),
                s("Dynamic DNS", "/services/ddns"),
                s("UPnP & NAT-PMP", "/services/upnp"),
            ],
        ),
        (
            "Status",
            vec![s("Dashboard", "/"), s("Generated Config", "/status/generated"), s("Import pfSense Config", "/status/import")],
        ),
    ]
}

pub fn page(ctx: &Ctx, crumbs: &[&str], body: Markup) -> Markup {
    let title = crumbs.join(" / ");
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (ctx.hostname) " - " (title) }
                link rel="stylesheet" href="/static/style.css";
                script src="/static/app.js" defer {}
            }
            body {
                nav.topbar {
                    a.brand href="/" {
                        span.brand-mark { "vs" }
                        span.brand-name { "fw" }
                    }
                    button.menu-toggle type="button" aria-label="Menu" { "☰" }
                    ul.menu {
                        @for (name, items) in menu(ctx) {
                            li.dropdown {
                                button.dropdown-label type="button" { (name) span.caret {} }
                                ul.dropdown-menu {
                                    @for (label, href) in &items {
                                        li { a href=(href) { (label) } }
                                    }
                                }
                            }
                        }
                    }
                    div.topbar-right {
                        span.host { (ctx.hostname) "." (ctx.domain) }
                        form method="post" action="/logout" {
                            button.link-btn type="submit" title={ "Log out " (ctx.user) } { "Log out" }
                        }
                    }
                }
                main.container {
                    h1.crumbs {
                        @for (i, c) in crumbs.iter().enumerate() {
                            @if i > 0 { span.sep { "/" } }
                            span { (c) }
                        }
                    }
                    @if ctx.dirty {
                        div.alert.alert-warning.apply-bar {
                            span { "The configuration has been modified. Apply the changes to generate the system files." }
                            span.apply-actions {
                                a.btn.btn-default.btn-sm href="/status/generated" { "Preview" }
                                form method="post" action="/apply" {
                                    button.btn.btn-success.btn-sm type="submit" { "✓ Apply Changes" }
                                }
                            }
                        }
                    }
                    @if let Some(f) = &ctx.flash {
                        div class={ "alert alert-" (f.kind) } { (multiline(&f.msg)) }
                    }
                    (body)
                }
                footer.footer { "vsfw " (env!("CARGO_PKG_VERSION")) " · " (ctx.hostname) }
            }
        }
    }
}

pub fn login_page(error: Option<&str>, no_users: bool) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { "Log in - vsfw" }
                link rel="stylesheet" href="/static/style.css";
            }
            body.login-body {
                div.login-box {
                    div.login-brand { span.brand-mark { "vs" } span.brand-name { "fw" } }
                    @if no_users {
                        div.alert.alert-warning {
                            "No users are configured. To create one, run the following command on the firewall: "
                            code { "vsfw passwd admin" }
                        }
                    }
                    @if let Some(e) = error { div.alert.alert-danger { (e) } }
                    form method="post" action="/login" {
                        label for="u" { "Username" }
                        input #u type="text" name="username" autocomplete="username" autofocus required;
                        label for="p" { "Password" }
                        input #p type="password" name="password" autocomplete="current-password" required;
                        button.btn.btn-primary.btn-block type="submit" { "Sign In" }
                    }
                }
            }
        }
    }
}

fn multiline(s: &str) -> Markup {
    html! {
        @for (i, line) in s.lines().enumerate() {
            @if i > 0 { br; }
            (line)
        }
    }
}

pub fn panel(title: &str, body: Markup) -> Markup {
    html! {
        section.panel {
            div.panel-heading { h2 { (title) } }
            div.panel-body { (body) }
        }
    }
}

pub fn panel_flush(title: &str, body: Markup) -> Markup {
    html! {
        section.panel {
            div.panel-heading { h2 { (title) } }
            div.panel-body.flush { (body) }
        }
    }
}

pub fn tabs(items: &[(&str, &str)], active: &str) -> Markup {
    html! {
        ul.tabs {
            @for (label, href) in items {
                li class=[(*href == active).then_some("active")] { a href=(href) { (label) } }
            }
        }
    }
}

fn help(h: &str) -> Markup {
    html! { @if !h.is_empty() { div.help { (h) } } }
}

pub fn text_field(label: &str, name: &str, value: &str, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { input type="text" id=(name) name=(name) value=(value); (help(h)) }
        }
    }
}

pub fn text_field_list(label: &str, name: &str, value: &str, list: &str, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { input type="text" id=(name) name=(name) value=(value) list=(list); (help(h)) }
        }
    }
}

pub fn password_field(label: &str, name: &str, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { input type="password" id=(name) name=(name) autocomplete="new-password"; (help(h)) }
        }
    }
}

pub fn number_field(label: &str, name: &str, value: impl std::fmt::Display, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { input type="number" min="0" id=(name) name=(name) value=(value); (help(h)) }
        }
    }
}

pub fn check_field(label: &str, name: &str, checked: bool, text: &str, h: &str) -> Markup {
    html! {
        div.form-row {
            span.label { (label) }
            div.field {
                label.check { input type="checkbox" name=(name) checked[checked]; " " (text) }
                (help(h))
            }
        }
    }
}

pub fn select_field(label: &str, name: &str, value: &str, opts: &[(&str, &str)], h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field {
                select id=(name) name=(name) {
                    @for (v, l) in opts {
                        option value=(v) selected[*v == value] { (l) }
                    }
                }
                (help(h))
            }
        }
    }
}

pub fn textarea_field(label: &str, name: &str, value: &str, rows: u32, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { textarea id=(name) name=(name) rows=(rows) { (value) } (help(h)) }
        }
    }
}

pub fn save_bar(cancel: &str) -> Markup {
    html! {
        div.form-actions {
            button.btn.btn-primary type="submit" { "Save" }
            @if !cancel.is_empty() { a.btn.btn-default href=(cancel) { "Cancel" } }
        }
    }
}

pub fn errors(errs: &[String]) -> Markup {
    html! {
        @if !errs.is_empty() {
            div.alert.alert-danger {
                strong { "Please fix the following:" }
                ul { @for e in errs { li { (e) } } }
            }
        }
    }
}

/// A small POST button (for toggle/delete/move), optionally with a confirm prompt.
pub fn post_btn(action: &str, label: &str, title: &str, class: &str, confirm: Option<&str>) -> Markup {
    html! {
        form.inline method="post" action=(action) data-confirm=[confirm] {
            button type="submit" class={ "icon-btn " (class) } title=(title) aria-label=(title) { (PreEscaped(label)) }
        }
    }
}

pub fn empty_row(cols: usize, text: &str) -> Markup {
    html! { tr { td.empty colspan=(cols) { (text) } } }
}

/// Suggestions for address fields: keywords, each interface's subnet and address, and aliases.
pub fn addr_datalist(c: &Config) -> Markup {
    html! {
        datalist #addr-keywords {
            option value="any" { "Any" }
            option value="self" { "This firewall" }
            @for i in &c.interfaces {
                option value={ (i.id) "-net" } { (i.label()) " subnet" }
                option value={ (i.id) "-address" } { (i.label()) " address" }
            }
            @for a in c.aliases.iter().filter(|a| a.kind != "port") {
                option value=(a.name) { "Alias: " (a.description) }
            }
        }
        datalist #port-aliases {
            @for a in c.aliases.iter().filter(|a| a.kind == "port") {
                option value=(a.name) { "Alias: " (a.description) }
            }
        }
    }
}

/// Friendly display for an address spec.
pub fn addr_label(c: &Config, s: &str) -> Markup {
    let name = |id: &str| c.iface(id).map(|i| i.label()).unwrap_or_else(|| id.to_uppercase());
    match parse_addr(s) {
        Some(Addr::Any) => html! { "*" },
        Some(Addr::SelfAddr) => html! { "This firewall" },
        Some(Addr::Net(id)) => html! { (name(id)) " subnet" },
        Some(Addr::IfAddr(id)) => html! { (name(id)) " address" },
        Some(Addr::Alias(a)) => alias_chip(c, a),
        _ => html! { (s) },
    }
}

/// An alias name with its contents as a tooltip.
pub fn alias_chip(c: &Config, name: &str) -> Markup {
    let tip = c.expand_alias(name).map(|e| e.join(", ")).unwrap_or_else(|e| e);
    html! { a.alias-chip href="/firewall/aliases" title=(tip) { (name) } }
}

/// Options for an interface select: (id, label).
pub fn iface_choices(c: &Config, want: impl Fn(&Interface) -> bool) -> Vec<(String, String)> {
    c.interfaces.iter().filter(|i| want(i)).map(|i| (i.id.clone(), i.label())).collect()
}

pub fn as_opts(v: &[(String, String)]) -> Vec<(&str, &str)> {
    v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

pub fn port_cell(c: &Config, s: &str) -> Markup {
    if s.is_empty() {
        html! { "*" }
    } else if c.alias(s).is_some() {
        alias_chip(c, s)
    } else {
        html! { (s) }
    }
}

// Inline SVG icons (no external assets).
pub const ICON_EDIT: &str = r#"<svg viewBox="0 0 24 24"><path d="M4 20h4l10-10-4-4L4 16v4zm12.5-13.5 1-1a1.4 1.4 0 0 1 2 0l1 1a1.4 1.4 0 0 1 0 2l-1 1z"/></svg>"#;
pub const ICON_DELETE: &str = r#"<svg viewBox="0 0 24 24"><path d="M6 7h12l-1 13H7zm3-3h6l1 2H8z"/></svg>"#;
pub const ICON_UP: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 5l7 8h-4v6H9v-6H5z"/></svg>"#;
pub const ICON_DOWN: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 19l-7-8h4V5h6v6h4z"/></svg>"#;
pub const ICON_TOGGLE: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 2a7 7 0 0 1 5.6 11.2L7.8 6.4A7 7 0 0 1 12 5zm-5.6 2.8 9.8 9.8A7 7 0 0 1 6.4 7.8z"/></svg>"#;
pub const ICON_PASS: &str = r#"<svg viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>"#;
pub const ICON_BLOCK: &str = r#"<svg viewBox="0 0 24 24"><path d="M19 6.4 17.6 5 12 10.6 6.4 5 5 6.4 10.6 12 5 17.6 6.4 19 12 13.4 17.6 19 19 17.6 13.4 12z"/></svg>"#;
pub const ICON_REJECT: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2zm0-4h-2V7h2z"/></svg>"#;
pub const ICON_ADD: &str = r#"<svg viewBox="0 0 24 24"><path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6z"/></svg>"#;
