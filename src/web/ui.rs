//! Page layout and form helpers: the chrome around every page.

use crate::model::{Addr, Config, Interface, User, parse_addr};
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
    /// Without changes to the configuration: system files an update writes differently.
    pub outdated: Vec<String>,
    /// Seconds left to confirm an applied change, if one is waiting.
    pub pending: Option<u64>,
    pub flash: Option<Flash>,
    /// (id, label, enabled) of every interface, for the menu.
    pub ifaces: Vec<(String, String, bool)>,
    /// The logged-in user, for the menu's privileges.
    pub user_rec: Option<User>,
}

fn menu(ctx: &Ctx) -> Vec<(&'static str, Vec<(String, String)>)> {
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    let mut ifs = vec![s("Assignments", "/interfaces"), s("Bridges", "/interfaces/bridges"), s("Wireless", "/interfaces/wireless")];
    for (id, label, enabled) in &ctx.ifaces {
        ifs.push((if *enabled { label.clone() } else { format!("{label} (off)") }, format!("/interfaces/{id}")));
    }
    vec![
        ("System", vec![s("General Setup", "/system/general"), s("Users", "/system/users"), s("Certificate", "/system/certificate"), s("Updates", "/system/updates"), s("Packages", "/system/packages"), s("Power", "/system/power"), s("Notifications", "/system/notifications"), s("Routing", "/system/routing"), s("Logging", "/system/logging"), s("Backup & History", "/system/backup")]),
        ("Interfaces", ifs),
        ("Firewall", vec![s("Rules", "/firewall/rules"), s("NAT", "/firewall/forwards"), s("Aliases", "/firewall/aliases"), s("Schedules", "/firewall/schedules"), s("Traffic Shaper", "/firewall/shaper")]),
        (
            "Services",
            vec![
                s("DHCP Server", "/services/dhcp"),
                s("DHCPv6 & RA", "/services/dhcpv6"),
                s("DNS Forwarder", "/services/dns"),
                s("Dynamic DNS", "/services/ddns"),
                s("UPnP & NAT-PMP", "/services/upnp"),
                s("NTP", "/services/ntp"),
            ],
        ),
        ("VPN", vec![s("Tailscale", "/vpn/tailscale")]),
        (
            "Status",
            vec![s("Dashboard", "/"), s("Services", "/status/services"), s("Traffic Graphs", "/status/traffic"), s("Devices", "/status/devices"), s("Client Usage", "/status/usage"), s("DHCP Leases", "/status/leases"), s("UPnP Mappings", "/status/upnp"), s("Routes", "/status/routes"), s("Traffic Shaper", "/firewall/shaper/status"), s("Network Ports", "/status/ports"), s("Logs", "/status/logs"), s("Generated Config", "/status/generated"), s("Apply Log", "/status/apply"), s("Import pfSense Config", "/status/import")],
        ),
        (
            "Diagnostics",
            vec![
                s("ARP / NDP Table", "/diagnostics/arp"),
                s("Ping", "/diagnostics/ping"),
                s("Traceroute", "/diagnostics/traceroute"),
                s("DNS Lookup", "/diagnostics/dns"),
                s("MAC Lookup", "/diagnostics/mac"),
                s("Test Port", "/diagnostics/port"),
                s("Throughput", "/diagnostics/throughput"),
                s("Packet Capture", "/diagnostics/capture"),
                s("States", "/diagnostics/states"),
            ],
        ),
    ]
}

/// The web interface's themes (static/style.css): id, name, and a note for the Account
/// page's list.
pub const THEMES: [(&str, &str, &str); 10] = [
    ("auto", "Automatic", "light or dark, as the device is set"),
    ("light", "Light", ""),
    ("paper", "Paper", "warm light"),
    ("sage", "Sage", "light green"),
    ("rose", "Rose", "light red, red login screen"),
    ("dark", "Dark", ""),
    ("midnight", "Midnight", "dark blue"),
    ("lagoon", "Lagoon", "dark teal"),
    ("ember", "Ember", "dark crimson"),
    ("contrast", "High contrast", ""),
];

/// Where a part of the path above a page leads: the page it names, when there is one the
/// user may see. None for the last part, the page itself.
fn crumb_href(ctx: &Ctx, crumbs: &[&str], i: usize) -> Option<String> {
    if i + 1 >= crumbs.len() {
        return None;
    }
    let iface = |label: &str| ctx.ifaces.iter().find(|f| f.1 == label).map(|f| f.0.clone());
    let href = match &crumbs[..=i] {
        ["Interfaces"] => "/interfaces".to_string(),
        ["Firewall", "Port Forwards"] => "/firewall/forwards".into(),
        // The other pages in the menu.
        [section, name] => menu(ctx).into_iter().find(|m| m.0 == *section)?.1.into_iter().find(|x| x.0 == *name)?.1,
        ["Firewall", "NAT", "1:1"] => "/firewall/nat/onetoone".into(),
        ["Firewall", "NAT", "Outbound"] => "/firewall/nat/outbound".into(),
        ["Firewall", "Rules", "Floating"] => "/firewall/rules/floating".into(),
        ["Firewall", "Rules", "Tailscale"] if iface("Tailscale").is_none() => "/firewall/rules/tailscale".into(),
        ["Firewall", "Rules", l] => format!("/firewall/rules/{}", iface(l)?),
        ["Firewall", "Traffic Shaper", "Limits"] => "/firewall/shaper/limits".into(),
        ["Firewall", "Traffic Shaper", "Priorities"] => "/firewall/shaper/priorities".into(),
        ["Services", "DHCP Server", l] => format!("/services/dhcp/{}", iface(l)?),
        ["Services", "DHCPv6 & RA", l] => format!("/services/dhcpv6/{}", iface(l)?),
        ["Status", "Devices", mac] => format!("/status/devices/{mac}"),
        ["System", "Backup & History", "Destinations"] => "/system/backup/destinations".into(),
        ["System", "Routing", "Gateways"] => "/system/routing".into(),
        ["System", "Routing", "Static Routes"] => "/system/routing/routes".into(),
        _ => return None,
    };
    ctx.user_rec.as_ref().is_some_and(|u| super::allowed(u, &href, false)).then_some(href)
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
                // The chosen theme, before anything is drawn.
                script src="/static/theme.js" {}
                link rel="stylesheet" href="/static/style.css";
                (icons())
                script src="/static/app.js" defer {}
            }
            body {
                nav.topbar {
                    a.brand href="/" aria-label="vsfw: dashboard" {
                        img.brand-logo src="/static/logo.svg" alt="" width="30" height="30";
                        span.brand-mark { "vs" }
                        span.brand-name { "fw" }
                    }
                    button.menu-toggle type="button" aria-label="Menu" aria-expanded="false" { "☰" }
                    ul.menu {
                        @for (name, items) in menu(ctx).into_iter()
                            .map(|(n, l)| (n, l.into_iter().filter(|(_, h)| ctx.user_rec.as_ref().is_some_and(|u| super::allowed(u, h, false))).collect::<Vec<_>>()))
                            .filter(|(_, l)| !l.is_empty()) {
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
                        // The theme menu (app.js shows it and marks the current theme).
                        div.theme-menu hidden {
                            button.theme-toggle type="button" title="Theme" aria-label="Theme" aria-haspopup="menu" aria-expanded="false" { "◐" }
                            ul.theme-list role="menu" {
                                @for (id, name, _) in THEMES {
                                    li { button type="button" role="menuitemradio" aria-checked="false" data-set-theme=(id) { (name) } }
                                }
                            }
                        }
                        a.user-link href="/system/account" title="Account: password and two-factor login" { (ctx.user) }
                        form method="post" action="/logout" {
                            button.link-btn type="submit" title={ "Log out " (ctx.user) } { "Log out" }
                        }
                    }
                }
                main.container {
                    h1.crumbs {
                        @for (i, c) in crumbs.iter().enumerate() {
                            @if i > 0 { span.sep { "/" } }
                            @match crumb_href(ctx, crumbs, i) {
                                Some(h) => span { a href=(h) { (c) } },
                                None => span { (c) },
                            }
                        }
                    }
                    @if let Some(left) = ctx.pending {
                        div.alert.alert-warning.apply-bar.pending-bar {
                            span {
                                strong { "Changes are active but not confirmed. " }
                                "They are rolled back automatically in " span.countdown data-left=(left) { (left) } " seconds."
                            }
                            span.apply-actions {
                                a.btn.btn-default.btn-sm href="/status/apply" { "Details" }
                                form method="post" action="/apply/rollback" { button.btn.btn-default.btn-sm type="submit" { "Roll back now" } }
                                form method="post" action="/apply/confirm" { button.btn.btn-success.btn-sm type="submit" { "✓ Keep changes" } }
                            }
                        }
                    } @else if ctx.dirty || !ctx.outdated.is_empty() {
                        div.alert.alert-warning.apply-bar {
                            span {
                                @if ctx.dirty {
                                    span.apply-long { "The configuration has been modified. Apply the changes to activate them." }
                                    span.apply-short { "Changes not applied." }
                                } @else {
                                    span.apply-long { "This version of vsfw writes some system files differently. Apply the changes to use them." }
                                    span.apply-short { "Update not applied." }
                                }
                            }
                            span.apply-actions {
                                a.btn.btn-default.btn-sm href="/apply/changes" { "Review" }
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
                footer.footer { "vsfw " (env!("VSFW_VERSION")) " · " (ctx.hostname) }
            }
        }
    }
}

/// The second login step: the code of the authenticator app.
pub fn code_page(error: Option<&str>) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { "Two-factor code - vsfw" }
                // The chosen theme, before anything is drawn.
                script src="/static/theme.js" {}
                link rel="stylesheet" href="/static/style.css";
                (icons())
            }
            body.login-body {
                div.login-box {
                    (login_brand())
                    @if let Some(e) = error { div.alert.alert-danger { (e) } }
                    form method="post" action="/login/code" {
                        label for="c" { "Code from the authenticator app" }
                        input #c type="text" name="code" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" autofocus required;
                        button.btn.btn-primary.btn-block type="submit" { "Continue" }
                    }
                    p.help { a href="/login" { "Log in as another user" } }
                }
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
                // The chosen theme, before anything is drawn.
                script src="/static/theme.js" {}
                link rel="stylesheet" href="/static/style.css";
                (icons())
            }
            body.login-body {
                div.login-box {
                    (login_brand())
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

/// Shown after "Restart now": counts the seconds, waits for the firewall to go down and
/// come back, then opens the login page (sessions do not survive a restart). The script
/// is inline: /static is not reachable while the firewall is down.
pub fn restart_page() -> Markup {
    power_page(false)
}

/// Shown after "Shut down": the firewall goes down and stays off. The page still
/// watches, and opens the login page if it comes back.
pub fn shutdown_page() -> Markup {
    power_page(true)
}

fn power_page(off: bool) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (if off { "Shutting Down - vsfw" } else { "Restarting - vsfw" }) }
                // In the page itself: the firewall may be gone before a stylesheet or the
                // logo could be fetched.
                (self_contained_style())
            }
            body.login-body data-off=[off.then_some("1")] {
                div.login-box.restart-box {
                    div.login-brand {
                        img.login-logo src=(svg_data_uri(include_str!("../../static/logo.svg"))) alt="" width="96" height="96";
                        div { span.brand-mark { "vs" } span.brand-name { "fw" } }
                    }
                    h2 { (if off { "Shutting Down" } else { "Restarting" }) }
                    p #restart-state { "The firewall is shutting down." }
                    p.restart-timer { "Waiting " span #restart-secs { "0:00" } }
                    @if off {
                        p.muted.small #restart-note { "It stays off until it is started again: with its power button, or from the hypervisor (for example Start in Proxmox)." }
                    } @else {
                        p.muted.small #restart-note { "The login page opens when the firewall is back, usually within a minute." }
                        noscript { p { "Reload " a href="/login" { "the login page" } " in a minute." } }
                    }
                }
                script { (PreEscaped(RESTART_JS)) }
            }
        }
    }
}

const RESTART_JS: &str = r#"
(() => {
  const t0 = Date.now();
  const secs = document.getElementById("restart-secs");
  const state = document.getElementById("restart-state");
  const note = document.getElementById("restart-note");
  const off = document.body.dataset.off === "1";
  let down = false;
  setInterval(() => {
    const s = Math.floor((Date.now() - t0) / 1000);
    secs.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
    if (off) return;
    if (!down && s >= 90) note.textContent = "The firewall still answers: the restart may not have started. Reload this page or open the login page to check.";
    if (down && s >= 300) note.textContent = "Still waiting. Check the firewall's console if it does not come back.";
  }, 1000);
  const probe = async () => {
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 3000);
      const r = await fetch(`/login?probe=${Date.now()}`, { cache: "no-store", signal: ctl.signal });
      clearTimeout(timer);
      if (r.ok && down) {
        state.textContent = "The firewall is back. Opening the login page.";
        location.replace("/login");
        return;
      }
    } catch (_) {
      if (!down) { down = true; state.textContent = off ? "The firewall is off." : "The firewall is down. Waiting for it to come back."; }
    }
    setTimeout(probe, 2000);
  };
  setTimeout(probe, 2000);
})();
"#;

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

/// panel_flush() with a close button (×) at the right of the heading, posting to `close`.
pub fn panel_flush_closable(title: &str, close: &str, close_title: &str, body: Markup) -> Markup {
    html! {
        section.panel {
            div.panel-heading {
                h2 { (title) }
                form.inline.panel-close method="post" action=(close) {
                    button type="submit" title=(close_title) aria-label=(close_title) { "×" }
                }
            }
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

pub fn help(h: &str) -> Markup {
    html! { @if !h.is_empty() { div.help { (h) } } }
}

/// A label and a value to read, in the layout of a form field.
pub fn static_field(label: &str, value: Markup) -> Markup {
    html! {
        div.form-row {
            label { (label) }
            div.field.static-value { (value) }
        }
    }
}

pub fn text_field(label: &str, name: &str, value: &str, h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field { input type="text" id=(name) name=(name) value=(value); (help(h)) }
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

/// A textarea whose help ends with a link (for example to the matching field on another page).
pub fn textarea_field_link(label: &str, name: &str, value: &str, rows: u32, h: &str, link: (&str, &str)) -> Markup {
    html! {
        div.form-row id={ "row-" (name) } {
            label for=(name) { (label) }
            div.field { textarea id=(name) name=(name) rows=(rows) { (value) } div.help { (h) " " a href=(link.1) { (link.0) } } }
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
                strong { "The following errors must be corrected:" }
                ul { @for e in errs { li { (e) } } }
            }
        }
    }
}

/// On/Off switch that posts to `action` to flip the state. `confirm_off` asks before switching off.
pub fn switch_btn(action: &str, on: bool, what: &str, confirm_off: Option<&str>) -> Markup {
    let confirm = if on { confirm_off } else { None };
    html! {
        form.inline method="post" action=(action) data-confirm=[confirm] {
            button.switch type="submit" role="switch" aria-checked=(if on { "true" } else { "false" })
                title={ (if on { "Disable " } else { "Enable " }) (what) } aria-label={ "Enabled: " (what) } {
                span.knob {} (if on { "On" } else { "Off" })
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

/// A text button that posts to `action`, styled like the other buttons
/// (`class`: "btn-primary", "btn-default", "btn-danger", optionally with "btn-sm").
pub fn post_text_btn(action: &str, label: &str, title: &str, class: &str, confirm: Option<&str>) -> Markup {
    html! {
        form.inline method="post" action=(action) data-confirm=[confirm] {
            button type="submit" class={ "btn " (class) } title=(title) { (label) }
        }
    }
}

pub fn empty_row(cols: usize, text: &str) -> Markup {
    html! { tr { td.empty colspan=(cols) { (text) } } }
}

/// Friendly display for an address spec.
pub fn addr_label(c: &Config, s: &str) -> Markup {
    let name = |id: &str| c.iface(id).map(|i| i.label()).unwrap_or_else(|| id.to_uppercase());
    match parse_addr(s) {
        Some(Addr::Any) => html! { "any" },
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
        html! { "any port" }
    } else if c.alias(s).is_some() {
        alias_chip(c, s)
    } else if let Some((_, name)) = SERVICES.iter().find(|(p, _)| *p == s) {
        html! { (name) }
    } else {
        html! { (s) }
    }
}

/// Value of the picker option that reveals the free-form field.
pub const CUSTOM: &str = "__custom";

/// Well-known services offered by port pickers: (port, label).
pub const SERVICES: &[(&str, &str)] = &[
    ("21", "FTP (21)"),
    ("22", "SSH (22)"),
    ("25", "SMTP (25)"),
    ("53", "DNS (53)"),
    ("80", "HTTP (80)"),
    ("123", "NTP (123)"),
    ("443", "HTTPS (443)"),
    ("465", "SMTPS (465)"),
    ("587", "Mail submission (587)"),
    ("993", "IMAPS (993)"),
    ("1194", "OpenVPN (1194)"),
    ("3389", "RDP (3389)"),
    ("51820", "WireGuard (51820)"),
];

/// Read a picker: the selected option, or the free-form field when "custom" is selected.
pub fn fpick(f: &super::F, name: &str) -> String {
    match f.get(&format!("{name}_pick")).map(|s| s.as_str()) {
        Some(CUSTOM) | None => f.get(name).map(|s| s.trim().to_string()).unwrap_or_default(),
        Some(v) => v.to_string(),
    }
}

/// Which address choices a picker offers.
pub struct AddrChoices {
    pub firewall: bool,
    pub interfaces: bool,
}

/// Address picker: Any, This firewall, interface subnets and addresses, aliases, or a specific address.
pub fn addr_picker(c: &Config, label: &str, name: &str, value: &str, h: &str, ch: AddrChoices) -> Markup {
    let value = if value.is_empty() { "any" } else { value };
    let mut known: Vec<String> = vec!["any".into()];
    if ch.firewall {
        known.push("self".into());
    }
    if ch.interfaces {
        for i in &c.interfaces {
            known.push(format!("{}-net", i.id));
            known.push(format!("{}-address", i.id));
        }
    }
    let aliases: Vec<&crate::model::Alias> = c.aliases.iter().filter(|a| a.kind != "port").collect();
    known.extend(aliases.iter().map(|a| a.name.clone()));
    let custom = !known.iter().any(|k| k == value);
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field {
                div.picker {
                    select id=(name) name={ (name) "_pick" } data-custom=(CUSTOM) {
                        option value="any" selected[value == "any"] { "Any" }
                        @if ch.firewall { option value="self" selected[value == "self"] { "This firewall (all its addresses)" } }
                        @if ch.interfaces {
                            optgroup label="Interface subnets" {
                                @for i in &c.interfaces { @let v = format!("{}-net", i.id); option value=(v) selected[v == value] { (i.label()) " subnet" } }
                            }
                            optgroup label="Interface addresses" {
                                @for i in &c.interfaces { @let v = format!("{}-address", i.id); option value=(v) selected[v == value] { (i.label()) " address" } }
                            }
                        }
                        @if !aliases.is_empty() {
                            optgroup label="Aliases" {
                                @for a in &aliases { option value=(a.name) selected[a.name == value] { (a.name) @if !a.description.is_empty() { " (" (a.description) ")" } } }
                            }
                        }
                        option value=(CUSTOM) selected[custom] { "Specific address or network…" }
                    }
                    input type="text" name=(name) value=[custom.then_some(value)] placeholder="10.0.0.5 or 10.0.0.0/24" aria-label={ (label) " address" } hidden[!custom];
                }
                (help(h))
            }
        }
    }
}

/// Port picker: optionally Any, common services, optionally port aliases, or a custom port or range.
pub fn port_picker(c: &Config, label: &str, name: &str, value: &str, h: &str, allow_any: bool, aliases: bool) -> Markup {
    let port_aliases: Vec<&crate::model::Alias> = if aliases { c.aliases.iter().filter(|a| a.kind == "port").collect() } else { vec![] };
    let known = (allow_any && value.is_empty()) || SERVICES.iter().any(|(p, _)| *p == value) || port_aliases.iter().any(|a| a.name == value);
    let custom = !known;
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field {
                div.picker {
                    select id=(name) name={ (name) "_pick" } data-custom=(CUSTOM) {
                        @if allow_any { option value="" selected[value.is_empty()] { "Any" } }
                        optgroup label="Services" {
                            @for (p, l) in SERVICES { option value=(p) selected[*p == value] { (l) } }
                        }
                        @if !port_aliases.is_empty() {
                            optgroup label="Port aliases" {
                                @for a in &port_aliases { option value=(a.name) selected[a.name == value] { (a.name) @if !a.description.is_empty() { " (" (a.description) ")" } } }
                            }
                        }
                        option value=(CUSTOM) selected[custom] { "Other port or range…" }
                    }
                    input type="text" name=(name) value=[custom.then_some(value)] placeholder="8080 or 8000-8100" aria-label={ (label) " number" } hidden[!custom];
                }
                (help(h))
            }
        }
    }
}

// Inline SVG icons (no external assets).
pub const ICON_EDIT: &str = r#"<svg viewBox="0 0 24 24"><path d="M4 20h4l10-10-4-4L4 16v4zm12.5-13.5 1-1a1.4 1.4 0 0 1 2 0l1 1a1.4 1.4 0 0 1 0 2l-1 1z"/></svg>"#;
pub const ICON_DELETE: &str = r#"<svg viewBox="0 0 24 24"><path d="M6 7h12l-1 13H7zm3-3h6l1 2H8z"/></svg>"#;
pub const ICON_UP: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 5l7 8h-4v6H9v-6H5z"/></svg>"#;
pub const ICON_DOWN: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 19l-7-8h4V5h6v6h4z"/></svg>"#;
pub const ICON_PASS: &str = r#"<svg viewBox="0 0 24 24"><path d="M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z"/></svg>"#;
pub const ICON_BLOCK: &str = r#"<svg viewBox="0 0 24 24"><path d="M19 6.4 17.6 5 12 10.6 6.4 5 5 6.4 10.6 12 5 17.6 6.4 19 12 13.4 17.6 19 19 17.6 13.4 12z"/></svg>"#;
pub const ICON_REJECT: &str = r#"<svg viewBox="0 0 24 24"><path d="M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2zm0-4h-2V7h2z"/></svg>"#;
pub const ICON_ADD: &str = r#"<svg viewBox="0 0 24 24"><path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6z"/></svg>"#;

#[cfg(test)]
mod restart_tests {
    #[test]
    fn restart_page_needs_nothing_from_the_server() {
        let h = super::restart_page().into_string();
        for id in ["restart-state", "restart-secs", "restart-note"] {
            assert!(h.contains(&format!("id=\"{id}\"")), "{id}");
        }
        // The probe, the timer, the stylesheet and the logo are inline: nothing can be fetched
        // from /static/ while the firewall is down.
        assert!(h.contains("/login?probe=") && h.contains("<style>") && h.contains("data:image/svg+xml,"));
        assert!(!h.contains("src=\"/static/") && !h.contains("href=\"/static/"), "fetches a file from /static/");
        // The chosen theme, inline too, before the stylesheet; the shut-down page as well.
        for h in [h, super::shutdown_page().into_string()] {
            let (t, st) = (h.find("localStorage.getItem(\"vsfw-theme\")"), h.find("<style>"));
            assert!(t.is_some() && t < st, "theme script missing or after the stylesheet");
            assert!(h.contains("[data-theme=\"midnight\"]"));
        }
    }
}

/// Favicon and home-screen icon links, for every page's head.
fn icons() -> Markup {
    html! {
        link rel="icon" type="image/svg+xml" href="/static/logo.svg";
        link rel="icon" type="image/png" sizes="48x48" href="/static/favicon-48.png";
        link rel="apple-touch-icon" href="/static/logo-180.png";
    }
}

/// The stylesheet inside the page, for pages shown while the firewall goes down.
/// For the pages shown while the web interface is down (restart, shut down): the
/// stylesheet and the theme script inline, so the chosen theme still applies.
pub fn self_contained_style() -> Markup {
    html! {
        script { (PreEscaped(include_str!("../../static/theme.js"))) }
        style { (PreEscaped(include_str!("../../static/style.css"))) }
    }
}

/// An SVG as a data: URI (percent-encoded), for an image that must not be fetched.
pub fn svg_data_uri(svg: &str) -> String {
    let mut out = String::from("data:image/svg+xml,");
    for c in svg.trim().chars() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | ' ' | '-' | '_' | '.' | '/' | ':' | '=' | ',' | ';' | '(' | ')' | '\'' | '!' | '*' | '~' | '+' => out.push(c),
            '\n' | '\r' | '\t' => out.push(' '),
            c => {
                let mut b = [0u8; 4];
                for x in c.encode_utf8(&mut b).bytes() {
                    out.push_str(&format!("%{x:02X}"));
                }
            }
        }
    }
    out
}

/// The logo above the wordmark, on the login, code and restart pages.
fn login_brand() -> Markup {
    html! {
        div.login-brand {
            img.login-logo src="/static/logo.svg" alt="" width="96" height="96";
            div { span.brand-mark { "vs" } span.brand-name { "fw" } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crumbs_link_to_their_pages() {
        let user = |access: &[(&str, &str)]| User { name: "u".into(), role: "limited".into(), access: access.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(), ..Default::default() };
        let mut ctx = Ctx {
            user: "u".into(),
            hostname: String::new(),
            domain: String::new(),
            dirty: false,
            outdated: vec![],
            pending: None,
            flash: None,
            ifaces: vec![("opt1".into(), "Guests".into(), false)],
            user_rec: Some(user(&[("status", "view"), ("firewall", "view")])),
        };
        let mac = ["Status", "Devices", "00:00:5e:00:53:01", "Edit"];
        let all = |ctx: &Ctx, c: &[&str]| (0..c.len()).map(|i| crumb_href(ctx, c, i).unwrap_or_default()).collect::<Vec<_>>();
        assert_eq!(all(&ctx, &mac), ["", "/status/devices", "/status/devices/00:00:5e:00:53:01", ""]);
        assert_eq!(all(&ctx, &["Firewall", "Rules", "Guests", "Edit Rule"]), ["", "/firewall/rules", "/firewall/rules/opt1", ""]);
        // Not where the user has no access.
        ctx.user_rec = Some(user(&[("firewall", "view")]));
        assert_eq!(all(&ctx, &mac), ["", "", "", ""]);
    }
}
