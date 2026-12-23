//! VPN > Tailscale: install, sign-in, settings and status.

use super::ui::*;
use super::*;
use crate::model::*;
use crate::tailscale::{Status, parse_status};
use axum::Extension;
use maud::{Markup, html};

const BASE: &str = "/vpn/tailscale";

fn state_text(state: &str) -> (&'static str, &'static str) {
    match state {
        "Running" => ("Connected", "badge-ok"),
        "NeedsLogin" => ("Not signed in", "badge-warn"),
        "NeedsMachineAuth" => ("Waiting for approval in the admin console", "badge-warn"),
        "Starting" => ("Starting", "badge-info"),
        "Stopped" => ("Not running", "badge-info"),
        "NotInstalled" => ("Not installed", "badge-info"),
        _ => ("Unknown", "badge-warn"),
    }
}

fn status_panel(c: &Config, st: &Status) -> Markup {
    let (txt, cls) = state_text(&st.state);
    let running = !matches!(st.state.as_str(), "Stopped" | "NotInstalled" | "");
    html! {
        (panel("Status", html! {
            div.form-row { span.label { "State" } div.field.static-value { span class={ "badge " (cls) } { (txt) } } }
            @if let Some(t) = &st.tailnet { @if !t.name.is_empty() {
                div.form-row { span.label { "Tailnet" } div.field.static-value { (t.name) } }
            } }
            @if let Some(me) = &st.me { @if !me.ips.is_empty() {
                div.form-row { span.label { "Addresses" } div.field.static-value.mono { (me.ips.join(", ")) } }
                div.form-row { span.label { "Name" } div.field.static-value.mono { (me.dns_name.trim_end_matches('.')) } }
            } }
            @if !st.auth_url.is_empty() {
                div.alert.alert-info {
                    "Sign-in link: " a href=(st.auth_url) target="_blank" rel="noopener" { (st.auth_url) }
                    ". Open it, sign in to the tailnet, then reload this page."
                }
            }
            @if !st.magicdns.is_empty() && st.magicdns != c.tailscale.magicdns_domain {
                div.alert.alert-info {
                    "The tailnet's MagicDNS domain is " strong.mono { (st.magicdns) } ". "
                    @if c.tailscale.magicdns_domain.is_empty() { "Tailnet names are not resolved for the LANs yet. " } @else { "The settings name " span.mono { (c.tailscale.magicdns_domain) } ". " }
                    (post_text_btn(&format!("{BASE}/domain"), "Use this domain", "Resolve tailnet names for the LANs", "btn-default btn-sm", None))
                }
            }
            @if running {
                @if matches!(st.state.as_str(), "NeedsLogin") {
                    form method="post" action={ (BASE) "/login" } {
                        div.form-row { label for="authkey" { "Auth key" } div.field {
                            input #authkey type="password" name="authkey" autocomplete="off" placeholder="tskey-auth-...";
                            (help("A key from the Tailscale admin console (Settings > Keys). Blank: sign in with a link instead."))
                        } }
                        div.form-actions { button.btn.btn-primary type="submit" { "Sign in" } }
                    }
                } @else {
                    div.form-actions.after-rows {
                        (post_text_btn(&format!("{BASE}/logout"), "Sign out", "Remove the firewall from the tailnet", "btn-danger", Some("Sign the firewall out of the tailnet? Tailnet devices lose access through it until it signs in again.")))
                    }
                }
            }
        }))
    }
}

/// While the tailnet has no rules: a notice with a button that adds the default one.
pub fn default_rule_offer(ctx: &Ctx, c: &Config) -> Markup {
    let may = ctx.user_rec.as_ref().is_some_and(|u| allowed(u, DEFAULT_RULE, true));
    html! {
        @if c.tailscale.enabled && !has_rules(c) {
            div.alert.alert-warning {
                "The tailnet has no rules, so everything from it is blocked. "
                @if may {
                    "The default rule lets every tailnet device reach the firewall, the LANs and, with the exit node on, the internet. "
                    (post_text_btn(DEFAULT_RULE, "Add the default rule", "Allow all traffic from the tailnet", "btn-default btn-sm", None))
                }
            }
        }
    }
}

const DEFAULT_RULE: &str = "/firewall/rules/tailscale/default";

fn has_rules(c: &Config) -> bool {
    c.rules.iter().any(|r| r.interface == TAILSCALE_ID && !r.is_separator())
}

/// Under /firewall/rules, so it needs edit access to Firewall.
pub async fn default_rule(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    const TO: &str = "/firewall/rules/tailscale";
    let r = st
        .mutate(|c| {
            if !c.tailscale.enabled {
                return Err(vec!["Tailscale is off.".into()]);
            }
            if has_rules(c) {
                return Err(vec!["The tailnet has rules already.".into()]);
            }
            c.rules.push(default_tailnet_rule());
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, TO, "success", "Default rule added. Apply the change to use it."),
        Err(e) => back(&st, &s, BASE, "danger", e.join(" ")),
    }
}

fn peers_panel(st: &Status) -> Markup {
    html! {
        (panel_flush("Tailnet Devices", html! {
            table.table {
                thead { tr { th { "Name" } th { "Address" } th { "System" } th { "Connection" } th { "Offers" } } }
                tbody {
                    @if st.peers.is_empty() { (empty_row(5, "No other devices.")) }
                    @for p in st.peers.values() {
                        tr {
                            td { (p.hostname) @if p.online { " " span.badge.badge-ok { "online" } } }
                            td.mono { (p.ips.first().map(String::as_str).unwrap_or("")) }
                            td { (p.os) }
                            td.mono { @if !p.cur_addr.is_empty() { "direct " (p.cur_addr) } @else if !p.relay.is_empty() && p.online { "relay " (p.relay) } }
                            td {
                                @if p.exit_node { span.badge.badge-info { "exit node in use" } " " }
                                @else if p.exit_node_option { "exit node " }
                                @for r in p.routes.iter().flatten().filter(|r| !r.ends_with("/0")) { span.mono { (r) } " " }
                            }
                        }
                    }
                }
            }
        }))
    }
}

fn form(ctx: &Ctx, c: &Config, installed: bool, installing: bool, log: &str, st: &Status, errs: &[String]) -> Markup {
    let t = &c.tailscale;
    let lans: Vec<&Interface> = c.lans().filter(|i| i.net4().is_some()).collect();
    let extra: Vec<&str> = t.advertise_routes.iter().filter(|r| !lans.iter().any(|i| &i.id == *r)).map(String::as_str).collect();
    html! {
        (errors(errs))
        p.lead {
            "Tailscale connects the firewall to a tailnet: a private network of the owner's devices. "
            "Tailnet devices can reach the LANs (subnet router) and use the firewall's internet connection (exit node), "
            "as far as the rules of " a href="/firewall/rules/tailscale" { "Firewall > Rules > Tailscale" } " allow. Without rules, nothing from the tailnet passes."
        }
        (default_rule_offer(ctx, c))
        @if installing || !log.is_empty() {
            (panel_flush(if installing { "Installing Tailscale" } else { "Last Installation" }, html! {
                @if installing { p.panel-note { "The page reloads when the installation is done." } }
                pre.code.log id="update-log" data-update-log=[installing.then_some("/vpn/tailscale/install-log")] { (log) }
            }))
        }
        @if !installed {
            (panel("Installation", html! {
                p { "The tailscale package is not installed. Installing adds Tailscale's package repository (pkgs.tailscale.com) with its signing key, then installs the package with apt: a 40 MB download, 80 MB installed. "
                    "Later updates arrive with the Debian updates (System > Updates)." }
                @if !installing {
                    div.form-actions { (post_text_btn(&format!("{BASE}/install"), "Install Tailscale", "Download and install the tailscale package", "btn-primary", Some("Add Tailscale's package repository and install the tailscale package now?"))) }
                }
            }))
        } @else if t.enabled {
            (status_panel(c, st))
        } @else {
            div.alert.alert-info { "Tailscale is installed and off. Enable it below and apply the change to start it; signing in follows." }
        }
        form method="post" {
            (panel("Settings", html! {
                (check_field("Enable", "enabled", t.enabled, "Run Tailscale", "Applying the change starts or stops tailscaled. The firewall stays signed in to the tailnet while off."))
                (text_field("Name", "hostname", &t.hostname, "The firewall's name in the tailnet. Blank: the host name."))
                div.form-row {
                    span.label { "Subnet router" }
                    div.field {
                        @for i in &lans {
                            label.check { input type="checkbox" name={ "route_" (i.id) } checked[t.advertise_routes.contains(&i.id)]; " " (i.label()) " " span.mono.muted { (i.net4().unwrap_or_default()) } }
                        }
                        input type="text" name="routes" value=(extra.join(", ")) placeholder="Other networks: 10.20.0.0/16, ...";
                        (help("Networks offered to the tailnet. Each needs approval in the Tailscale admin console, and a rule on the Tailscale tab to let traffic in. LAN hosts see the tailnet addresses (100.64.0.0/10) as the source."))
                    }
                }
                (check_field("Exit node", "exit_node", t.exit_node, "Offer the firewall as an exit node", "Tailnet devices may send their internet traffic through the WAN (masqueraded). Needs approval in the admin console, and a rule on the Tailscale tab that allows traffic to the internet."))
                (check_field("Accept routes", "accept_routes", t.accept_routes, "Use subnets other tailnet devices offer", "Off: only tailnet addresses are reached through Tailscale."))
                (check_field("Direct connections", "direct_port", t.direct_port, "Accept peer connections on the WAN, UDP 41641", "Off: connections may pass through Tailscale's relay servers (slower)."))
                (text_field("MagicDNS domain", "magicdns_domain", &t.magicdns_domain, "Names under this domain (for example tail1234.ts.net) are resolved by Tailscale for the LANs. Blank: not resolved."))
            }))
            (save_bar(""))
        }
        @if installed && t.enabled && !st.peers.is_empty() { (peers_panel(st)) }
    }
}

async fn status(st: &S) -> Status {
    parse_status(&st.privileged(&["tailscale", "status"]).await.unwrap_or_default())
}

async fn show(st: &S, s: &Sess, errs: &[String]) -> Response {
    let ctx = st.ctx(s).await;
    let c = st.config().await;
    let ts = status(st).await;
    let installed = ts.state != "NotInstalled";
    let installing = tokio::task::spawn_blocking(|| crate::tailscale::unit_running(&format!("{}.service", crate::tailscale::INSTALL_UNIT))).await.unwrap_or_default();
    let log = if installed && !installing { String::new() } else { st.privileged(&["tailscale", "install-log"]).await.unwrap_or_default() };
    html(page(&ctx, &["VPN", "Tailscale"], form(&ctx, &c, installed, installing, &log, &ts, errs)))
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    show(&st, &s, &[]).await
}

fn parse_routes(c: &Config, f: &F) -> Vec<String> {
    let mut v: Vec<String> = c.lans().filter(|i| fon(f, &format!("route_{}", i.id))).map(|i| i.id.clone()).collect();
    v.extend(fget(f, "routes").split([',', ' ', '\n']).map(str::trim).filter(|x| !x.is_empty()).map(String::from));
    v
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let t = Tailscale {
                enabled: fon(&f, "enabled"),
                hostname: fget(&f, "hostname").trim().to_string(),
                advertise_routes: parse_routes(c, &f),
                exit_node: fon(&f, "exit_node"),
                accept_routes: fon(&f, "accept_routes"),
                direct_port: fon(&f, "direct_port"),
                magicdns_domain: fget(&f, "magicdns_domain").trim().trim_end_matches('.').to_lowercase(),
            };
            let old = std::mem::replace(&mut c.tailscale, t);
            let e = validate_tailscale(c);
            if !e.is_empty() {
                c.tailscale = old;
                return Err(e);
            }
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, BASE, "success", "Tailscale settings saved. Apply the change to use them."),
        Err(e) => show(&st, &s, &e).await,
    }
}

pub async fn install(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["tailscale", "start-install"]).await {
        Ok(_) => back(&st, &s, BASE, "success", "Installing Tailscale in the background."),
        Err(e) => back(&st, &s, BASE, "danger", e.trim().to_string()),
    }
}

/// The installation's log for the live view: {"running": bool, "log": "..."}.
pub async fn install_log(State(st): State<S>) -> Response {
    let log = st.privileged(&["tailscale", "install-log"]).await.unwrap_or_default();
    let running = tokio::task::spawn_blocking(|| crate::tailscale::unit_running(&format!("{}.service", crate::tailscale::INSTALL_UNIT))).await.unwrap_or_default();
    axum::Json(serde_json::json!({ "running": running, "log": log })).into_response()
}

pub async fn login(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let key = fget(&f, "authkey").trim().to_string();
    let r = if key.is_empty() {
        st.privileged(&["tailscale", "login"]).await.map(|_| "Sign-in started. The link appears on this page in a few seconds; reload it.")
    } else {
        st.privileged_input(&["tailscale", "login", "--key-stdin"], Some(&key)).await.map(|_| "Signed in to the tailnet.")
    };
    if r.is_ok() && key.is_empty() {
        // The link takes a moment to arrive from Tailscale's servers.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    match r {
        Ok(msg) => back(&st, &s, BASE, "success", msg),
        Err(e) => back(&st, &s, BASE, "danger", format!("Sign-in failed: {}", e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim())),
    }
}

pub async fn logout(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["tailscale", "logout"]).await {
        Ok(_) => back(&st, &s, BASE, "success", "Signed out of the tailnet."),
        Err(e) => back(&st, &s, BASE, "danger", e.trim().to_string()),
    }
}

/// Take the MagicDNS domain from the status into the settings.
pub async fn use_domain(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ts = status(&st).await;
    if ts.magicdns.is_empty() {
        return back(&st, &s, BASE, "danger", "The tailnet reports no MagicDNS domain.");
    }
    let d = ts.magicdns.trim_end_matches('.').to_lowercase();
    let r = st
        .mutate(|c| {
            c.tailscale.magicdns_domain = d.clone();
            let e = validate_tailscale(c);
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    super::services::after(&st, &s, r, BASE, "MagicDNS domain saved. Apply the change to resolve tailnet names.").await
}
