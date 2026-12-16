//! System > Packages: optional Debian packages from a fixed list (crate::packages).

use super::ui::*;
use super::*;
use axum::Extension;
use maud::{Markup, html};

const BASE: &str = "/system/packages";

struct Info {
    installed: HashMap<String, String>,
    services: HashMap<&'static str, String>,
    virt: String,
    wifi: bool,
    running: bool,
    log: String,
    needs: Vec<crate::firmware::Need>,
}

fn info(log: String) -> Info {
    let installed = crate::packages::installed();
    let services = crate::packages::CATALOG
        .iter()
        .filter(|p| installed.contains_key(p.name))
        .filter_map(|p| p.service.map(|u| (p.name, crate::packages::service_state(u))))
        .collect();
    let needs = crate::firmware::scan();
    let wifi = !needs.is_empty() || crate::packages::has_wifi();
    Info { installed, services, virt: crate::packages::virt(), wifi, running: crate::packages::running(), log, needs }
}

fn action_btn(path: &str, name: &str, label: &str, class: &str, confirm: String, disabled: bool) -> Markup {
    html! {
        form.inline method="post" action=(format!("{BASE}/{path}")) data-confirm=(confirm) {
            input type="hidden" name="name" value=(name);
            button type="submit" class={ "btn btn-sm " (class) } disabled[disabled] { (label) }
        }
    }
}

fn form(i: &Info) -> Markup {
    html! {
        @if i.running || !i.log.is_empty() {
            @let body = html! {
                @if i.running { p.panel-note { "The page reloads when it is done." } }
                pre.code.log id="update-log" data-update-log=[i.running.then_some("/system/packages/log")] { (i.log) }
            };
            @if i.running { (panel_flush("Changing Packages", body)) }
            @else { (panel_flush_closable("Last Change", "/system/packages/log/close", "Close: hide this log until the next change", body)) }
        }
        (panel_flush("Optional Packages", html! {
            p.panel-note {
                "Debian packages that can be added to the firewall. They are installed with apt from Debian's repositories and kept up to date with the other updates (System > Updates). "
                "Only these packages are offered: others could interfere with the network configuration vsfw generates. "
                "This machine: " span.mono { (if i.virt.is_empty() { "unknown" } else if i.virt == "none" { "physical hardware" } else { &i.virt }) } "."
            }
            table.table.align-top {
                thead { tr { th { "Package" } th { "What it is and provides" } th { "State" } th {} } }
                tbody {
                    @for p in crate::packages::CATALOG {
                        @let ver = i.installed.get(p.name);
                        @let users: Vec<&crate::firmware::Need> = i.needs.iter().filter(|n| n.package == p.name).collect();
                        @if p.firmware == crate::packages::Firmware::No || ver.is_some() || !users.is_empty() {
                        tr {
                            td.nowrap {
                                strong { (p.title) } br; span.mono.muted { (p.name) }
                                @if ver.is_none() && (p.virt.contains(&i.virt.as_str()) || (i.wifi && p.virt.contains(&"wifi")) || users.iter().any(|n| n.missing)) { br; span.badge.badge-info { "suggested here" } }
                            }
                            td {
                                (p.what) br; span.muted { (p.provides) }
                                @for n in &users {
                                    br; span.small { "For " (n.bus.to_uppercase()) " " span.mono { (n.id) } " (" span.mono { (n.ids) } ", driver " span.mono { (n.module) } ")" }
                                    @if n.missing { " " span.badge.badge-warn { "firmware missing" } }
                                }
                            }
                            td.nowrap {
                                @match ver {
                                    Some(v) => {
                                        span.badge.badge-ok { "installed" } br; span.mono.muted { (v) }
                                        @if let Some(st) = i.services.get(p.name) {
                                            br; "Service: "
                                            @if st == "active" { span.badge.badge-ok { "running" } } @else { span.badge.badge-warn { (st) } }
                                        }
                                    }
                                    None => span.muted { "not installed" }
                                }
                            }
                            td.nowrap {
                                @if ver.is_some() {
                                    (action_btn("remove", p.name, "Remove", "btn-default", format!("Remove {}?", p.name), i.running))
                                } @else {
                                    (action_btn("install", p.name, "Install", "btn-primary", format!("Install {} from Debian's repositories?", p.name), i.running))
                                }
                            }
                        }
                        }
                    }
                }
            }
        }))
    }
}

fn closed_file(st: &S) -> std::path::PathBuf {
    st.state_dir().join("packages-log-closed")
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let log = st.privileged(&["packages", "log"]).await.unwrap_or_default();
    let closed = std::fs::read_to_string(closed_file(&st)).unwrap_or_default();
    let body = tokio::task::spawn_blocking(move || {
        let mut i = info(log);
        // A closed log stays hidden until the next change (a different log).
        if !i.running && !i.log.is_empty() && closed.trim() == super::updates::log_digest(&i.log) {
            i.log.clear();
        }
        form(&i)
    })
    .await
    .unwrap_or_default();
    html(page(&ctx, &["System", "Packages"], body))
}

async fn start(st: &S, s: &Sess, f: &F, action: &str) -> Response {
    let name = fget(f, "name").trim().to_string();
    if crate::packages::find(&name).is_none() {
        return back(st, s, BASE, "danger", "Not one of the optional packages.");
    }
    match st.privileged(&["packages", &format!("start-{action}"), &name]).await {
        Ok(_) => back(st, s, BASE, "success", format!("{} {name} in the background.", if action == "install" { "Installing" } else { "Removing" })),
        Err(e) => back(st, s, BASE, "danger", e.trim().to_string()),
    }
}

pub async fn install(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    start(&st, &s, &f, "install").await
}

pub async fn remove(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    start(&st, &s, &f, "remove").await
}

/// The change's log for the live view: {"running": bool, "log": "..."}.
pub async fn log(State(st): State<S>) -> Response {
    let log = st.privileged(&["packages", "log"]).await.unwrap_or_default();
    let running = tokio::task::spawn_blocking(crate::packages::running).await.unwrap_or_default();
    axum::Json(serde_json::json!({ "running": running, "log": log })).into_response()
}

pub async fn close_log(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let log = st.privileged(&["packages", "log"]).await.unwrap_or_default();
    if let Err(e) = std::fs::write(closed_file(&st), super::updates::log_digest(&log)) {
        return back(&st, &s, BASE, "danger", format!("Closing the log failed: {e}"));
    }
    Redirect::to(BASE).into_response()
}
