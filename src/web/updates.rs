//! System > Updates: new vsfw releases, pending Debian updates, installing them, and
//! automatic updates.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};

struct Info {
    pkgs: Vec<crate::updates::Pkg>,
    checked: u64,
    reboot: Option<String>,
    running: bool,
    log: String,
    release: crate::updates::ReleaseState,
}

fn info() -> Info {
    Info { pkgs: crate::updates::pending(), checked: crate::updates::last_check(), reboot: crate::updates::reboot_needed(), running: crate::updates::running_now(), log: String::new(), release: crate::updates::read_release_state() }
}

fn form(c: &Config, i: &Info, errs: &[String]) -> Markup {
    let u = &c.updates;
    let sec = i.pkgs.iter().filter(|p| p.security).count();
    html! {
        (errors(errs))
        @if i.running || !i.log.is_empty() {
            @let note = html! {
                p.panel-note {
                    @if i.running { "Updates are being installed. The log below follows the installation; the page reloads when it is done." }
                    @else { "The log of the last installation started here. " a href="/status/logs/updates" { "All update logs" } }
                }
                pre.code.log id="update-log" data-update-log=[i.running.then_some("/system/updates/log")] { (i.log) }
            };
            @if i.running { (panel_flush("Installing Updates", note)) }
            @else { (panel_flush_closable("Last Installation", "/system/updates/log/close", "Close: hide this log until the next installation", note)) }
        }
        @if let Some(why) = &i.reboot {
            div.alert.alert-warning {
                "A restart is needed: " (why) ". "
                (post_text_btn("/system/updates/reboot", "Restart now", "Restart the firewall", "btn-danger btn-sm", Some("Restart the firewall now? The network is down until it is back up (usually under a minute).")))
            }
        }
        (panel("vsfw", html! {
            @let r = &i.release;
            (static_field("Installed", html! { span.mono { (env!("VSFW_VERSION")) } }))
            (static_field("Latest release", html! {
                @match &r.latest {
                    Some(l) => {
                        span.mono { (l.version) }
                        @if !l.published.is_empty() { " (" (l.published.get(..10).unwrap_or(&l.published)) ")" }
                        @if !l.url.is_empty() { " " a href=(l.url) target="_blank" rel="noopener" { "Release notes" } }
                        " "
                        @if r.update().is_some() { span.badge.badge-warn { "update available" } } @else { span.badge.badge-ok { "up to date" } }
                    }
                    None => span.muted { "Not checked yet." }
                }
            }))
            p.panel-note {
                "Releases come from " a href="https://github.com/vargonsoft/vsfw/releases" target="_blank" rel="noopener" { "github.com/vargonsoft/vsfw" } ". "
                @if r.checked > 0 { "Last checked " time data-ts=(r.checked) { (r.checked) } ". " }
                "Checked every hour, and when this page or the dashboard is opened (at most once a minute). "
                "A new release is installed on its own with Update vsfw, or with all updates. Its package is checked against the release's SHA256SUMS, then installed with apt, and the vsfw services restart. "
                "Changes in how a new release generates the system files take effect at the next apply."
            }
            @if !r.error.is_empty() { div.alert.alert-danger { "The last check failed: " (r.error) } }
            @if let Some(l) = r.update().filter(|_| !i.running) {
                p { (post_text_btn("/system/updates/install-vsfw", &format!("Update vsfw to {}", l.version), "Install the new vsfw release only, without Debian's updates", "btn-primary btn-sm",
                    Some(&format!("Update vsfw to {} now? Only vsfw is updated; the vsfw services restart.", l.version)))) }
            }
        }))
        (panel_flush("Pending Debian Updates", html! {
            p.panel-note {
                @if i.checked == 0 { "The package lists have not been downloaded yet." }
                @else { "Package lists from " time data-ts=(i.checked) { (i.checked) } ". " }
                @if !i.pkgs.is_empty() { (i.pkgs.len()) " update(s), " (sec) " of them security updates." }
            }
            table.table {
                thead { tr { th { "Package" } th { "Installed" } th { "New" } th { "From" } } }
                tbody {
                    @if i.pkgs.is_empty() { (empty_row(4, "The system is up to date.")) }
                    @for p in &i.pkgs {
                        tr {
                            td { (p.name) @if p.name == "vsfw" { " " span.badge.badge-info { "vsfw" } } }
                            td.mono { (p.old) } td.mono { (p.new) }
                            td { (p.suite) @if p.security { " " span.badge.badge-warn { "security" } } }
                        }
                    }
                }
            }
        }))
        div.form-actions {
            (post_text_btn("/system/updates/check", "Check now", "Download the package lists again and look for a new vsfw release", "btn-default", None))
            @if (!i.pkgs.is_empty() || i.release.update().is_some()) && !i.running {
                (post_text_btn("/system/updates/install", "Install all now", "Install every pending update, and a newer vsfw release", "btn-primary", Some("Install all pending updates now? Services restart as their packages are updated.")))
            }
        }
        form method="post" {
            (panel("Automatic Updates", html! {
                (select_field("Install", "auto", &u.auto, &[("off", "Off: only when started here"), ("security", "Security updates daily"), ("all", "All updates daily, new vsfw releases included")],
                    "Updates are not installed while a configuration change waits for confirmation."))
                (text_field("Time", "time", &u.time, "Local time, HH:MM; the start varies by up to 10 minutes. Missed runs (firewall off) run at the next start."))
                (check_field("Restart", "reboot", u.reboot, "Restart afterwards when a new kernel needs it", "Otherwise the restart is shown here and waits for you."))
            }))
            (save_bar(""))
        }
    }
}

/// The closed "Last Installation" log is remembered by a digest of its text, so a new
/// installation (a different log) shows again.
pub(super) fn log_digest(log: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, log.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn closed_file(st: &S) -> std::path::PathBuf {
    st.state_dir().join("updates-log-closed")
}

async fn show(st: &S, s: &Sess, errs: &[String]) -> Response {
    let ctx = st.ctx(s).await;
    let c = st.config().await;
    let errs = errs.to_vec();
    let log = st.privileged(&["updates", "log"]).await.unwrap_or_default();
    let closed = std::fs::read_to_string(closed_file(st)).unwrap_or_default();
    let body = tokio::task::spawn_blocking(move || {
        let mut i = Info { log, ..info() };
        if !i.running && !i.log.is_empty() && closed.trim() == log_digest(&i.log) {
            i.log.clear();
        }
        form(&c, &i, &errs)
    })
    .await
    .unwrap_or_default();
    html(page(&ctx, &["System", "Updates"], body))
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    check_release_now(&st).await;
    show(&st, &s, &[]).await
}

/// Check for a new release now, for a page about to show the answer (the dashboard,
/// System > Updates), unless the last check is more recent than RELEASE_CHECK_COOLDOWN
/// or one has started that recently. Waits a few seconds at most (GitHub slow or out of
/// reach: a failed check is recorded too, so the next pages do not wait).
pub async fn check_release_now(st: &S) {
    if start_release_check(crate::updates::RELEASE_CHECK_COOLDOWN) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(8), st.privileged(&["updates", "check-release"])).await;
    }
}

/// The automatic check: every RELEASE_CHECK_EVERY, in the background (web interface start).
pub fn release_check_loop(st: S) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            tick.tick().await;
            if start_release_check(crate::updates::RELEASE_CHECK_EVERY) {
                let _ = st.privileged(&["updates", "check-release"]).await;
            }
        }
    });
}

/// Whether a check is due (the last one at least `every` seconds old) and not started
/// within the cooldown; if so, marks one as started.
fn start_release_check(every: u64) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static STARTED: AtomicU64 = AtomicU64::new(0);
    let now = crate::apply::now();
    let last = STARTED.load(Ordering::Relaxed);
    crate::updates::read_release_state().due(now, every)
        && now.saturating_sub(last) >= crate::updates::RELEASE_CHECK_COOLDOWN
        && STARTED.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let u = Updates { auto: fget(&f, "auto"), time: fget(&f, "time"), reboot: fon(&f, "reboot") };
    let r = st
        .mutate(|c| {
            let e = validate_updates(&u);
            if !e.is_empty() {
                return Err(e);
            }
            c.updates = u.clone();
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/updates", "success", "Saved. Apply the change to set the timer."),
        Err(e) => show(&st, &s, &e).await,
    }
}

/// The running installation's log for the live view: {"running": bool, "log": "..."}.
pub async fn log(State(st): State<S>) -> Response {
    let log = st.privileged(&["updates", "log"]).await.unwrap_or_default();
    let running = tokio::task::spawn_blocking(crate::updates::running_now).await.unwrap_or_default();
    axum::Json(serde_json::json!({ "running": running, "log": log })).into_response()
}

/// Close the "Last Installation" log until the next installation.
pub async fn close_log(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let log = st.privileged(&["updates", "log"]).await.unwrap_or_default();
    if let Err(e) = std::fs::write(closed_file(&st), log_digest(&log)) {
        return back(&st, &s, "/system/updates", "danger", format!("Closing the log failed: {e}"));
    }
    Redirect::to("/system/updates").into_response()
}

pub async fn check(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["updates", "check"]).await {
        Ok(_) => back(&st, &s, "/system/updates", "success", "Package lists downloaded; releases checked."),
        Err(e) => back(&st, &s, "/system/updates", "danger", format!("Checking failed: {}", e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(""))),
    }
}

pub async fn install_vsfw(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["updates", "start-vsfw"]).await {
        Ok(_) => back(&st, &s, "/system/updates", "success", "Updating vsfw in the background."),
        Err(e) => back(&st, &s, "/system/updates", "danger", e.trim().to_string()),
    }
}

pub async fn install(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["updates", "start"]).await {
        Ok(_) => back(&st, &s, "/system/updates", "success", "Installing updates in the background."),
        Err(e) => back(&st, &s, "/system/updates", "danger", e.trim().to_string()),
    }
}

pub async fn reboot(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["updates", "reboot"]).await {
        Ok(_) => html(restart_page()),
        Err(e) => back(&st, &s, "/system/updates", "danger", e.trim().to_string()),
    }
}
