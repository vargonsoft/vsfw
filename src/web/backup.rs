//! System > Backup & History: download and restore config.toml, and every
//! earlier version with a diff and a restore button.

use super::ui::*;
use super::*;
use crate::history::{self, Op};
use crate::model::*;
use axum::Extension;
use axum::extract::{Multipart, Path, Query};
use maud::{Markup, html};

const HERE: &str = "/system/backup";

/// `<time>` shown in the browser's time zone (app.js); UTC without scripts.
pub(crate) fn when(t: u64) -> Markup {
    let (days, secs) = ((t / 86400) as i64, t % 86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let iso = format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", secs / 3600, secs % 3600 / 60, secs % 60);
    html! { time data-ts=(t) { (iso) } }
}

fn file_name(c: &Config, id: &str) -> String {
    let host = if c.system.hostname.is_empty() { "vsfw" } else { &c.system.hostname };
    format!("{host}-config-{id}.toml")
}

fn download(name: String, text: String) -> Response {
    (
        [
            (axum::http::header::CONTENT_TYPE, "application/toml; charset=utf-8".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        text,
    )
        .into_response()
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let full = tokio::task::spawn_blocking(move || super::fullbackup::panels(&c)).await.unwrap_or_default();
    let body = html! {
        (super::fullbackup::backup_tabs(HERE))
        (full)
        (panel("Configuration File Only", html! {
            p { "The configuration alone, as a text file (TOML), without the firewall's state. It contains password hashes and Dynamic DNS passwords unencrypted; store it securely. "
                "To bring in a pfSense configuration, use " a href="/status/import" { "Import pfSense Config" } "." }
            div.form-actions { a.btn.btn-default href={ (HERE) "/download" } { "Download configuration" } }
        }))
        form method="post" action={ (HERE) "/restore" } enctype="multipart/form-data" data-confirm="Replace the current configuration with the uploaded file?" {
            (panel("Restore a Configuration File", html! {
                p { "Upload a configuration file downloaded from vsfw. It replaces the current configuration; select " strong { "Apply" } " afterwards to activate it." }
                div.form-row {
                    label for="file" { "Configuration file" }
                    div.field { input #file type="file" name="file" accept=".toml,text/plain" required; }
                }
                div.form-actions { button.btn.btn-default type="submit" { "Restore" } }
            }))
        }
    };
    html(page(&ctx, &["System", "Backup & History"], body))
}

pub async fn history_view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let current = st.config().await.to_toml().unwrap_or_default();
    let dir = st.state_dir().to_path_buf();
    let (list, current_id) = tokio::task::spawn_blocking(move || {
        let l = history::list(&dir);
        let cur = l.iter().find(|e| history::read(&dir, &e.id).as_deref() == Some(current.as_str())).map(|e| e.id.clone());
        (l, cur)
    })
    .await
    .unwrap_or_default();
    let body = html! {
        (super::fullbackup::backup_tabs("/system/backup/history"))
        (panel_flush("History", html! {
            p.panel-note { "A version is saved after every change, " (history::KEEP) " versions are kept. Restoring a version makes it the current configuration; earlier versions stay in the list." }
            div.table-wrap { table.table {
                thead { tr { th { "Saved" } th { "User" } th { "Change" } th.actions { "Actions" } } }
                tbody {
                    @if list.is_empty() { (empty_row(4, "No versions saved yet.")) }
                    @for e in &list {
                        tr {
                            td { (when(e.time)) @if current_id.as_deref() == Some(e.id.as_str()) { " " span.badge.badge-info { "Current" } } }
                            td { @if e.user.is_empty() { span.muted { "system" } } @else { (e.user) } }
                            td.mono.small { (e.change) }
                            td.actions {
                                a.btn.btn-default.btn-sm href={ (HERE) "/history/" (e.id) } { "Changes" }
                                " "
                                a.btn.btn-default.btn-sm href={ (HERE) "/history/" (e.id) "/download" } { "Download" }
                                @if current_id.as_deref() != Some(e.id.as_str()) {
                                    " "
                                    (restore_btn(&e.id, "Restore", "btn-default btn-sm"))
                                }
                            }
                        }
                    }
                }
            } }
        }))
    };
    html(page(&ctx, &["System", "Backup & History", "History"], body))
}

pub async fn download_current(State(st): State<S>) -> Response {
    let c = st.config().await;
    let stamp = crate::apply::now().to_string();
    download(file_name(&c, &stamp), c.to_toml().unwrap_or_default())
}

pub async fn download_version(State(st): State<S>, Path(id): Path<String>) -> Response {
    let c = st.config().await;
    match history::read(st.state_dir(), &id) {
        Some(t) => download(file_name(&c, &id), t),
        None => not_found(),
    }
}

/// Replace the configuration with `text` after checking it.
async fn restore(st: &S, s: &Sess, text: &str, what: &str) -> Response {
    let next = match Config::parse(text) {
        Ok(c) => c,
        Err(e) => return back(st, s, HERE, "danger", format!("Not restored: {e:#}")),
    };
    if next.users.is_empty() {
        return back(st, s, HERE, "danger", "Not restored: the configuration has no users, so no one could sign in.");
    }
    let errs = validate(&next);
    if !errs.is_empty() {
        return back(st, s, HERE, "danger", format!("Not restored. The configuration has errors:\n{}", errs.join("\n")));
    }
    match st.mutate(|c| {
        *c = next;
        Ok(())
    })
    .await
    {
        Ok(()) => back(st, s, HERE, "success", format!("{what} restored. Select Apply to activate it.")),
        Err(e) => back(st, s, HERE, "danger", e.join("\n")),
    }
}

pub async fn restore_upload(State(st): State<S>, Extension(s): Extension<Sess>, mut mp: Multipart) -> Response {
    let mut text = String::new();
    while let Ok(Some(f)) = mp.next_field().await {
        if f.name() == Some("file") {
            match f.text().await {
                Ok(t) => text = t,
                Err(_) => return back(&st, &s, HERE, "danger", "The uploaded file could not be read."),
            }
        }
    }
    restore(&st, &s, &text, "Configuration").await
}

pub async fn restore_version(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>) -> Response {
    match history::read(st.state_dir(), &id) {
        Some(t) => restore(&st, &s, &t, "Version").await,
        None => not_found(),
    }
}

fn restore_btn(id: &str, label: &str, class: &str) -> Markup {
    html! {
        form.inline method="post" action={ (HERE) "/history/" (id) "/restore" } data-confirm="Make this version the current configuration?" {
            button type="submit" class={ "btn " (class) } { (label) }
        }
    }
}

fn plain(text: &str) -> Markup {
    html! { pre.diff { @for l in text.lines() { span.ctx { (history::mask(l)) "\n" } } } }
}

pub(crate) fn diff_table(old: &str, new: &str) -> Markup {
    let d = history::diff(old, new);
    // Changed lines with 3 lines of context around them.
    let near: Vec<bool> = (0..d.len()).map(|i| d[i.saturating_sub(3)..(i + 4).min(d.len())].iter().any(|e| e.0 != Op::Same)).collect();
    let changed = d.iter().any(|e| e.0 != Op::Same);
    html! {
        @if !changed {
            p.empty { "No differences." }
        } @else {
            pre.diff {
                @for (i, (op, line)) in d.iter().enumerate() {
                    @if near[i] {
                        @match op {
                            Op::Same => span.ctx { "  " (history::mask(line)) "\n" },
                            Op::Del => span.del { "- " (history::mask(line)) "\n" },
                            Op::Add => span.add { "+ " (history::mask(line)) "\n" },
                        }
                    } @else if i == 0 || near[i - 1] {
                        span.gap { "⋯\n" }
                    }
                }
            }
        }
    }
}

pub async fn version(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Query(q): Query<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let dir = st.state_dir();
    let Some(text) = history::read(dir, &id) else { return not_found() };
    let entry = history::list(dir).into_iter().find(|e| e.id == id);
    let with_current = q.get("with").map(String::as_str) == Some("current");
    let (title, old, new) = if with_current {
        ("This version → current configuration".to_string(), text.clone(), st.config().await.to_toml().unwrap_or_default())
    } else {
        match history::previous(dir, &id) {
            Some(p) => ("Previous version → this version".to_string(), history::read(dir, &p.id).unwrap_or_default(), text.clone()),
            None => ("First saved version (no earlier version to compare with)".to_string(), String::new(), text.clone()),
        }
    };
    let link = format!("{HERE}/history/{id}");
    let cur_link = format!("{link}?with=current");
    let body = html! {
        @if let Some(e) = &entry {
            p.lead { "Saved " (when(e.time)) @if !e.user.is_empty() { " by " strong { (e.user) } } ". Change: " code { (e.change) } }
        }
        (tabs(&[("Changes in this version", link.as_str()), ("Compared with current", cur_link.as_str())], if with_current { &cur_link } else { &link }))
        (panel(&title, html! {
            @if old.is_empty() && !with_current { (plain(&new)) } @else { (diff_table(&old, &new)) }
            p.help { "Passwords, password hashes and keys are hidden." }
        }))
        div.form-actions {
            a.btn.btn-default href={ (HERE) "/history" } { "Back" }
            " "
            (restore_btn(&id, "Restore this version", "btn-primary"))
        }
    };
    html(page(&ctx, &["System", "Backup & History", "Version"], body))
}
