//! Status > Generated Config, Apply, and Import pfSense Config.

use super::ui::*;
use super::*;
use crate::confgen;
use crate::pfsense::{ImportOptions, Level, import};
use crate::sysinfo;
use axum::Extension;
use axum::extract::Multipart;
use maud::{Markup, html};

/// Hide secrets (ddclient passwords) in the preview.
fn mask(content: &str) -> String {
    content
        .lines()
        .map(|l| if l.trim_start().starts_with("password=") { "password='••••••••'".to_string() } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn generated(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = match confgen::generate(&c) {
        Err(errs) => html! {
            div.alert.alert-danger {
                strong { "The configuration has problems, so no files can be generated:" }
                ul { @for e in &errs { li { (e) } } }
            }
        },
        Ok(files) => html! {
            p.lead {
                "These are the system files your configuration produces. "
                "Applying writes them to " code { (st.state_dir().join("staged").display()) } " for review."
            }
            nav.file-index {
                @for (i, f) in files.iter().enumerate() {
                    a href={ "#f" (i) } { (f.path.rsplit('/').next().unwrap_or(&f.path)) }
                }
            }
            @for (i, f) in files.iter().enumerate() {
                section.panel id={ "f" (i) } {
                    div.panel-heading {
                        h2.mono { (f.path) }
                        span.muted { (f.purpose) }
                    }
                    pre.code { (if f.secret { mask(&f.content) } else { f.content.clone() }) }
                }
            }
        },
    };
    html(page(&ctx, &["Status", "Generated Config"], body))
}

pub async fn apply(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let c = st.config().await;
    let files = match confgen::generate(&c) {
        Ok(f) => f,
        Err(errs) => return back(&st, &s, "/status/generated", "danger", format!("Not applied. Fix these first:\n{}", errs.join("\n"))),
    };
    let staged = st.state_dir().join("staged");
    let _ = std::fs::remove_dir_all(&staged);
    for f in &files {
        let dest = staged.join(f.path.trim_start_matches('/'));
        if let Err(e) = crate::write_file(&dest, &f.content, f.mode) {
            return back(&st, &s, "/status/generated", "danger", format!("Couldn't write {}: {e:#}", dest.display()));
        }
    }
    if let Err(e) = st.mark_applied(&c) {
        return back(&st, &s, "/status/generated", "danger", format!("Couldn't record the applied state: {e:#}"));
    }
    back(
        &st,
        &s,
        "/status/generated",
        "success",
        format!(
            "{} files written to {}.\nThey aren't live yet: loading them into the running system is the next step to build.",
            files.len(),
            staged.display()
        ),
    )
}

fn iface_select(name: &str, label: &str, current: &str, ifs: &[sysinfo::IfInfo]) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field {
                select id=(name) name=(name) {
                    @for i in ifs {
                        option value=(i.name) selected[i.name == current] {
                            (i.name) " (" (i.mac) ")"
                            @if !i.addrs.is_empty() { " " (i.addrs.join(", ")) }
                        }
                    }
                }
            }
        }
    }
}

pub async fn import_form(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    if let Some(p) = st.pending_import(&s) {
        return html(page(&ctx, &["Status", "Import pfSense Config", "Review"], report(&p)));
    }
    let c = st.config().await;
    let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
    let body = html! {
        form method="post" enctype="multipart/form-data" {
            (panel("Import a pfSense Configuration", html! {
                p {
                    "In pfSense, go to " strong { "Diagnostics › Backup & Restore" } ", choose " strong { "Download configuration as XML" }
                    ", and upload the file here. You'll see a report of what carries over before anything changes."
                }
                div.form-row {
                    label for="file" { "config.xml" }
                    div.field { input #file type="file" name="file" accept=".xml,text/xml" required; }
                }
                (iface_select("wan", "Use as WAN", &c.interfaces.wan.ifname, &ifs))
                (iface_select("lan", "Use as LAN", &c.interfaces.lan.ifname, &ifs))
                div.form-row { span.label {} div.field { div.help {
                    "Interface names differ between pfSense and Linux, so choose which network ports to use."
                } } }
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Upload and review" } }
        }
    };
    html(page(&ctx, &["Status", "Import pfSense Config"], body))
}

pub async fn import_upload(State(st): State<S>, Extension(s): Extension<Sess>, mut mp: Multipart) -> Response {
    let (mut xml, mut wan, mut lan) = (String::new(), None, None);
    loop {
        match mp.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or("").to_string();
                let Ok(text) = field.text().await else {
                    return back(&st, &s, "/status/import", "danger", "The upload couldn't be read.");
                };
                match name.as_str() {
                    "file" => xml = text,
                    "wan" => wan = Some(text),
                    "lan" => lan = Some(text),
                    _ => {}
                }
            }
            Ok(None) => break,
            Err(e) => return back(&st, &s, "/status/import", "danger", format!("Upload failed: {e}")),
        }
    }
    if wan.is_some() && wan == lan {
        return back(&st, &s, "/status/import", "danger", "WAN and LAN must be different network ports.");
    }
    match import(&xml, &ImportOptions { wan_ifname: wan, lan_ifname: lan }) {
        Ok((mut config, notes)) => {
            // Keep how this box is managed and who can log in, unless the import brings users.
            let cur = st.config().await;
            config.management = cur.management.clone();
            if config.users.is_empty() {
                config.users = cur.users.clone();
            }
            let problems = crate::model::validate(&config);
            st.set_pending_import(&s, Some(PendingImport { config, notes, problems }));
            Redirect::to("/status/import").into_response()
        }
        Err(e) => back(&st, &s, "/status/import", "danger", format!("Couldn't import: {e:#}")),
    }
}

fn report(p: &PendingImport) -> Markup {
    let c = &p.config;
    let count = |l: Level| p.notes.iter().filter(|n| n.level == l).count();
    let summary = [
        ("Firewall rules", c.firewall.rules.len()),
        ("Port forwards", c.nat.port_forwards.len()),
        ("DHCP mappings", c.dhcp4.static_maps.len() + c.dhcp6.static_maps.len()),
        ("DNS overrides", c.dns.host_overrides.len()),
        ("Dynamic DNS", c.ddns.len()),
        ("Users", c.users.len()),
    ];
    html! {
        div.stat-row {
            @for (label, n) in summary {
                div.stat { div.stat-num { (n) } div.stat-label { (label) } }
            }
        }
        @if !p.problems.is_empty() {
            div.alert.alert-danger {
                strong { "Fix these after importing, before you apply:" }
                ul { @for e in &p.problems { li { (e) } } }
            }
        }
        (panel_flush(&format!("Import report: {} notes, {} need attention, {} not imported", count(Level::Info), count(Level::Warn), count(Level::Skip)), html! {
            table.table.report {
                tbody {
                    @for lvl in [Level::Warn, Level::Skip, Level::Info] {
                        @for n in p.notes.iter().filter(|n| n.level == lvl) {
                            tr {
                                td.w-badge {
                                    @match n.level {
                                        Level::Info => span.badge.badge-info { "imported" },
                                        Level::Warn => span.badge.badge-warn { "check" },
                                        Level::Skip => span.badge.badge-muted { "skipped" },
                                    }
                                }
                                td.area { (n.area) }
                                td { (n.msg) }
                            }
                        }
                    }
                }
            }
        }))
        div.form-actions {
            form.inline method="post" action="/status/import/confirm" data-confirm="Replace the current configuration with the imported one?" {
                button.btn.btn-success type="submit" { "Replace current configuration" }
            }
            form.inline method="post" action="/status/import/cancel" {
                button.btn.btn-default type="submit" { "Cancel" }
            }
        }
        p.help {
            "Replacing changes only vsfw's saved configuration. Your management settings (SSH, web UI port, WAN access) are kept. "
            "Nothing reaches the running system until you apply."
        }
    }
}

pub async fn import_confirm(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let Some(p) = st.pending_import(&s) else {
        return Redirect::to("/status/import").into_response();
    };
    let new = p.config.clone();
    let r = st
        .mutate(move |c| {
            *c = new;
            Ok(())
        })
        .await;
    st.set_pending_import(&s, None);
    match r {
        Ok(()) => back(&st, &s, "/", "success", "Imported. Review the pages, then apply."),
        Err(e) => back(&st, &s, "/status/import", "danger", e.join("\n")),
    }
}

pub async fn import_cancel(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    st.set_pending_import(&s, None);
    back(&st, &s, "/status/import", "info", "Import cancelled.")
}
