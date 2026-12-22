//! Status > Generated Config, Apply, and Import pfSense Config.

use super::ui::*;
use super::*;
use crate::confgen;
use crate::pfsense::{ImportOptions, Level, import, nics};
use crate::sysinfo;
use axum::Extension;
use axum::extract::Multipart;
use maud::{Markup, html};

/// Hide credentials (the Dynamic DNS policy) in the preview.
fn mask(content: &str) -> String {
    content
        .lines()
        .map(|l| {
            let t = l.trim_start();
            match ["\"password\":", "\"username\":", "\"secret\":"].iter().find(|k| t.starts_with(**k)) {
                Some(k) if !t.trim_end_matches(',').ends_with("\"\"") => {
                    format!("{}{k} \"••••••••\"{}", &l[..l.len() - t.len()], if t.ends_with(',') { "," } else { "" })
                }
                _ => l.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    #[test]
    fn masks_credentials() {
        let m = super::mask("  \"username\": \"\",\n  \"password\": \"hunter2\",\n  \"secret\": \"https://x/?k=1\"");
        assert_eq!(m, "  \"username\": \"\",\n  \"password\": \"••••••••\",\n  \"secret\": \"••••••••\"");
    }
}

pub async fn generated(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = match confgen::generate(&c) {
        Err(errs) => html! {
            div.alert.alert-danger {
                strong { "The configuration contains errors. No files can be generated until they are corrected:" }
                ul { @for e in &errs { li { (e) } } }
            }
        },
        Ok(files) => html! {
            p.lead {
                "The following system files are generated from the configuration. "
                "Applying the changes writes them to " code { (st.state_dir().join("staged").display()) } " for review."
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
    // Check here for a readable message; the engine generates the files itself, as root, from the saved file.
    if let Err(errs) = confgen::generate(&c) {
        return back(&st, &s, "/status/generated", "danger", format!("Changes not applied. Correct the following errors:\n{}", errs.join("\n")));
    }
    let cfg = st.cfg_path().to_string_lossy().to_string();
    match st.engine(&["apply", "--config", &cfg, "--confirm-secs", &CONFIRM_SECS.to_string()]).await {
        Ok(_) => back(&st, &s, "/status/apply", "success", "Changes applied. Verify that the network works as expected, then keep the changes."),
        Err(out) => back(&st, &s, "/status/apply", "danger", format!("Changes not applied.\n{}", last_lines(&out, 8))),
    }
}

/// Seconds an applied change has to be confirmed before it is rolled back.
const CONFIRM_SECS: u64 = 120;

fn last_lines(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    v[v.len().saturating_sub(n)..].join("\n")
}

pub async fn apply_status(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let log = crate::apply::last_log(st.apply_dir());
    let body = html! {
        @if ctx.pending.is_some() {
            p.lead {
                "The change is active. Check that management access, internet access and LAN services work. "
                "Select Keep changes to make the change permanent. Without confirmation, the previous configuration is restored automatically."
            }
        } @else {
            p.lead { "No change is waiting for confirmation." }
        }
        (panel("Log of the Last Apply", html! {
            @if log.is_empty() { p.muted { "No change has been applied yet." } }
            @else { pre.code { (log) } }
        }))
    };
    html(page(&ctx, &["Status", "Apply"], body))
}

pub async fn apply_confirm(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.engine(&["confirm"]).await {
        Ok(_) => back(&st, &s, "/status/apply", "success", "Changes kept."),
        Err(out) => back(&st, &s, "/status/apply", "danger", format!("Failed to confirm the change.\n{}", last_lines(&out, 4))),
    }
}

pub async fn apply_rollback(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.engine(&["rollback"]).await {
        Ok(_) => back(&st, &s, "/status/apply", "success", "Changes rolled back. The previous configuration is active."),
        Err(out) => back(&st, &s, "/status/apply", "danger", format!("Rollback failed.\n{}", last_lines(&out, 6))),
    }
}

pub async fn import_form(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    if let Some(p) = st.pending_import(&s) {
        return html(page(&ctx, &["Status", "Import pfSense Config", "Review"], report(&p)));
    }
    if let Some(xml) = st.pending_xml(&s) {
        let c = st.config().await;
        let ifs = tokio::task::spawn_blocking(sysinfo::interfaces).await.unwrap_or_default();
        let cards = nics(&xml).unwrap_or_default();
        let devs: Vec<&sysinfo::IfInfo> = ifs.iter().filter(|i| !i.name.contains('.')).collect();
        let body = html! {
            form method="post" action="/status/import/map" {
                (panel("Match the Network Ports", html! {
                    p { "pfSense and Linux use different network port names. Select the port on this system that replaces each pfSense port." }
                    @for (n, card) in cards.iter().enumerate() {
                        // Guess: the port this config already uses for the same interface, else the n-th port.
                        @let guess = card.ids.iter().find_map(|id| c.iface(id).map(|i| if i.is_vlan() { i.vlan_parent.clone() } else { i.device.clone() }))
                            .or_else(|| devs.get(n).map(|d| d.name.clone())).unwrap_or_default();
                        div.form-row {
                            label for={ "nic_" (card.name) } { span.mono { (card.name) } }
                            div.field {
                                select id={ "nic_" (card.name) } name={ "nic_" (card.name) } {
                                    @for d in &devs {
                                        option value=(d.name) selected[d.name == guess] {
                                            (d.name) " (" (d.mac) ")" @if !d.addrs.is_empty() { " " (d.addrs.join(", ")) }
                                        }
                                    }
                                    option value="" selected[guess.is_empty()] { "Not present (assign later)" }
                                }
                                div.help { "Assigned to " (card.used_by.join(", ")) "." }
                            }
                        }
                    }
                }))
                div.form-actions {
                    button.btn.btn-primary type="submit" { "Review import" }
                }
            }
            form.inline method="post" action="/status/import/cancel" { button.btn.btn-default type="submit" { "Cancel" } }
        };
        return html(page(&ctx, &["Status", "Import pfSense Config", "Network Ports"], body));
    }
    let body = html! {
        form method="post" enctype="multipart/form-data" {
            (panel("Import a pfSense Configuration", html! {
                p {
                    "In pfSense, open " strong { "Diagnostics › Backup & Restore" } ", select " strong { "Download configuration as XML" }
                    ", and upload the resulting file. The next steps assign network ports and display an import report. The current configuration is not changed until the import is confirmed."
                }
                div.form-row {
                    label for="file" { "config.xml" }
                    div.field { input #file type="file" name="file" accept=".xml,text/xml" required; }
                }
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Upload" } }
        }
    };
    html(page(&ctx, &["Status", "Import pfSense Config"], body))
}

pub async fn import_upload(State(st): State<S>, Extension(s): Extension<Sess>, mut mp: Multipart) -> Response {
    let mut xml = String::new();
    loop {
        match mp.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or("").to_string();
                let Ok(text) = field.text().await else {
                    return back(&st, &s, "/status/import", "danger", "The uploaded file could not be read.");
                };
                if name == "file" {
                    xml = text;
                }
            }
            Ok(None) => break,
            Err(e) => return back(&st, &s, "/status/import", "danger", format!("Upload failed: {e}")),
        }
    }
    if let Err(e) = nics(&xml) {
        return back(&st, &s, "/status/import", "danger", format!("The file could not be parsed: {e:#}"));
    }
    st.set_pending_xml(&s, Some(xml));
    Redirect::to("/status/import").into_response()
}

pub async fn import_map(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let Some(xml) = st.pending_xml(&s) else { return Redirect::to("/status/import").into_response() };
    let nic_map: Vec<(String, String)> = f
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("nic_").map(|card| (card.to_string(), v.trim().to_string())))
        .filter(|(_, v)| !v.is_empty())
        .collect();
    let mut devs: Vec<&String> = nic_map.iter().map(|(_, d)| d).collect();
    devs.sort();
    if devs.windows(2).any(|w| w[0] == w[1]) {
        return back(&st, &s, "/status/import", "danger", "Each pfSense port must be assigned to a different port on this system.");
    }
    match import(&xml, &ImportOptions { nic_map }) {
        Ok((mut config, notes)) => {
            // Keep how this box is managed and who can log in, unless the import brings users.
            let cur = st.config().await;
            config.management = cur.management.clone();
            if config.users.is_empty() {
                config.users = cur.users.clone();
                config.devices = cur.devices.clone();
            }
            let problems = crate::model::validate(&config);
            st.set_pending_xml(&s, None);
            st.set_pending_import(&s, Some(PendingImport { config, notes, problems }));
            Redirect::to("/status/import").into_response()
        }
        Err(e) => back(&st, &s, "/status/import", "danger", format!("Import failed: {e:#}")),
    }
}

fn report(p: &PendingImport) -> Markup {
    let c = &p.config;
    let count = |l: Level| p.notes.iter().filter(|n| n.level == l).count();
    let summary = [
        ("Interfaces", c.interfaces.len()),
        ("Aliases", c.aliases.len()),
        ("Firewall rules", c.rules.len()),
        ("Port forwards", c.nat.port_forwards.len()),
        ("DHCP mappings", c.dhcp4.iter().map(|d| d.static_maps.len()).sum::<usize>() + c.dhcp6.iter().map(|d| d.static_maps.len()).sum::<usize>()),
        ("DNS overrides", c.dns.host_overrides.len() + c.dns.domain_overrides.len()),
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
                strong { "The following errors must be corrected after import and before changes are applied:" }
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
            form.inline method="post" action="/status/import/confirm" data-confirm="Replace the current configuration with the imported configuration?" {
                button.btn.btn-success type="submit" { "Replace current configuration" }
            }
            form.inline method="post" action="/status/import/cancel" {
                button.btn.btn-default type="submit" { "Cancel" }
            }
        }
        p.help {
            "Replacing modifies only the stored vsfw configuration. Management settings (SSH, web interface port, WAN access) are retained. "
            "The running system is not changed until the changes are applied."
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
        Ok(()) => back(&st, &s, "/", "success", "Configuration imported. Review the settings, then apply the changes."),
        Err(e) => back(&st, &s, "/status/import", "danger", e.join("\n")),
    }
}

pub async fn import_cancel(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    st.set_pending_xml(&s, None);
    st.set_pending_import(&s, None);
    back(&st, &s, "/status/import", "info", "Import cancelled.")
}
