//! System > Backup & History: full backups, automatic backups and their destinations.

use super::ui::*;
use super::*;
use crate::backup as bk;
use crate::model::*;
use axum::Extension;
use axum::extract::{Multipart, Path};
use maud::{Markup, html};

pub const HERE: &str = "/system/backup";
const DESTS: &str = "/system/backup/destinations";

pub fn backup_tabs(active: &str) -> Markup {
    tabs(&[("Backup", HERE), ("Destinations", DESTS), ("History", "/system/backup/history")], active)
}

fn size(n: u64) -> String {
    if n >= 1 << 20 { format!("{:.1} MB", n as f64 / 1048576.0) } else { format!("{:.0} KB", (n as f64 / 1024.0).ceil()) }
}

fn kind_label(k: &str) -> &'static str {
    BACKUP_KINDS.iter().find(|(id, _)| *id == k).map(|(_, l)| *l).unwrap_or("?")
}

fn target(d: &BackupDest) -> String {
    let port = if d.port == 0 { String::new() } else { format!(":{}", d.port) };
    match d.kind.as_str() {
        "sftp" => format!("{}@{}{port}:{}", d.username, d.host, if d.path.is_empty() { "~" } else { &d.path }),
        "smb" => format!("\\\\{}\\{}{}", d.host, d.share, if d.path.is_empty() { String::new() } else { format!("\\{}", d.path.replace('/', "\\")) }),
        "webdav" => d.url.clone(),
        "s3" => format!("{}/{}/{}", d.endpoint.trim_end_matches('/'), d.bucket, d.path.trim_matches('/')),
        "email" => if d.to.is_empty() { "Notification recipients".into() } else { d.to.join(", ") },
        _ => String::new(),
    }
}

/// The full-backup part of the Backup tab.
pub fn panels(c: &Config) -> Markup {
    let b = &c.backup;
    let status = bk::status();
    let local = bk::local();
    let has_pass = !b.passphrase.is_empty();
    html! {
        (panel("Full Backup", html! {
            p { "A full backup holds the configuration and its history, the web interface certificate, the SSH host keys, the DHCP leases, the Dynamic DNS and UPnP state, and the Tailscale identity. "
                "It is encrypted with the backup passphrase: without the passphrase it cannot be restored, so keep a copy of it away from the firewall." }
            @if !has_pass {
                div.alert.alert-warning { "No backup passphrase is set. Set one under " strong { "Settings" } " below to make full backups." }
            } @else {
                div.form-actions {
                    (post_text_btn(&format!("{HERE}/now"), "Back up now", "Make a backup and copy it to the enabled destinations", "btn-primary", None))
                }
            }
        }))
        @if status.time > 0 {
            (panel_flush("Last Backup", html! {
                p.panel-note {
                    (super::backup::when(status.time)) ": "
                    @if status.error.is_empty() { span.mono { (status.file) } } @else { span.text-danger { "failed: " (status.error) } }
                }
                @if !status.copies.is_empty() {
                    table.table {
                        thead { tr { th { "Destination" } th { "Result" } } }
                        tbody {
                            @for (name, err) in &status.copies {
                                tr { td { (name) } td { @if err.is_empty() { span.badge.badge-ok { "copied" } } @else { span.badge.badge-warn { "failed" } " " (err) } } }
                            }
                        }
                    }
                }
            }))
        }
        (panel_flush("Backups on the Firewall", html! {
            p.panel-note { "Kept in /var/lib/vsfw/backups, the newest " (b.keep) ". Restoring puts the configuration and the state files back; the configuration then waits to be applied." }
            table.table {
                thead { tr { th { "File" } th { "Made" } th { "Size" } th.actions { "Actions" } } }
                tbody {
                    @if local.is_empty() { (empty_row(4, "No backups yet.")) }
                    @for (name, len, t) in &local {
                        tr {
                            td.mono.small { (name) }
                            td { (super::backup::when(*t)) }
                            td { (size(*len)) }
                            td.actions {
                                a.btn.btn-default.btn-sm href={ (HERE) "/file/" (name) } { "Download" }
                                " "
                                a.btn.btn-default.btn-sm href={ (HERE) "/file/" (name) "/restore" } { "Restore" }
                            }
                        }
                    }
                }
            }
        }))
        form method="post" action={ (HERE) "/restore-file" } enctype="multipart/form-data" data-confirm="Restore the uploaded backup? It replaces the configuration and the firewall's state files." {
            (panel("Restore from a File", html! {
                p { "A full backup (.vsfwbak) from this or another vsfw firewall, for example after a reinstall. The console menu can also restore one from a USB stick or a web address." }
                div.form-row { label for="bkfile" { "Backup file" } div.field { input #bkfile type="file" name="file" accept=".vsfwbak" required; } }
                div.form-row { label for="bkpass" { "Passphrase" } div.field {
                    input #bkpass type="password" name="passphrase" autocomplete="off";
                    (help("The passphrase the backup was made with. Blank: this firewall's backup passphrase."))
                } }
                div.form-actions { button.btn.btn-default type="submit" { "Restore" } }
            }))
        }
        form method="post" action={ (HERE) "/settings" } {
            (panel("Settings", html! {
                div.form-row { label for="passphrase" { "Passphrase" } div.field {
                    input #passphrase type="password" name="passphrase" autocomplete="new-password" placeholder=(if has_pass { "(unchanged)" } else { "" });
                    (help("Encrypts every full backup; at least 10 characters. Leave blank to keep the current one. Backups made before a change keep the passphrase they were made with."))
                } }
                (select_field("Automatic backups", "schedule", &b.schedule, &[("off", "Off"), ("daily", "Daily"), ("weekly", "Weekly")], "Each backup is copied to the enabled destinations (Destinations tab). Failures are reported by System > Notifications (event Backups)."))
                (text_field("Time", "time", &b.time, "Local time, HH:MM; the start varies by up to 5 minutes. A backup missed while the firewall was off runs at the next start."))
                (select_field("Weekday", "weekday", &b.weekday, &WEEKDAYS.iter().map(|d| (*d, *d)).collect::<Vec<_>>(), "Weekly backups only."))
                (text_field("Keep on the firewall", "keep", &b.keep.to_string(), "The number of backups kept in /var/lib/vsfw/backups; older ones are deleted."))
            }))
            (save_bar(""))
        }
    }
}

pub async fn save_settings(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let mut b = c.backup.clone();
            let p = fget(&f, "passphrase");
            if !p.is_empty() {
                b.passphrase = p;
            }
            b.schedule = fget(&f, "schedule");
            b.time = fget(&f, "time").trim().to_string();
            b.weekday = fget(&f, "weekday");
            b.keep = fget(&f, "keep").trim().parse().unwrap_or(0);
            let e = validate_backup(&b);
            if !e.is_empty() {
                return Err(e);
            }
            c.backup = b;
            Ok(())
        })
        .await;
    super::services::after(&st, &s, r, HERE, "Backup settings saved. Apply the change to set the schedule.").await
}

fn last_line(e: &str) -> String {
    e.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().trim_start_matches("Error: ").to_string()
}

pub async fn now(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["backup", "run"]).await {
        Ok(out) => back(&st, &s, HERE, "success", out.trim().to_string()),
        Err(e) => back(&st, &s, HERE, "danger", e.trim().to_string()),
    }
}

pub async fn download_file(Path(name): Path<String>) -> Response {
    let Some(p) = bk::local_path(&name) else { return not_found() };
    match tokio::fs::read(&p).await {
        Ok(data) => (
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            ],
            data,
        )
            .into_response(),
        Err(_) => not_found(),
    }
}

pub async fn restore_local_form(State(st): State<S>, Extension(s): Extension<Sess>, Path(name): Path<String>) -> Response {
    if bk::local_path(&name).is_none() {
        return not_found();
    }
    let ctx = st.ctx(&s).await;
    let body = html! {
        form method="post" {
            (panel("Restore a Backup", html! {
                p { "Restore " strong.mono { (name) } "? The configuration (saved, not yet applied) and the state files are replaced: certificate, SSH host keys, DHCP leases, Dynamic DNS, UPnP and Tailscale state. Configuration versions from the backup are added to the history." }
                div.form-row { label for="bkpass" { "Passphrase" } div.field {
                    input #bkpass type="password" name="passphrase" autocomplete="off";
                    (help("Blank: this firewall's backup passphrase."))
                } }
                div.form-actions {
                    a.btn.btn-default href=(HERE) { "Cancel" } " "
                    button.btn.btn-primary type="submit" { "Restore" }
                }
            }))
        }
    };
    html(page(&ctx, &["System", "Backup & History", "Restore"], body))
}

async fn finish_restore(st: &S, s: &Sess, r: std::result::Result<String, String>) -> Response {
    match r {
        Ok(out) => {
            st.reload_if_changed().await;
            st.reload_tls().await;
            back(st, s, HERE, "success", out.trim().to_string())
        }
        Err(e) => back(st, s, HERE, "danger", format!("Not restored: {}", last_line(&e))),
    }
}

fn pass_or_configured(c: &Config, typed: &str) -> String {
    if typed.is_empty() { c.backup.passphrase.clone() } else { typed.to_string() }
}

pub async fn restore_local(State(st): State<S>, Extension(s): Extension<Sess>, Path(name): Path<String>, Form(f): Form<F>) -> Response {
    if bk::local_path(&name).is_none() {
        return not_found();
    }
    let pass = pass_or_configured(&st.config().await, &fget(&f, "passphrase"));
    let r = st.privileged_input(&["backup", "restore", "--name", &name, "--user", &s.user], Some(&pass)).await;
    finish_restore(&st, &s, r).await
}

pub async fn restore_file(State(st): State<S>, Extension(s): Extension<Sess>, mut mp: Multipart) -> Response {
    let mut data = vec![];
    let mut typed = String::new();
    while let Ok(Some(f)) = mp.next_field().await {
        match f.name() {
            Some("file") => data = f.bytes().await.map(|b| b.to_vec()).unwrap_or_default(),
            Some("passphrase") => typed = f.text().await.unwrap_or_default(),
            _ => {}
        }
    }
    if data.is_empty() {
        return back(&st, &s, HERE, "danger", "No backup file was uploaded.");
    }
    let pass = pass_or_configured(&st.config().await, &typed);
    // A private file for the root command (the web service's /tmp is its own).
    let tmp = std::env::temp_dir().join(format!("vsfw-upload-{}.vsfwbak", crate::apply::now()));
    if crate::write_file(&tmp, "", 0o600).is_err() || std::fs::write(&tmp, &data).is_err() {
        return back(&st, &s, HERE, "danger", "The upload could not be stored.");
    }
    let path = tmp.to_string_lossy().to_string();
    let r = st.privileged_input(&["backup", "restore", "--file", &path, "--user", &s.user], Some(&pass)).await;
    let _ = std::fs::remove_file(&tmp);
    finish_restore(&st, &s, r).await
}

// ---------- Destinations ----------

pub async fn dests(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let smb_missing = c.backup.destinations.iter().any(|d| d.kind == "smb") && !std::path::Path::new(bk::SMBCLIENT).exists();
    let body = html! {
        (backup_tabs(DESTS))
        p.lead { "Each new backup, automatic or made with Back up now, is copied to every enabled destination. The files are encrypted with the backup passphrase." }
        @if smb_missing {
            div.alert.alert-warning {
                "SMB destinations need the smbclient package (Debian, about 20 MB installed). "
                (post_text_btn(&format!("{DESTS}/install-smb"), "Install SMB support", "Install smbclient from Debian", "btn-default btn-sm", Some("Install the smbclient package from Debian now?")))
            }
        }
        (panel_flush("Destinations", html! {
            table.table {
                thead { tr { th.w-switch { "On" } th { "Name" } th { "Kind" } th { "Where" } th { "Keep" } th.actions { "Actions" } } }
                tbody {
                    @if c.backup.destinations.is_empty() { (empty_row(6, "No destinations: backups stay on the firewall only.")) }
                    @for (i, d) in c.backup.destinations.iter().enumerate() {
                        tr {
                            td { @if d.enabled { span.badge.badge-ok { "on" } } @else { span.badge { "off" } } }
                            td { (d.name) }
                            td { (kind_label(&d.kind)) }
                            td.mono.small { (target(d)) }
                            td { @if d.kind == "email" { "-" } @else if d.keep == 0 { "all" } @else { (d.keep) } }
                            td.actions {
                                a.btn.btn-default.btn-sm href={ (DESTS) "/" (i) } { "Edit" } " "
                                (post_text_btn(&format!("{DESTS}/{i}/test"), "Test", "Store a test file there, list it and delete it", "btn-default btn-sm", None)) " "
                                (post_text_btn(&format!("{DESTS}/{i}/delete"), "Delete", "Delete this destination", "btn-danger btn-sm", Some("Delete this destination? Backups already there stay.")))
                            }
                        }
                    }
                }
            }
        }))
        form method="get" action={ (DESTS) "/new" } {
            div.form-row {
                label for="kind" { "Add a destination" }
                div.field {
                    select #kind name="kind" { @for (k, l) in BACKUP_KINDS { option value=(k) { (l) } } }
                    " " button.btn.btn-primary type="submit" { "Add" }
                }
            }
        }
    };
    html(page(&ctx, &["System", "Backup & History", "Destinations"], body))
}

fn dest_form(d: &BackupDest, pubkey: &str, hosts: &str, errs: &[String]) -> Markup {
    let secret = |name: &str, label: &str, set: bool, h: &str| {
        html! {
            div.form-row { label for=(name) { (label) } div.field {
                input id=(name) type="password" name=(name) autocomplete="new-password" placeholder=(if set { "(unchanged)" } else { "" });
                (help(h))
            } }
        }
    };
    html! {
        (errors(errs))
        form method="post" {
            (panel(kind_label(&d.kind), html! {
                input type="hidden" name="kind" value=(d.kind);
                (text_field("Name", "name", &d.name, "Shown in the list and in notifications."))
                (check_field("Enabled", "enabled", d.enabled, "Copy new backups here", ""))
                @match d.kind.as_str() {
                    "sftp" => {
                        (text_field("Server", "host", &d.host, "Host name or address of the SSH server or NAS."))
                        (text_field("Port", "port", &if d.port == 0 { String::new() } else { d.port.to_string() }, "Blank: 22."))
                        (text_field("User name", "username", &d.username, ""))
                        (secret("password", "Password", !d.password.is_empty(), "Blank: sign in with the firewall's backup key below (recommended). Leave blank to keep a saved password."))
                        (text_field("Folder", "path", &d.path, "On the server, relative to the user's home or absolute. Blank: the home folder. It must exist."))
                    }
                    "smb" => {
                        (text_field("Server", "host", &d.host, "Host name or address of the file server or NAS."))
                        (text_field("Share", "share", &d.share, "The share's name, without slashes."))
                        (text_field("Folder", "path", &d.path, "Inside the share, for example backups/firewall. Blank: the share's top. It must exist."))
                        (text_field("User name", "username", &d.username, ""))
                        (secret("password", "Password", !d.password.is_empty(), "Leave blank to keep the saved password."))
                        (text_field("Domain", "domain", &d.domain, "Workgroup or domain; usually blank."))
                        (text_field("Port", "port", &if d.port == 0 { String::new() } else { d.port.to_string() }, "Blank: 445."))
                    }
                    "webdav" => {
                        (text_field("Folder URL", "url", &d.url, "Nextcloud: https://cloud.example.com/remote.php/dav/files/USER/backups/ (the folder must exist)."))
                        (text_field("User name", "username", &d.username, ""))
                        (secret("password", "Password", !d.password.is_empty(), "Nextcloud: an app password (Settings > Security). Leave blank to keep the saved one."))
                    }
                    "s3" => {
                        (text_field("Endpoint", "endpoint", &d.endpoint, "AWS: https://s3.REGION.amazonaws.com; Backblaze B2: https://s3.REGION.backblazeb2.com; MinIO: its address."))
                        (text_field("Region", "region", &d.region, "For example us-east-1 or eu-central-003. MinIO: us-east-1."))
                        (text_field("Bucket", "bucket", &d.bucket, "It must exist."))
                        (text_field("Folder", "path", &d.path, "Key prefix inside the bucket, for example firewall. Blank: the bucket's top."))
                        (text_field("Access key", "access_key", &d.access_key, "A key limited to this bucket is recommended."))
                        (secret("secret_key", "Secret key", !d.secret_key.is_empty(), "Leave blank to keep the saved one."))
                    }
                    "email" => {
                        (text_field("Recipients", "to", &d.to.join(", "), "Comma-separated. Blank: the recipients of System > Notifications. The mail server is the one under System > Notifications > Email."))
                    }
                    _ => {}
                }
                @if d.kind != "email" {
                    (text_field("Keep", "keep", &d.keep.to_string(), "The number of this firewall's backups kept there; older ones are deleted. 0: all."))
                }
            }))
            (save_bar(DESTS))
        }
        @if d.kind == "sftp" {
            (panel("Firewall Backup Key", html! {
                p { "Add this public key to the server's ~/.ssh/authorized_keys for the user above:" }
                pre.code { (pubkey) }
                @if !hosts.trim().is_empty() {
                    p { "Server keys accepted (on the first connection):" }
                    pre.code.small { (hosts) }
                }
            }))
        }
    }
}

async fn dest_page(st: &S, s: &Sess, d: &BackupDest, errs: &[String]) -> Response {
    let ctx = st.ctx(s).await;
    let (pubkey, hosts) = if d.kind == "sftp" {
        (st.privileged(&["backup", "ssh-key"]).await.unwrap_or_else(|e| format!("(no key: {})", last_line(&e))), st.privileged(&["backup", "known-hosts"]).await.unwrap_or_default())
    } else {
        Default::default()
    };
    let title = if d.name.is_empty() { "New Destination".to_string() } else { d.name.clone() };
    html(page(&ctx, &["System", "Backup & History", "Destinations", &title], dest_form(d, pubkey.trim(), &hosts, errs)))
}

pub async fn new_dest(State(st): State<S>, Extension(s): Extension<Sess>, axum::extract::Query(q): axum::extract::Query<F>) -> Response {
    let kind = q.get("kind").cloned().unwrap_or_default();
    if !BACKUP_KINDS.iter().any(|(k, _)| *k == kind) {
        return not_found();
    }
    let d = BackupDest { kind, enabled: true, keep: 30, ..Default::default() };
    dest_page(&st, &s, &d, &[]).await
}

pub async fn edit_dest(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<usize>) -> Response {
    let c = st.config().await;
    let Some(d) = c.backup.destinations.get(idx).cloned() else { return not_found() };
    dest_page(&st, &s, &d, &[]).await
}

fn dest_from(f: &F, old: Option<&BackupDest>) -> BackupDest {
    let keep_secret = |field: &str, cur: Option<&String>| {
        let v = fget(f, field);
        if v.is_empty() { cur.cloned().unwrap_or_default() } else { v }
    };
    BackupDest {
        name: fget(f, "name").trim().to_string(),
        kind: fget(f, "kind"),
        enabled: fon(f, "enabled"),
        host: fget(f, "host").trim().to_string(),
        port: fget(f, "port").trim().parse().unwrap_or(0),
        path: fget(f, "path").trim().to_string(),
        username: fget(f, "username").trim().to_string(),
        password: keep_secret("password", old.map(|d| &d.password)),
        share: fget(f, "share").trim().trim_matches(['/', '\\']).to_string(),
        domain: fget(f, "domain").trim().to_string(),
        url: fget(f, "url").trim().to_string(),
        endpoint: fget(f, "endpoint").trim().to_string(),
        region: fget(f, "region").trim().to_string(),
        bucket: fget(f, "bucket").trim().to_string(),
        access_key: fget(f, "access_key").trim().to_string(),
        secret_key: keep_secret("secret_key", old.map(|d| &d.secret_key)),
        to: fget(f, "to").split([',', ' ', ';']).map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect(),
        keep: fget(f, "keep").trim().parse().unwrap_or(0),
    }
}

async fn save_dest(st: &S, s: &Sess, idx: Option<usize>, f: &F) -> Response {
    let c = st.config().await;
    let old = idx.and_then(|i| c.backup.destinations.get(i));
    if idx.is_some() && old.is_none() {
        return not_found();
    }
    let d = dest_from(f, old);
    let r = st
        .mutate(|c| {
            match idx {
                Some(i) => c.backup.destinations[i] = d.clone(),
                None => c.backup.destinations.push(d.clone()),
            }
            let e = validate_backup(&c.backup);
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    match r {
        Ok(()) => back(st, s, DESTS, "success", format!("Destination {} saved. Test it with the Test button.", d.name)),
        Err(e) => dest_page(st, s, &d, &e).await,
    }
}

pub async fn create_dest(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    save_dest(&st, &s, None, &f).await
}

pub async fn update_dest(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<usize>, Form(f): Form<F>) -> Response {
    save_dest(&st, &s, Some(idx), &f).await
}

pub async fn delete_dest(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<usize>) -> Response {
    let r = st
        .mutate(|c| {
            if idx >= c.backup.destinations.len() {
                return Err(vec!["The destination does not exist.".into()]);
            }
            c.backup.destinations.remove(idx);
            Ok(())
        })
        .await;
    super::services::after(&st, &s, r, DESTS, "Destination deleted.").await
}

pub async fn test_dest(State(st): State<S>, Extension(s): Extension<Sess>, Path(idx): Path<usize>) -> Response {
    let c = st.config().await;
    let Some(d) = c.backup.destinations.get(idx) else { return not_found() };
    match st.privileged(&["backup", "test", "--dest", &d.name]).await {
        Ok(out) => back(&st, &s, DESTS, "success", format!("{}: {}", d.name, out.trim())),
        Err(e) => back(&st, &s, DESTS, "danger", format!("{}: test failed: {}", d.name, last_line(&e))),
    }
}

pub async fn install_smb(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["backup", "install-smb"]).await {
        Ok(_) => back(&st, &s, DESTS, "success", "SMB support (smbclient) installed."),
        Err(e) => back(&st, &s, DESTS, "danger", format!("Installing smbclient failed: {}", last_line(&e))),
    }
}
