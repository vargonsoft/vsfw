//! System > Users (the administrators of the web interface, their SSH keys,
//! the session timeout) and each user's own Account page (password, two-factor
//! login with an authenticator app).

use super::ui::*;
use super::*;
use axum::Extension;
use axum::extract::Path as UrlPath;
use crate::model::{USER_SECTIONS, User, check_ssh_key, valid_user_name, validate_user_access};
use maud::{Markup, PreEscaped, html};

const HERE: &str = "/system/users";
const MIN_PASSWORD: usize = 8;

async fn hash(pass: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || bcrypt::hash(pass, bcrypt::DEFAULT_COST))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

async fn verify(pass: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || bcrypt::verify(pass, &hash).unwrap_or(false)).await.unwrap_or(false)
}

fn password_problems(p: &str, again: &str) -> Vec<String> {
    let mut e = vec![];
    if p.chars().count() < MIN_PASSWORD {
        e.push(format!("The password must have at least {MIN_PASSWORD} characters."));
    }
    if p != again {
        e.push("The two passwords differ.".into());
    }
    e
}

/// SSH keys from the form: one per line; blank lines and comments are left out.
fn parse_keys(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut keys, mut errs) = (vec![], vec![]);
    for (i, l) in text.lines().map(str::trim).enumerate() {
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match check_ssh_key(l) {
            Ok(()) => keys.push(l.split_whitespace().collect::<Vec<_>>().join(" ")),
            Err(m) => errs.push(format!("SSH key on line {}: {m}.", i + 1)),
        }
    }
    (keys, errs)
}

/// "ssh-ed25519 … comment" shortened for the list.
fn key_label(k: &str) -> String {
    let p: Vec<&str> = k.split_whitespace().collect();
    let tail = p.get(1).map(|b| &b[b.len().saturating_sub(8)..]).unwrap_or("");
    match p.get(2..) {
        Some(c) if !c.is_empty() => format!("{} …{tail} {}", p[0], c.join(" ")),
        _ => format!("{} …{tail}", p[0]),
    }
}

fn access_label(u: &User) -> String {
    if u.is_admin() {
        return "Administrator".into();
    }
    let parts: Vec<String> = USER_SECTIONS
        .iter()
        .filter_map(|(k, label, _)| u.access.get(*k).map(|v| format!("{label} ({})", if v == "edit" { "change" } else { "view" })))
        .collect();
    if parts.is_empty() { "Limited: none".into() } else { format!("Limited: {}", parts.join(", ")) }
}

fn form_access(f: &F) -> (String, std::collections::BTreeMap<String, String>) {
    let role = fget(f, "role");
    let access = if role == "limited" {
        USER_SECTIONS.iter().map(|(k, _, _)| (k.to_string(), fget(f, &format!("access_{k}")))).filter(|(_, v)| !v.is_empty()).collect()
    } else {
        Default::default()
    };
    (role, access)
}

pub async fn list(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    html(page(&ctx, &["System", "Users"], list_body(&c, &s, &[])))
}

fn list_body(c: &Config, s: &Sess, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        p.lead { "The users of the web interface. Administrators have full access; limited users see and change only the sections they are given. Each user sets a password and two-factor login on their own Account page (the name at the top right)." }
        div.toolbar { a.btn.btn-primary href="/system/users/new" { "Add user" } }
        (panel_flush("Users", html! {
            table.table {
                thead { tr { th { "Name" } th { "Description" } th { "Access" } th { "Two-factor login" } th { "SSH keys" } th {} } }
                tbody {
                    @for u in &c.users {
                        tr {
                            td { a href={ "/system/users/" (u.name) } { (u.name) } @if u.name == s.user { " " span.badge.badge-muted { "you" } } }
                            td { (u.description) }
                            td { (access_label(u)) }
                            td { @if u.totp_secret.is_empty() { span.muted { "Off" } } @else { span.badge.badge-ok { "On" } } }
                            td { @if u.ssh_keys.is_empty() { span.muted { "None" } } @else { span title=(u.ssh_keys.iter().map(|k| key_label(k)).collect::<Vec<_>>().join("\n")) { (u.ssh_keys.len()) } } }
                            td.actions {
                                a.btn.btn-sm.btn-default href={ "/system/users/" (u.name) } { "Edit" }
                                @if u.name != s.user && c.users.len() > 1 {
                                    (post_text_btn(&format!("/system/users/{}/delete", u.name), "Delete", "Delete this user", "btn-sm btn-danger", Some(&format!("Delete user {}? Their sessions end now.", u.name))))
                                }
                            }
                        }
                    }
                    @if c.users.is_empty() { (empty_row(6, "No users.")) }
                }
            }
        }))
        form method="post" action="/system/users/settings" {
            (panel("Settings", html! {
                (number_field("Session timeout (minutes)", "session_minutes", c.management.session_minutes,
                    "A web interface session ends after this many minutes without a page being opened; then the login page appears. Range: 5-1440."))
                (help("SSH keys of the users log in as root over SSH (when SSH is enabled under System > General Setup). They take effect when applied."))
            }))
            (save_bar(""))
        }
    }
}

pub async fn settings(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let m = fget(&f, "session_minutes").parse::<u32>().unwrap_or(0);
    let r = st
        .mutate(|c| {
            if !(5..=1440).contains(&m) {
                return Err(vec!["Session timeout must be in the range 5-1440 minutes.".into()]);
            }
            c.management.session_minutes = m;
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, HERE, "success", "Saved. The timeout applies from the next page opened."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            html(page(&ctx, &["System", "Users"], list_body(&c, &s, &e)))
        }
    }
}

fn user_form(u: &User, new: bool, keys_text: &str, errs: &[String]) -> Markup {
    let action = if new { "/system/users/new".to_string() } else { format!("/system/users/{}", u.name) };
    html! {
        (errors(errs))
        form method="post" action=(action) {
            (panel("User", html! {
                @if new {
                    (text_field("Name", "name", &u.name, "Letters, digits, '.', '_', '-' and '@'; at most 32. Cannot be changed later."))
                } @else {
                    div.form-row { span.label { "Name" } div.field { div.static-value { (u.name) } } }
                }
                (text_field("Description", "description", &u.description, "Optional, for example the person's full name."))
                div.form-row {
                    label for="password" { "Password" }
                    div.field {
                        input #password type="password" name="password" autocomplete="new-password";
                        (help(&if new { format!("At least {MIN_PASSWORD} characters.") } else { format!("Leave empty to keep the current password. A new one ends the user's other sessions. At least {MIN_PASSWORD} characters.") }))
                    }
                }
                div.form-row {
                    label for="password2" { "Password again" }
                    div.field { input #password2 type="password" name="password2" autocomplete="new-password"; }
                }
                @if !new {
                    div.form-row {
                        span.label { "Two-factor login" }
                        div.field {
                            @if u.totp_secret.is_empty() {
                                div.static-value.muted { "Off. The user turns it on from their Account page." }
                            } @else {
                                label.check { input type="checkbox" name="remove_totp"; " Turn off (for a lost phone)" }
                                (help("The user then logs in with the password only, and can set up a new authenticator app."))
                            }
                        }
                    }
                }
            }))
            (panel("Privileges", html! {
                (select_field("Role", "role", &u.role, &[("", "Administrator: full access"), ("limited", "Limited: the sections below")], ""))
                @for (k, label, what) in USER_SECTIONS {
                    (select_field(label, &format!("access_{k}"), u.access.get(*k).map(String::as_str).unwrap_or(""),
                        &[("", "No access"), ("view", "View"), ("edit", "View and change")], what))
                }
                (help("Limited users never reach Users, Backup & History or the pfSense import, and cannot have SSH keys. Anyone who can change a section can also apply changes, which applies every pending change."))
            }))
            (panel("SSH Keys", html! {
                (textarea_field("Public keys", "ssh_keys", keys_text, 5,
                    "One per line, as in authorized_keys: type, key, comment (for example ssh-ed25519 AAAA… alice@laptop). Each key logs in as root. Options before the type are not supported."))
            }))
            (save_bar(HERE))
        }
    }
}

pub async fn new_form(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    html(page(&ctx, &["System", "Users", "Add"], user_form(&User::default(), true, "", &[])))
}

pub async fn save_new(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let name = fget(&f, "name");
    let (keys, mut errs) = parse_keys(&fget(&f, "ssh_keys"));
    let pass = f.get("password").cloned().unwrap_or_default();
    errs.extend(password_problems(&pass, f.get("password2").map(String::as_str).unwrap_or("")));
    if !valid_user_name(&name) {
        errs.insert(0, "The name must be 1-32 letters, digits, '.', '_', '-' or '@', not starting with '-' or '.'.".into());
    }
    let (role, access) = form_access(&f);
    let mut u = User { name: name.clone(), description: fget(&f, "description"), ssh_keys: keys, role, access, ..Default::default() };
    errs.extend(validate_user_access(&u));
    if errs.is_empty() {
        match hash(pass).await {
            Ok(h) => u.bcrypt_hash = h,
            Err(e) => errs.push(format!("Hashing the password failed: {e}")),
        }
    }
    let r = if errs.is_empty() {
        let u = u.clone();
        st.mutate(move |c| {
            if c.users.iter().any(|x| x.name == u.name) {
                return Err(vec![format!("User '{}' exists already.", u.name)]);
            }
            c.users.push(u);
            Ok(())
        })
        .await
    } else {
        Err(errs)
    };
    match r {
        Ok(()) => back(&st, &s, HERE, "success", format!("User {name} added.")),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            html(page(&ctx, &["System", "Users", "Add"], user_form(&u, true, &fget(&f, "ssh_keys"), &e)))
        }
    }
}

pub async fn edit_form(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(name): UrlPath<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(u) = c.users.iter().find(|u| u.name == name) else { return back(&st, &s, HERE, "danger", "No such user.") };
    html(page(&ctx, &["System", "Users", &name], user_form(u, false, &u.ssh_keys.join("\n"), &[])))
}

pub async fn save_edit(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(name): UrlPath<String>, Form(f): Form<F>) -> Response {
    let (keys, mut errs) = parse_keys(&fget(&f, "ssh_keys"));
    let pass = f.get("password").cloned().unwrap_or_default();
    let mut new_hash = None;
    if !pass.is_empty() || !f.get("password2").is_none_or(|p| p.is_empty()) {
        errs.extend(password_problems(&pass, f.get("password2").map(String::as_str).unwrap_or("")));
        if errs.is_empty() {
            match hash(pass).await {
                Ok(h) => new_hash = Some(h),
                Err(e) => errs.push(format!("Hashing the password failed: {e}")),
            }
        }
    }
    let description = fget(&f, "description");
    let remove_totp = fon(&f, "remove_totp");
    let (role, access) = form_access(&f);
    let changed_pass = new_hash.is_some();
    let r = if errs.is_empty() {
        st.mutate(|c| {
            let Some(u) = c.users.iter_mut().find(|u| u.name == name) else { return Err(vec!["No such user.".into()]) };
            u.description = description;
            u.ssh_keys = keys;
            u.role = role;
            u.access = access;
            let e = validate_user_access(u);
            if !e.is_empty() {
                return Err(e);
            }
            if let Some(h) = new_hash {
                u.bcrypt_hash = h;
            }
            if remove_totp {
                u.totp_secret.clear();
            }
            Ok(())
        })
        .await
    } else {
        Err(errs)
    };
    match r {
        Ok(()) => {
            if changed_pass {
                st.end_sessions(&name, Some(&s.token)).await;
            }
            back(&st, &s, HERE, "success", format!("User {name} saved."))
        }
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let mut u = c.users.iter().find(|u| u.name == name).cloned().unwrap_or_default();
            u.description = fget(&f, "description");
            html(page(&ctx, &["System", "Users", &name], user_form(&u, false, &fget(&f, "ssh_keys"), &e)))
        }
    }
}

pub async fn delete(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(name): UrlPath<String>) -> Response {
    if name == s.user {
        return back(&st, &s, HERE, "danger", "Users cannot delete themselves; another user can.");
    }
    let r = st
        .mutate(|c| {
            if c.users.len() <= 1 {
                return Err(vec!["The last user cannot be deleted.".into()]);
            }
            let n = c.users.len();
            c.users.retain(|u| u.name != name);
            if c.users.len() == n { Err(vec!["No such user.".into()]) } else { Ok(()) }
        })
        .await;
    match r {
        Ok(()) => {
            st.end_sessions(&name, None).await;
            back(&st, &s, HERE, "success", format!("User {name} deleted. SSH keys of the user stop working when applied."))
        }
        Err(e) => back(&st, &s, HERE, "danger", e.join(" ")),
    }
}

// ---------- Account (the logged-in user) ----------

const ACCOUNT: &str = "/system/account";

pub async fn account(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(u) = c.users.iter().find(|u| u.name == s.user) else { return back(&st, &s, "/", "danger", "This user no longer exists.") };
    let setup = st.totp_setup(&s);
    let body = html! {
        p.lead { "Settings of the user " strong { (u.name) } "." }
        form method="post" action="/system/account/password" {
            (panel("Password", html! {
                div.form-row { label for="current" { "Current password" } div.field { input #current type="password" name="current" autocomplete="current-password" required; } }
                div.form-row { label for="password" { "New password" } div.field { input #password type="password" name="password" autocomplete="new-password" required; (help(&format!("At least {MIN_PASSWORD} characters. Other sessions of this user end."))) } }
                div.form-row { label for="password2" { "New password again" } div.field { input #password2 type="password" name="password2" autocomplete="new-password" required; } }
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Change password" } }
        }
        (panel("Appearance", html! {
            div.form-row {
                label for="theme" { "Theme" }
                div.field {
                    select #theme name="theme" {
                        option value="auto" { "Automatic (light or dark, as the device is set)" }
                        option value="light" { "Light" }
                        option value="dark" { "Dark" }
                        option value="midnight" { "Midnight (dark blue)" }
                        option value="paper" { "Paper (warm light)" }
                        option value="sage" { "Sage (light green)" }
                        option value="rose" { "Rose (light red, red login screen)" }
                        option value="lagoon" { "Lagoon (dark teal)" }
                        option value="ember" { "Ember (dark crimson)" }
                        option value="contrast" { "High contrast" }
                    }
                    (help("Applies at once, in this browser only. The button in the top bar switches between Light and Dark."))
                }
            }
        }))
        (panel("Two-factor login", html! {
            @if !u.totp_secret.is_empty() {
                p { span.badge.badge-ok { "On" } " Login asks for a code from the authenticator app after the password." }
                form method="post" action="/system/account/totp/disable" {
                    div.form-row { label for="tp" { "Password" } div.field { input #tp type="password" name="current" autocomplete="current-password" required; (help("Needed to turn two-factor login off.")) } }
                    div.form-actions { button.btn.btn-danger type="submit" { "Turn off" } }
                }
            } @else if let Some(secret) = &setup {
                @let uri = crate::totp::uri(secret, &u.name, &c.system.hostname);
                ol.steps {
                    li { "Scan the code with an authenticator app (for example Aegis, 2FAS, Google Authenticator or 1Password), or type in the key." }
                    li { "Enter the 6-digit code the app shows." }
                }
                div.totp-setup {
                    div.qr { @match crate::qr::Qr::encode(uri.as_bytes()) { Some(q) => (PreEscaped(q.svg())), None => "" } }
                    div {
                        div.form-row { span.label { "Key" } div.field { code.secret-key { (secret.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join(" ")) } (help("Time-based (TOTP), SHA-1, 6 digits, 30 seconds.")) } }
                        form method="post" action="/system/account/totp/enable" {
                            div.form-row { label for="code" { "Code" } div.field { input #code type="text" name="code" inputmode="numeric" maxlength="7" autocomplete="one-time-code" required; } }
                            div.form-actions {
                                button.btn.btn-primary type="submit" { "Turn on" }
                                button.btn.btn-default type="submit" formaction="/system/account/totp/cancel" formnovalidate { "Cancel" }
                            }
                        }
                    }
                }
            } @else {
                p.muted { "Off. With two-factor login, a stolen password alone does not open the web interface." }
                form method="post" action="/system/account/totp/start" {
                    div.form-actions { button.btn.btn-primary type="submit" { "Set up" } }
                }
            }
        }))
    };
    html(page(&ctx, &["System", "Account"], body))
}

async fn current_ok(st: &S, user: &str, pass: String) -> bool {
    let h = st.cfg.read().await.users.iter().find(|u| u.name == user).map(|u| u.bcrypt_hash.clone());
    match h {
        Some(h) => verify(pass, h).await,
        None => false,
    }
}

pub async fn change_password(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let get = |k: &str| f.get(k).cloned().unwrap_or_default();
    if !current_ok(&st, &s.user, get("current")).await {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return back(&st, &s, ACCOUNT, "danger", "The current password is wrong; nothing was changed.");
    }
    let errs = password_problems(&get("password"), &get("password2"));
    if !errs.is_empty() {
        return back(&st, &s, ACCOUNT, "danger", errs.join(" "));
    }
    let h = match hash(get("password")).await {
        Ok(h) => h,
        Err(e) => return back(&st, &s, ACCOUNT, "danger", format!("Hashing the password failed: {e}")),
    };
    let user = s.user.clone();
    match st
        .mutate(|c| {
            let u = c.users.iter_mut().find(|u| u.name == user).ok_or_else(|| vec!["No such user.".to_string()])?;
            u.bcrypt_hash = h;
            Ok(())
        })
        .await
    {
        Ok(()) => {
            st.end_sessions(&s.user, Some(&s.token)).await;
            eprintln!("vsfw-auth: Web UI password changed for user '{}'", s.user);
            back(&st, &s, ACCOUNT, "success", "Password changed.")
        }
        Err(e) => back(&st, &s, ACCOUNT, "danger", e.join(" ")),
    }
}

pub async fn totp_start(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    st.set_totp_setup(&s, Some(crate::totp::new_secret()));
    Redirect::to(ACCOUNT).into_response()
}

pub async fn totp_cancel(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    st.set_totp_setup(&s, None);
    Redirect::to(ACCOUNT).into_response()
}

pub async fn totp_enable(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let Some(secret) = st.totp_setup(&s) else { return Redirect::to(ACCOUNT).into_response() };
    if !st.check_code(&s.user, &secret, &fget(&f, "code")) {
        return back(&st, &s, ACCOUNT, "danger", "Wrong code. Check that the phone's clock is right, and enter the code the app shows now.");
    }
    let user = s.user.clone();
    let r = st
        .mutate(|c| {
            let u = c.users.iter_mut().find(|u| u.name == user).ok_or_else(|| vec!["No such user.".to_string()])?;
            u.totp_secret = secret;
            Ok(())
        })
        .await;
    st.set_totp_setup(&s, None);
    match r {
        Ok(()) => {
            eprintln!("vsfw-auth: Two-factor login turned on for user '{}'", s.user);
            back(&st, &s, ACCOUNT, "success", "Two-factor login is on. The next login asks for a code.")
        }
        Err(e) => back(&st, &s, ACCOUNT, "danger", e.join(" ")),
    }
}

pub async fn totp_disable(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    if !current_ok(&st, &s.user, f.get("current").cloned().unwrap_or_default()).await {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return back(&st, &s, ACCOUNT, "danger", "The password is wrong; two-factor login stays on.");
    }
    let user = s.user.clone();
    match st
        .mutate(|c| {
            let u = c.users.iter_mut().find(|u| u.name == user).ok_or_else(|| vec!["No such user.".to_string()])?;
            u.totp_secret.clear();
            Ok(())
        })
        .await
    {
        Ok(()) => {
            eprintln!("vsfw-auth: Two-factor login turned off for user '{}'", s.user);
            back(&st, &s, ACCOUNT, "success", "Two-factor login is off.")
        }
        Err(e) => back(&st, &s, ACCOUNT, "danger", e.join(" ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICJsEgaG3fyyD+Q7MIEGWXNNqD/T4sRy74yIBRDOt6FA alice@laptop";

    #[test]
    fn keys() {
        let (k, e) = parse_keys(&format!("# work\n{KEY}\n\nssh-rsa notbase64!\nfoo bar"));
        assert_eq!(k, [KEY]);
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("line 4"));
        assert_eq!(key_label(KEY), "ssh-ed25519 …BRDOt6FA alice@laptop");
        // A key whose data names another type.
        let bad = KEY.replace("ssh-ed25519 ", "ssh-rsa ");
        assert!(check_ssh_key(&bad).is_err());
        assert!(password_problems("short", "short").len() == 1 && password_problems("longenough", "other").len() == 1);
    }
}
