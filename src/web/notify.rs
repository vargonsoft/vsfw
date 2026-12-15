//! System > Notifications: email and webhook messages for chosen events.

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};

fn secret_field(label: &str, name: &str, saved: bool, h: &str) -> Markup {
    html! {
        div.form-row { label for=(name) { (label) } div.field {
            input id=(name) type="password" name=(name) autocomplete="off" placeholder=(if saved { "(unchanged)" } else { "" });
            (help(h))
        } }
    }
}

fn form(n: &Notifications, errs: &[String]) -> Markup {
    let m = &n.email;
    let w = &n.webhook;
    html! {
        (errors(errs))
        form method="post" {
            (panel("Events", html! {
                @for (id, title, about) in crate::notify::EVENTS {
                    (check_field(title, &format!("ev_{id}"), n.events.iter().any(|e| e == id), about, ""))
                }
                p.muted.small { "Repeats of one event within five minutes are collected into one message." }
            }))
            (panel("Email", html! {
                (check_field("Enable", "m_enabled", m.enabled, "Send notifications by email", ""))
                (text_field("Mail server", "m_server", &m.server, "SMTP server (relay or submission), e.g. smtp.example.com."))
                (number_field("Port", "m_port", m.port, "587 for STARTTLS, 465 for TLS, 25 for a relay without encryption."))
                (select_field("Security", "m_security", &m.security, &[("starttls", "STARTTLS"), ("tls", "TLS (implicit)"), ("none", "None (no login possible)")], "The server's certificate is checked against the system's CAs, or the CA file below."))
                (text_field("CA file", "m_ca_file", &m.ca_file, "For a private mail server only: a PEM file on the firewall with the CA that signed its certificate."))
                (text_field("Username", "m_username", &m.username, "Blank: no login."))
                (secret_field("Password", "m_password", !m.password.is_empty(), "Leave blank to keep the saved one."))
                (text_field("From", "m_from", &m.from, "The sender address."))
                (textarea_field("To", "m_to", &m.to.join("\n"), 2, "Recipient addresses, one per line."))
            }))
            (panel("Webhook", html! {
                (check_field("Enable", "w_enabled", w.enabled, "Send notifications to a URL", ""))
                (text_field("URL", "w_url", &w.url, "An ntfy topic URL (https://ntfy.sh/topic), a Discord or Slack incoming-webhook URL, or any URL that accepts a JSON POST."))
                (select_field("Format", "w_format", &w.format, &[("json", "JSON: {host, subject, message, time}"), ("ntfy", "ntfy: the message as text, the subject as its title"), ("discord", "Discord: {content}"), ("slack", "Slack and Mattermost: {text}")], ""))
            }))
            (save_bar(""))
        }
        div.form-actions {
            (post_text_btn("/system/notifications/test", "Send test message", "Send a test message by the saved settings", "btn-default", None))
        }
    }
}

async fn show(st: &S, s: &Sess, errs: &[String]) -> Response {
    let ctx = st.ctx(s).await;
    let c = st.config().await;
    html(page(&ctx, &["System", "Notifications"], form(&c.notifications, errs)))
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    show(&st, &s, &[]).await
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let r = st
        .mutate(|c| {
            let n = &mut c.notifications;
            n.events = crate::notify::EVENTS.iter().filter(|(id, ..)| fon(&f, &format!("ev_{id}"))).map(|(id, ..)| id.to_string()).collect();
            let m = &mut n.email;
            m.enabled = fon(&f, "m_enabled");
            m.server = fget(&f, "m_server");
            let port = fget(&f, "m_port");
            m.port = port.trim().parse().map_err(|_| vec![format!("Notifications: '{port}' is not a port.")])?;
            m.security = fget(&f, "m_security");
            m.ca_file = fget(&f, "m_ca_file");
            m.username = fget(&f, "m_username");
            if !fget(&f, "m_password").is_empty() {
                m.password = f.get("m_password").cloned().unwrap_or_default();
            }
            if m.username.is_empty() {
                m.password.clear();
            }
            m.from = fget(&f, "m_from");
            m.to = flist(&f, "m_to");
            let w = &mut n.webhook;
            w.enabled = fon(&f, "w_enabled");
            w.url = fget(&f, "w_url");
            w.format = fget(&f, "w_format");
            let e = validate_notifications(n);
            if e.is_empty() { Ok(()) } else { Err(e) }
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, "/system/notifications", "success", "Saved. Apply the change to start sending."),
        Err(e) => show(&st, &s, &e).await,
    }
}

pub async fn test(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let c = st.config().await;
    let n = &c.notifications;
    if !n.email.enabled && !n.webhook.enabled {
        return back(&st, &s, "/system/notifications", "danger", "Enable email or a webhook first.");
    }
    let p = crate::notify::Policy {
        hostname: c.system.hostname.clone(),
        email: n.email.enabled.then(|| n.email.clone()),
        webhook: n.webhook.enabled.then(|| n.webhook.clone()),
        events: vec![],
    };
    let who = s.user.clone();
    let errs = tokio::task::spawn_blocking(move || crate::notify::send(&p, "Test message", &format!("A test message, sent by {who} from System > Notifications.")))
        .await
        .unwrap_or_else(|e| vec![e.to_string()]);
    if errs.is_empty() {
        back(&st, &s, "/system/notifications", "success", "Test message sent.")
    } else {
        back(&st, &s, "/system/notifications", "danger", errs.join(" "))
    }
}
