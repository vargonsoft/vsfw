//! Status > Logs: firewall, service and system logs, with filtering and download.

use super::ui::*;
use super::*;
use crate::logs::{FwEntry, SOURCES, parse_fw, source};
use crate::model::*;
use axum::extract::{Path, Query};
use axum::Extension;
use maud::{Markup, html};
use std::collections::HashMap;

type Q = Query<HashMap<String, String>>;

const LINE_CHOICES: &[usize] = &[100, 500, 2000, 10000];

fn params(q: &HashMap<String, String>) -> (usize, String, String) {
    let lines = q.get("lines").and_then(|v| v.parse().ok()).filter(|n| LINE_CHOICES.contains(n)).unwrap_or(100);
    let filter = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    let action = q.get("action").cloned().unwrap_or_default();
    (lines, filter, action)
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

async fn fetch(st: &S, id: &str, lines: usize, filter: &str) -> Result<String, String> {
    let n = lines.to_string();
    st.privileged(&["logs", id, "--lines", &n, "--filter", filter]).await
}

/// What the firewall did, and which rule did it.
fn fw_rule(c: &Config, e: &FwEntry) -> (bool, Markup) {
    match e.kind.as_str() {
        "deny" => (false, html! { span.muted { "Default deny" } }),
        "private" => (false, html! { span.muted { "Block private networks" } }),
        "bogon" => (false, html! { span.muted { "Block bogon networks" } }),
        "rule" => match c.rules.get(e.rule.wrapping_sub(1)) {
            Some(r) => {
                let pass = r.action == "pass";
                let label = if r.description.is_empty() { format!("Rule {}", e.rule) } else { r.description.clone() };
                (pass, html! { a href=(format!("/firewall/rules/{}/edit/{}", r.interface, e.rule - 1)) { (label) } })
            }
            None => (false, html! { span.muted { "Rule " (e.rule) " (since removed or moved)" } }),
        },
        k => (false, html! { (k) }),
    }
}

fn iface_name(c: &Config, dev: &str) -> String {
    if dev.is_empty() {
        return "firewall".into();
    }
    c.interfaces.iter().find(|i| i.device == dev).map(|i| i.label()).unwrap_or_else(|| dev.to_string())
}

fn endpoint(addr: &str, port: &str) -> String {
    match (addr.contains(':'), port.is_empty()) {
        (_, true) => addr.to_string(),
        (true, false) => format!("[{addr}]:{port}"),
        (false, false) => format!("{addr}:{port}"),
    }
}

fn service_name(port: &str) -> Option<&'static str> {
    SERVICES.iter().find(|(p, _)| *p == port).map(|(_, l)| *l)
}

fn firewall_table(c: &Config, text: &str, action: &str) -> Markup {
    let rows: Vec<(FwEntry, bool, Markup)> = text
        .lines()
        .filter_map(parse_fw)
        .map(|e| {
            let (pass, rule) = fw_rule(c, &e);
            (e, pass, rule)
        })
        .filter(|(_, pass, _)| match action {
            "pass" => *pass,
            "block" => !*pass,
            _ => true,
        })
        .collect();
    html! {
        div.table-wrap {
            table.table.log-table {
                thead { tr { th { "Time" } th { "Action" } th { "In" } th { "Out" } th { "Source" } th { "Destination" } th { "Protocol" } th { "Rule" } } }
                tbody {
                    @if rows.is_empty() { (empty_row(8, "No matching entries.")) }
                    @for (e, pass, rule) in &rows {
                        tr {
                            td.mono.nowrap { (short_time(&e.time)) }
                            td { @if *pass { span.badge.badge-ok { "Pass" } } @else { span.badge.badge-bad { "Block" } } }
                            // Interface names stay on one line; long (IPv6) addresses wrap instead.
                            td.nowrap { (iface_name(c, &e.in_dev)) }
                            td.nowrap { @if !e.out_dev.is_empty() { (iface_name(c, &e.out_dev)) } }
                            td.mono.addr { (endpoint(&e.src, &e.sport)) }
                            td.mono.addr {
                                (endpoint(&e.dst, &e.dport))
                                @if let Some(s) = service_name(&e.dport) { " " span.muted { (s.split(" (").next().unwrap_or(s)) } }
                            }
                            td { (e.proto) @if !e.detail.is_empty() { " " span.muted { (e.detail) } } }
                            td { (rule) }
                        }
                    }
                }
            }
        }
    }
}

/// "2026-12-12T19:30:01-08:00" -> "Dec 12 19:30:01"
fn short_time(t: &str) -> String {
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (Some(date), Some(time)) = (t.get(0..10), t.get(11..19)) else { return t.to_string() };
    let m: usize = date.get(5..7).and_then(|m| m.parse().ok()).unwrap_or(0);
    let d = date.get(8..10).unwrap_or("").trim_start_matches('0');
    match M.get(m.wrapping_sub(1)) {
        Some(mon) => format!("{mon} {d} {time}"),
        None => t.to_string(),
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>, Path(id): Path<String>, Query(q): Q) -> Response {
    let Some(src) = source(&id) else { return not_found() };
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let (lines, filter, action) = params(&q);
    let result = fetch(&st, &id, lines, &filter).await;
    let items: Vec<(&str, String)> = SOURCES.iter().map(|s| (s.title, format!("/status/logs/{}", s.id))).collect();
    let tab_items: Vec<(&str, &str)> = items.iter().map(|(t, h)| (*t, h.as_str())).collect();
    let here = format!("/status/logs/{id}");
    let dl = format!("{here}/download?lines={lines}&q={}", enc(&filter));
    let body = html! {
        (tabs(&tab_items, &here))
        p.lead { (src.about) }
        form.log-filter method="get" action=(here) {
            label { "Show the last "
                select name="lines" {
                    @for n in LINE_CHOICES { option value=(n) selected[*n == lines] { (n) } }
                }
                " entries"
            }
            @if id == "firewall" {
                select name="action" aria-label="Action" {
                    option value="" selected[action.is_empty()] { "Pass and block" }
                    option value="block" selected[action == "block"] { "Block only" }
                    option value="pass" selected[action == "pass"] { "Pass only" }
                }
            }
            input type="search" name="q" value=(filter) placeholder="Containing text (address, port, word)" aria-label="Filter";
            button.btn.btn-primary type="submit" { "Show" }
            a.btn.btn-default href=(dl) { "Download" }
        }
        @match &result {
            Err(e) => div.alert.alert-danger { "The log could not be read. " (e.trim()) },
            Ok(text) => {
                @if id == "firewall" {
                    (firewall_table(&c, text, &action))
                    p.muted.small {
                        "Rules with Log set are logged in full. Default deny and blocked private and bogon networks are logged at most "
                        (c.logging.rate) " entries per second. Settings: System > Logging."
                    }
                } @else {
                    @if text.trim().is_empty() { p.muted { "No matching entries." } }
                    @else { pre.code.log { (text.trim_end()) } }
                }
            }
        }
    };
    html(page(&ctx, &["Status", "Logs", src.title], body))
}

/// Oldest first, as log files usually are.
fn chronological(text: &str) -> String {
    let mut v: Vec<&str> = text.lines().collect();
    v.reverse();
    v.join("\n") + "\n"
}

pub async fn download(State(st): State<S>, Extension(_s): Extension<Sess>, Path(id): Path<String>, Query(q): Q) -> Response {
    if source(&id).is_none() {
        return not_found();
    }
    let (lines, filter, _) = params(&q);
    match fetch(&st, &id, lines, &filter).await {
        Ok(text) => {
            let host = st.config().await.system.hostname;
            let stamp = crate::apply::now();
            let name = format!("{host}-{id}-{stamp}.log");
            (
                [
                    (axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
                    (axum::http::header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
                ],
                chronological(&text),
            )
                .into_response()
        }
        Err(e) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_endpoints() {
        assert_eq!(short_time("2026-12-02T19:30:01-08:00"), "Dec 2 19:30:01");
        assert_eq!(endpoint("2001:db8::1", "443"), "[2001:db8::1]:443");
        assert_eq!(endpoint("10.0.0.1", ""), "10.0.0.1");
    }
}
