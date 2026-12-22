//! Status > Services, and the Diagnostics menu: ARP and NDP tables, ping,
//! traceroute, DNS lookup, port test, packet capture and the state table.

use super::ui::*;
use super::*;
use crate::diag::{RESTART_ONLY, SERVICES, parse_state};
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, html};
use std::time::Instant;

// ---------- Status > Services ----------

#[derive(Default)]
struct Unit {
    props: HashMap<String, String>,
}

impl Unit {
    fn get(&self, k: &str) -> &str {
        self.props.get(k).map(|s| s.as_str()).unwrap_or("")
    }
    /// Unix time of a "@<secs>" timestamp property (systemctl --timestamp=unix).
    fn time(&self, k: &str) -> u64 {
        self.get(k).trim_start_matches('@').parse().unwrap_or(0)
    }
}

fn units() -> Vec<Unit> {
    let names: Vec<String> = SERVICES.iter().map(|(u, _)| format!("{u}.service")).collect();
    let mut args = vec!["show", "--timestamp=unix", "-p", "Id,LoadState,ActiveState,SubState,Result,NRestarts,ActiveEnterTimestamp,InactiveEnterTimestamp,MainPID,MemoryCurrent,UnitFileState,TriggeredBy"];
    args.extend(names.iter().map(|s| s.as_str()));
    let out = std::process::Command::new("systemctl").args(&args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    out.split("\n\n")
        .map(|block| Unit { props: block.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect() })
        .collect()
}

fn ago(t: u64, now: u64) -> String {
    if t == 0 {
        return String::new();
    }
    crate::sysinfo::fmt_uptime(now.saturating_sub(t))
}

fn mem(v: &str) -> String {
    v.parse::<u64>().map(|b| crate::sysinfo::fmt_kb(b / 1024)).unwrap_or_default()
}

pub async fn services(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let list = tokio::task::spawn_blocking(units).await.unwrap_or_default();
    let now = crate::apply::now();
    let body = html! {
        p.lead { "The services that make up the firewall. Starting or stopping a service lasts until the next apply or restart; whether a service runs at all follows the configuration." }
        (panel_flush("Services", html! {
            div.table-wrap { table.table {
                thead { tr { th { "Service" } th { "Status" } th { "Since" } th { "Restarts" } th { "Memory" } th { "Last result" } th.actions { "Actions" } } }
                tbody {
                    @for ((unit, what), u) in SERVICES.iter().zip(&list) {
                        @let active = u.get("ActiveState");
                        @let loaded = u.get("LoadState") == "loaded";
                        tr {
                            td { (what) br; span.muted.small { (unit) } }
                            td {
                                @match (loaded, active) {
                                    (false, _) => span.badge.badge-muted title="Not used by the configuration, or not installed." { "Not in use" },
                                    (_, "active" | "reloading") => span.badge.badge-ok { "Running" },
                                    (_, "activating") => span.badge.badge-warn { "Starting" },
                                    (_, "failed") => span.badge.badge-bad { "Failed" },
                                    _ if u.get("TriggeredBy").contains(".timer") => span.badge.badge-ok title="Runs briefly at set times." { "On a timer" },
                                    _ => span.badge.badge-muted { "Stopped" },
                                }
                            }
                            td.small {
                                @if active == "active" { (ago(u.time("ActiveEnterTimestamp"), now)) }
                                @else if loaded && u.time("InactiveEnterTimestamp") > 0 { @if u.get("TriggeredBy").contains(".timer") { "last run " } @else { "stopped " } (ago(u.time("InactiveEnterTimestamp"), now)) " ago" }
                            }
                            td { @if loaded { (u.get("NRestarts")) } }
                            td.small { @if active == "active" { (mem(u.get("MemoryCurrent"))) } }
                            td.small {
                                @match u.get("Result") {
                                    "" | "success" => {},
                                    r => span.badge.badge-bad title="systemd's result of the last run" { (r) },
                                }
                            }
                            td.actions {
                                @if loaded {
                                    @if active != "active" {
                                        (text_btn(&format!("/status/services/{unit}/start"), "Start", None))
                                    }
                                    (text_btn(&format!("/status/services/{unit}/restart"), "Restart",
                                        (*unit == "vsfw").then_some("Restart the web interface? All sessions end and a new login is needed.")))
                                    @if active == "active" && !RESTART_ONLY.contains(unit) {
                                        (text_btn(&format!("/status/services/{unit}/stop"), "Stop", Some("Stop this service until the next apply or restart?")))
                                    }
                                }
                            }
                        }
                    }
                }
            } }
        }))
        p.help { "The firewall, interfaces, WiFi, SSH and the web interface can only be restarted: stopping them would open the firewall or cut off access." }
    };
    html(page(&ctx, &["Status", "Services"], body))
}

fn text_btn(action: &str, label: &str, confirm: Option<&str>) -> Markup {
    html! {
        form.inline method="post" action=(action) data-confirm=[confirm] {
            button.btn.btn-default.btn-sm type="submit" { (label) }
        }
    }
}

pub async fn service_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((unit, op)): Path<(String, String)>) -> Response {
    const TO: &str = "/status/services";
    if !SERVICES.iter().any(|(u, _)| *u == unit) {
        return back(&st, &s, TO, "danger", "Unknown service.");
    }
    match st.privileged(&["service", &op, &unit]).await {
        Ok(_) if unit == "vsfw" => html(maud::html! {
            (maud::DOCTYPE)
            html { head { meta charset="utf-8"; meta http-equiv="refresh" content="5;url=/login"; title { "Restarting - vsfw" } (super::ui::self_contained_style()) }
                body.login-body { div.login-box.restart-box {
                    div.login-brand { img.login-logo src=(super::ui::svg_data_uri(include_str!("../../static/logo.svg"))) alt="" width="96" height="96"; div { span.brand-mark { "vs" } span.brand-name { "fw" } } }
                    h2 { "Restarting" }
                    p { "The web interface is restarting. The login page opens in a few seconds." }
                } } }
        }),
        Ok(_) => back(&st, &s, TO, "success", format!("{unit}: {op} done.")),
        Err(e) => back(&st, &s, TO, "danger", format!("{unit}: {op} failed: {}", e.trim())),
    }
}

// ---------- Diagnostics > ARP / NDP ----------

struct Neigh {
    ip: String,
    mac: String,
    dev: String,
    state: String,
    router: bool,
}

fn neighbors(v6: bool) -> Vec<Neigh> {
    let fam = if v6 { "-6" } else { "-4" };
    let Ok(o) = std::process::Command::new("ip").args(["-j", fam, "neigh", "show"]).output() else { return vec![] };
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_default();
    let mut out: Vec<Neigh> = v
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| Neigh {
            ip: n["dst"].as_str().unwrap_or("").into(),
            mac: n["lladdr"].as_str().unwrap_or("").into(),
            dev: n["dev"].as_str().unwrap_or("").into(),
            state: n["state"].as_array().and_then(|s| s.first()).and_then(|s| s.as_str()).unwrap_or("").into(),
            router: n["router"].is_null() && n.get("router").is_some(),
        })
        .filter(|n| !n.ip.is_empty())
        .collect();
    out.sort_by_key(|n| (n.dev.clone(), n.ip.parse::<std::net::IpAddr>().ok()));
    out
}

fn neigh_page(c: &Config, v6: bool) -> Markup {
    let list = neighbors(v6);
    let leases = std::fs::read_to_string(super::leases::LEASE_FILE).map(|t| super::leases::parse_leases(&t)).unwrap_or_default();
    let host = |n: &Neigh| {
        leases
            .iter()
            .find(|l| l.ip == n.ip)
            .map(|l| l.hostname.clone())
            .or_else(|| c.dhcp4.iter().flat_map(|d| &d.static_maps).find(|m| m.mac.eq_ignore_ascii_case(&n.mac)).map(|m| m.hostname.clone()))
            .unwrap_or_default()
    };
    let role = |dev: &str| c.interfaces.iter().find(|i| i.device == dev).map(|i| i.label());
    html! {
        (tabs(&[("ARP Table (IPv4)", "/diagnostics/arp"), ("NDP Table (IPv6)", "/diagnostics/ndp")], if v6 { "/diagnostics/ndp" } else { "/diagnostics/arp" }))
        (panel_flush(if v6 { "IPv6 neighbors" } else { "IPv4 neighbors" }, html! {
            div.table-wrap { table.table {
                thead { tr { th { "Interface" } th { "IP address" } th { "MAC address" } th { "Hostname" } th { "State" } } }
                tbody {
                    @if list.is_empty() { (empty_row(5, "No neighbors are known.")) }
                    @for n in &list {
                        tr {
                            td { @if let Some(r) = role(&n.dev) { (r) " " } span.muted.small { (n.dev) } }
                            td.mono { (n.ip) @if n.router { " " span.badge.badge-muted { "router" } } }
                            td.mono { @if !n.mac.is_empty() { (super::maclookup::link(&n.mac)) } }
                            td { (host(n)) }
                            td {
                                @match n.state.as_str() {
                                    "REACHABLE" | "PERMANENT" | "NOARP" => span.badge.badge-ok { (n.state.to_lowercase()) },
                                    "STALE" | "DELAY" | "PROBE" => span.badge.badge-muted { (n.state.to_lowercase()) },
                                    s => span.badge.badge-bad { (s.to_lowercase()) },
                                }
                            }
                        }
                    }
                }
            } }
        }))
        p.help { "Reachable: confirmed recently. Stale: not confirmed lately, checked again on the next packet. Failed or incomplete: no answer." }
    }
}

pub async fn arp(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let b = tokio::task::spawn_blocking(move || neigh_page(&c, false)).await.unwrap_or_default();
    html(page(&ctx, &["Diagnostics", "ARP Table"], b))
}

pub async fn ndp(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let b = tokio::task::spawn_blocking(move || neigh_page(&c, true)).await.unwrap_or_default();
    html(page(&ctx, &["Diagnostics", "NDP Table"], b))
}

// ---------- Diagnostics > Ping / Traceroute ----------

/// A host name or address that is safe to pass to a command.
pub(super) fn valid_host(h: &str) -> bool {
    !h.is_empty() && !h.starts_with('-') && (is_hostname_or_ip(h) || is_domain(h.trim_end_matches('.')))
}

pub(super) fn fam_opts() -> [(&'static str, &'static str); 3] {
    [("", "Automatic"), ("4", "IPv4"), ("6", "IPv6")]
}

pub(super) fn source_opts(c: &Config) -> Vec<(String, String)> {
    let mut v = vec![(String::new(), "Default (routing table)".to_string())];
    v.extend(c.interfaces.iter().filter(|i| i.enabled).map(|i| (i.device.clone(), format!("{} ({})", i.label(), i.device))));
    v
}

pub(super) fn run(cmd: &str, args: &[&str], secs: u64) -> String {
    let mut child = match std::process::Command::new(cmd).args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn() {
        Ok(c) => c,
        Err(e) => return format!("{cmd}: {e}"),
    };
    let deadline = Instant::now() + std::time::Duration::from_secs(secs);
    while child.try_wait().ok().flatten().is_none() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait_with_output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default()
}

pub(super) fn tool_form(c: &Config, f: &F, action: &str, stream: Option<&str>, extra: Markup) -> Markup {
    html! {
        form method="post" action=(action) data-busy="Running…" data-stream=[stream] {
            (panel("Settings", html! {
                (text_field("Host", "host", &fget(f, "host"), "Host name or IP address."))
                (select_field("IP version", "family", &fget(f, "family"), &fam_opts(), ""))
                (select_field("Source", "source", &fget(f, "source"), &as_opts(&source_opts(c)), "Interface to send from."))
                (extra)
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Run" } }
        }
    }
}

pub(super) fn output(title: &str, text: &str) -> Markup {
    html! { @if !text.is_empty() { (panel_flush(title, html! { pre.code { (text) } })) } }
}

/// ping's arguments from the form, or an error message.
fn ping_args(f: &F) -> std::result::Result<Vec<String>, String> {
    let host = fget(f, "host");
    if !valid_host(&host) {
        return Err("Invalid host.".into());
    }
    let count = fget(f, "count").parse::<u32>().unwrap_or(3).clamp(1, 10);
    let mut a: Vec<String> = ["-n", "-c", &count.to_string(), "-W", "2"].map(String::from).to_vec();
    match fget(f, "family").as_str() {
        "4" => a.push("-4".into()),
        "6" => a.push("-6".into()),
        _ => {}
    }
    let src = fget(f, "source");
    if crate::diag::valid_device(&src) {
        a.extend(["-I".to_string(), src]);
    }
    a.push(host);
    Ok(a)
}

pub async fn ping(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let count = fget(&f, "count").parse::<u32>().unwrap_or(3).clamp(1, 10);
    let mut out = String::new();
    if !f.is_empty() {
        out = match ping_args(&f) {
            Err(e) => e,
            Ok(a) => tokio::task::spawn_blocking(move || run("ping", &a.iter().map(String::as_str).collect::<Vec<_>>(), 30)).await.unwrap_or_default(),
        };
    }
    let extra = number_field("Count", "count", count, "Number of echo requests, 1 to 10.");
    let body = html! {
        (tool_form(&c, &f, "/diagnostics/ping", Some("/diagnostics/ping/stream"), extra))
        // Filled while the command runs (static/app.js); without scripts the form posts as usual.
        section.panel hidden[out.is_empty()] {
            div.panel-heading { h2 { "Result" } }
            div.panel-body.flush { pre.code data-stream-out { (out) } }
        }
    };
    html(page(&ctx, &["Diagnostics", "Ping"], body))
}

/// A channel's chunks as a response body.
struct Chunks(tokio::sync::mpsc::Receiver<axum::body::Bytes>);

impl futures_core::Stream for Chunks {
    type Item = std::result::Result<axum::body::Bytes, std::convert::Infallible>;
    fn poll_next(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx).map(|o| o.map(Ok))
    }
}

/// Run a command and send its output (stdout and stderr) as it comes, for up to `secs`.
/// The command is killed when the time is up or the browser goes away.
pub(super) fn stream(cmd: &'static str, args: Vec<String>, secs: u64) -> Response {
    use tokio::io::AsyncReadExt;
    let (tx, rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(32);
    tokio::spawn(async move {
        let child = tokio::process::Command::new(cmd)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(format!("{cmd}: {e}\n").into()).await;
                return;
            }
        };
        let pump = |mut r: Box<dyn tokio::io::AsyncRead + Unpin + Send>, tx: tokio::sync::mpsc::Sender<axum::body::Bytes>| async move {
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 || tx.send(axum::body::Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                    break;
                }
            }
        };
        let out = pump(Box::new(child.stdout.take().expect("piped")), tx.clone());
        let err = pump(Box::new(child.stderr.take().expect("piped")), tx.clone());
        let both = async {
            tokio::join!(out, err);
        };
        tokio::select! {
            _ = both => {}
            _ = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {
                let _ = tx.send("(stopped: time limit)\n".into()).await;
            }
            _ = tx.closed() => {}
        }
        let _ = child.kill().await;
    });
    stream_body(rx, "text/plain; charset=utf-8")
}

/// A response whose body is what arrives on `rx`, sent as it comes.
pub(super) fn stream_body(rx: tokio::sync::mpsc::Receiver<axum::body::Bytes>, content_type: &'static str) -> Response {
    (
        [
            (axum::http::header::CONTENT_TYPE, content_type),
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        axum::body::Body::from_stream(Chunks(rx)),
    )
        .into_response()
}

pub async fn ping_stream(Form(f): Form<F>) -> Response {
    match ping_args(&f) {
        Ok(a) => stream("ping", a, 30),
        Err(e) => (axum::http::StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// One traceroute hop from `ping -t <ttl> -c 1` output: (address, reached the target).
fn hop(out: &str) -> Option<(String, bool)> {
    for l in out.lines() {
        if let Some(r) = l.strip_prefix("From ") {
            let ip = r.split([' ', ':']).next()?.to_string();
            return Some((ip, false));
        }
        if l.contains(" bytes from ") {
            let ip = l.split(" bytes from ").nth(1)?.split([' ', ':']).next()?.trim_end_matches(':').to_string();
            // "64 bytes from 2001:db8::1: icmp_seq=1": the address ends before ": "
            let ip = l.split(" bytes from ").nth(1)?.split(": ").next().unwrap_or(&ip).split(' ').next().unwrap_or("").to_string();
            return Some((ip, true));
        }
    }
    None
}

/// One traceroute probe: `ping -t <ttl> -c 1`. Returns the hop (address, reached the target),
/// the round-trip time (only the destination's reply has one) and ping's output.
fn probe(ttl: u8, host: &str, fam: &str, src: &str) -> (Option<(String, bool)>, String, String) {
    let t = ttl.to_string();
    let mut a = vec!["-n", "-c", "1", "-W", "3", "-t", t.as_str()];
    if fam == "4" || fam == "6" {
        a.push(if fam == "4" { "-4" } else { "-6" });
    }
    if crate::diag::valid_device(src) {
        a.extend(["-I", src]);
    }
    a.push(host);
    let o = run("ping", &a, 6);
    let ms = o.split("time=").nth(1).and_then(|t| t.split_whitespace().next()).map(|t| format!("{t} ms")).unwrap_or_default();
    (hop(&o), ms, o)
}

/// A probe failed before sending (a bad name, no route): ping's message. Every probe fails
/// the same way, so the first to finish reports it.
fn probe_error(h: &Option<(String, bool)>, o: &str) -> Option<String> {
    (h.is_none() && !o.contains("PING")).then(|| o.trim().to_string())
}

/// Traceroute's form: (host, family, source, maximum hops), or an error message.
fn trace_args(f: &F) -> std::result::Result<(String, String, String, u8), String> {
    let host = fget(f, "host");
    if !valid_host(&host) {
        return Err("Invalid host.".into());
    }
    Ok((host, fget(f, "family"), fget(f, "source"), fget(f, "max").parse::<u8>().unwrap_or(20).clamp(1, 40)))
}

/// One probe per hop limit, all at once: each router on the way answers "time to live
/// exceeded"; the target answers the echo. Results come in the order they arrive.
fn trace_probes(host: String, fam: String, src: String, max: u8) -> tokio::task::JoinSet<(u8, Option<(String, bool)>, String, String)> {
    let mut set = tokio::task::JoinSet::new();
    for ttl in 1..=max {
        let (host, fam, src) = (host.clone(), fam.clone(), src.clone());
        set.spawn_blocking(move || {
            let (h, ms, o) = probe(ttl, &host, &fam, &src);
            (ttl, h, ms, o)
        });
    }
    set
}

pub async fn traceroute(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let max = fget(&f, "max").parse::<u8>().unwrap_or(20).clamp(1, 40);
    let mut rows: Vec<(u8, Option<(String, bool)>, String)> = vec![];
    let mut err = String::new();
    if !f.is_empty() {
        match trace_args(&f) {
            Err(e) => err = e,
            Ok((host, fam, src, max)) => {
                let mut set = trace_probes(host, fam, src, max);
                while let Some(Ok((ttl, h, ms, o))) = set.join_next().await {
                    if let Some(e) = probe_error(&h, &o) {
                        err = e;
                        rows.clear();
                        break;
                    }
                    rows.push((ttl, h, ms));
                }
                rows.sort_by_key(|r| r.0);
                if let Some(d) = rows.iter().position(|r| r.1.as_ref().is_some_and(|x| x.1)) {
                    rows.truncate(d + 1);
                }
            }
        }
    }
    let extra = number_field("Maximum hops", "max", max, "1 to 40.");
    let body = html! {
        (super::tools::trace_tabs("/diagnostics/traceroute"))
        (tool_form(&c, &f, "/diagnostics/traceroute", Some("/diagnostics/traceroute/stream"), extra))
        div.alert.alert-danger data-stream-err hidden[err.is_empty()] { (err) }
        // Filled hop by hop while the probes run (static/app.js); without scripts the form posts as usual.
        section.panel hidden[rows.is_empty()] {
            div.panel-heading { h2 { "Route" } }
            div.panel-body.flush {
                table.table data-nosort {
                    thead { tr { th { "Hop" } th { "Address" } th { "Time" } } }
                    tbody data-stream-out="trace" {
                        @for (ttl, h, ms) in &rows {
                            tr {
                                td { (ttl) }
                                td.mono { @match h { Some((ip, done)) => { (ip) @if *done { " " span.badge.badge-ok { "destination" } } }, None => span.muted { "no answer" } } }
                                td.small { (ms) }
                            }
                        }
                    }
                }
            }
        }
        p.help { "Each hop is found with an echo request limited to that many hops. Routers on the way report only their address; the destination's reply carries the round-trip time." }
    };
    html(page(&ctx, &["Diagnostics", "Traceroute"], body))
}

/// Traceroute as it happens: one JSON line per hop, in the order the answers come:
/// {"hop":3,"address":"10.0.0.1","destination":false,"time":""} (address null: no answer),
/// or {"error":"..."}. Hops past the destination are not sent.
pub async fn traceroute_stream(Form(f): Form<F>) -> Response {
    let (host, fam, src, max) = match trace_args(&f) {
        Ok(a) => a,
        Err(e) => return (axum::http::StatusCode::BAD_REQUEST, e).into_response(),
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(64);
    tokio::spawn(async move {
        let mut set = trace_probes(host, fam, src, max);
        let mut dest: Option<u8> = None;
        let line = |v: serde_json::Value| axum::body::Bytes::from(format!("{v}\n"));
        // Every probe ends within about 6 s (ping -W 3, killed at 6 s).
        while let Some(Ok((ttl, h, ms, o))) = set.join_next().await {
            if let Some(e) = probe_error(&h, &o) {
                let _ = tx.send(line(serde_json::json!({ "error": e }))).await;
                return;
            }
            // The lowest hop that reaches the target is the destination; the page drops rows past it.
            if h.as_ref().is_some_and(|x| x.1) && dest.is_none_or(|d| ttl < d) {
                dest = Some(ttl);
            }
            if dest.is_some_and(|d| ttl > d) {
                continue;
            }
            let v = serde_json::json!({ "hop": ttl, "address": h.as_ref().map(|x| &x.0), "destination": h.as_ref().is_some_and(|x| x.1), "time": ms });
            if tx.send(line(v)).await.is_err() {
                return; // the browser went away
            }
        }
    });
    stream_body(rx, "application/x-ndjson")
}

// ---------- Diagnostics > DNS Lookup ----------

pub async fn dns_lookup(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let host = fget(&f, "host");
    let qtype = match fget(&f, "type") {
        t if crate::dnsq::TYPES.iter().any(|x| x.0 == t) => t,
        _ => "A".to_string(),
    };
    let custom = fget(&f, "server");
    let mut results = vec![];
    let mut err = String::new();
    if !f.is_empty() {
        let (name, forced) = crate::dnsq::query_name(host.trim());
        let qtype = forced.map(String::from).unwrap_or(qtype.clone());
        let mut servers: Vec<(String, (String, u16))> = vec![];
        if c.dns.enabled {
            servers.push(("This firewall".into(), ("127.0.0.1".into(), 53)));
        }
        for d in &c.system.dns_servers {
            if let Some(a) = crate::ddns::server_addr(d) {
                servers.push((d.clone(), a));
            }
        }
        if !custom.trim().is_empty() {
            match crate::ddns::server_addr(&custom) {
                Some(a) => servers = vec![(custom.trim().to_string(), a)],
                None => err = "Invalid server.".into(),
            }
        }
        if name.is_empty() || !(is_domain(&name) || name.ends_with(".arpa")) {
            err = "Invalid host name.".into();
        }
        if err.is_empty() {
            let mut tasks = vec![];
            for (label, addr) in servers {
                let (name, qtype) = (name.clone(), qtype.clone());
                tasks.push(tokio::task::spawn_blocking(move || (label, crate::dnsq::lookup(&addr, &name, &qtype))));
            }
            for t in tasks {
                if let Ok(r) = t.await {
                    results.push(r);
                }
            }
        }
    }
    let types: Vec<(&str, &str)> = crate::dnsq::TYPES.iter().map(|t| (t.0, t.0)).collect();
    let body = html! {
        form method="post" data-busy="Running…" {
            (panel("Settings", html! {
                (text_field("Host", "host", &host, "Name to look up; an IP address is looked up in reverse (PTR)."))
                (select_field("Record type", "type", &qtype, &types, ""))
                (text_field("Server", "server", &custom, "Optional: ask only this server (address or name, optionally :port). By default the firewall's DNS service and each upstream server are asked."))
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Look up" } }
        }
        @if !err.is_empty() { div.alert.alert-danger { (err) } }
        @for (label, r) in &results {
            @match r {
                Ok(a) => {
                    (panel_flush(&format!("{label}: {} in {} ms", a.rcode, a.ms), html! {
                        table.table {
                            thead { tr { th { "Name" } th { "Type" } th { "TTL" } th { "Data" } } }
                            tbody {
                                @if a.records.is_empty() { (empty_row(4, "No records.")) }
                                @for (n, t, ttl, d) in &a.records { tr { td.mono { (n) } td { (t) } td { (ttl) } td.mono { (d) } } }
                            }
                        }
                    }))
                }
                Err(e) => { div.alert.alert-danger { (label) ": " (format!("{e:#}")) } }
            }
        }
    };
    html(page(&ctx, &["Diagnostics", "DNS Lookup"], body))
}

// ---------- Diagnostics > Test Port ----------

pub async fn test_port(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let host = fget(&f, "host");
    let port = fget(&f, "port");
    let mut result: Option<Result<(String, String, u128, String), String>> = None;
    if !f.is_empty() {
        result = Some(match (valid_host(&host), port.parse::<u16>()) {
            (false, _) => Err("Invalid host.".into()),
            (_, Err(_)) | (_, Ok(0)) => Err("The port must be 1 to 65535.".into()),
            (true, Ok(p)) => {
                let (fam, show, host) = (fget(&f, "family"), fon(&f, "banner"), host.clone());
                tokio::task::spawn_blocking(move || {
                    use std::io::Read;
                    use std::net::ToSocketAddrs;
                    let addrs: Vec<_> = (host.as_str(), p).to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.collect();
                    let addr = addrs
                        .into_iter()
                        .find(|a| fam.is_empty() || (fam == "4") == a.is_ipv4())
                        .ok_or_else(|| format!("{host} has no address of the chosen IP version"))?;
                    let t = Instant::now();
                    let mut sock = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5)).map_err(|e| format!("{addr}: {e}"))?;
                    let ms = t.elapsed().as_millis();
                    let local = sock.local_addr().map(|a| a.to_string()).unwrap_or_default();
                    let mut banner = String::new();
                    if show {
                        let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut b = vec![0u8; 1024];
                        if let Ok(n) = sock.read(&mut b) {
                            banner = String::from_utf8_lossy(&b[..n]).into_owned();
                        }
                    }
                    Ok((addr.to_string(), local, ms, banner))
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            }
        });
    }
    let body = html! {
        form method="post" data-busy="Running…" {
            (panel("Settings", html! {
                (text_field("Host", "host", &host, "Host name or IP address."))
                (text_field("Port", "port", &port, "TCP port."))
                (select_field("IP version", "family", &fget(&f, "family"), &fam_opts(), ""))
                (check_field("Reply", "banner", fon(&f, "banner"), "Show what the server sends first (up to 2 seconds)", ""))
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Test" } }
        }
        @match &result {
            Some(Ok((addr, local, ms, banner))) => {
                div.alert.alert-success { "Connected to " (addr) " from " (local) " in " (ms) " ms." }
                (output("Reply", banner))
            }
            Some(Err(e)) => { div.alert.alert-danger { "No connection: " (e) } }
            None => {}
        }
    };
    html(page(&ctx, &["Diagnostics", "Test Port"], body))
}

// ---------- Diagnostics > Packet Capture ----------

fn capture_path(st: &S) -> std::path::PathBuf {
    st.state_dir().join("capture.pcap")
}

pub async fn capture(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    use base64::Engine;
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let count = fget(&f, "count").parse::<u32>().unwrap_or(100).clamp(1, 10_000);
    let secs = fget(&f, "secs").parse::<u64>().unwrap_or(10).clamp(1, 120);
    let filter = fget(&f, "filter");
    let dev = fget(&f, "device");
    let mut err = String::new();
    if !f.is_empty() {
        if !(dev == "any" || crate::diag::valid_device(&dev)) {
            err = "Choose an interface.".into();
        } else if !crate::diag::valid_filter(&filter) {
            err = "Invalid filter.".into();
        } else {
            let (n, t) = (count.to_string(), secs.to_string());
            match st.privileged(&["capture", "--device", &dev, "--count", &n, "--seconds", &t, "--filter", &filter]).await {
                Ok(b64) => match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                    Ok(bytes) => {
                        if let Err(e) = std::fs::write(capture_path(&st), bytes) {
                            err = format!("Saving the capture failed: {e}");
                        }
                    }
                    Err(_) => err = "The capture could not be read.".into(),
                },
                Err(e) => err = e.trim().trim_start_matches("Error: ").to_string(),
            }
        }
    }
    let path = capture_path(&st);
    let summary = if path.exists() {
        let p = path.clone();
        tokio::task::spawn_blocking(move || {
            let t = run("tcpdump", &["-n", "-tttt", "-r", &p.to_string_lossy()], 15);
            t.lines().filter(|l| !l.starts_with("reading from file")).take(500).collect::<Vec<_>>().join("\n")
        })
        .await
        .unwrap_or_default()
    } else {
        String::new()
    };
    let mut devs = vec![("any".to_string(), "All interfaces".to_string())];
    devs.extend(c.interfaces.iter().filter(|i| i.enabled).map(|i| (i.device.clone(), format!("{} ({})", i.label(), i.device))));
    let body = html! {
        form method="post" data-busy="Running…" {
            (panel("Settings", html! {
                (select_field("Interface", "device", if dev.is_empty() { "any" } else { &dev }, &as_opts(&devs), ""))
                (text_field("Filter", "filter", &filter, "Optional tcpdump filter, for example: host 10.0.0.5 and port 443"))
                (number_field("Packets", "count", count, "Stop after this many packets (up to 10000)."))
                (number_field("Seconds", "secs", secs, "Stop after this long (up to 120). The page waits until the capture ends."))
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Capture" } }
        }
        @if !err.is_empty() { div.alert.alert-danger { (err) } }
        @if path.exists() {
            div.form-actions { a.btn.btn-default href="/diagnostics/capture/download" { "Download (pcap, for Wireshark)" } }
            (output("Last capture", &summary))
        }
    };
    html(page(&ctx, &["Diagnostics", "Packet Capture"], body))
}

pub async fn capture_download(State(st): State<S>) -> Response {
    match std::fs::read(capture_path(&st)) {
        Ok(b) => (
            [(header::CONTENT_TYPE, "application/vnd.tcpdump.pcap".to_string()), (header::CONTENT_DISPOSITION, "attachment; filename=\"capture.pcap\"".to_string())],
            b,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "No capture.").into_response(),
    }
}

// ---------- Diagnostics > States ----------

pub async fn states(State(st): State<S>, Extension(s): Extension<Sess>, q: axum::extract::Query<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let filter = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    let filter = if filter.chars().all(|c| c.is_ascii_graphic()) { filter } else { String::new() };
    let res = st.privileged(&["states", "list", "--filter", &filter, "--limit", "2000"]).await;
    let list: Vec<_> = res.as_deref().unwrap_or("").lines().filter_map(parse_state).collect();
    let flow = |a: &str, p: &str| if p.is_empty() { a.to_string() } else if a.contains(':') { format!("[{a}]:{p}") } else { format!("{a}:{p}") };
    let body = html! {
        div.toolbar {
            form.inline-add method="get" {
                input type="text" name="q" value=(filter) placeholder="Address or port";
                button.btn.btn-default type="submit" { "Filter" }
            }
            form.inline method="post" action="/diagnostics/states/reset" data-confirm="Reset all states? Connections through the firewall are checked against the rules again; some may be dropped." {
                button.btn.btn-danger type="submit" { "Reset all states" }
            }
        }
        @if let Err(e) = &res { div.alert.alert-danger { (e) } }
        @if let Some((n, max)) = crate::sysinfo::conntrack() {
            p {
                "State table: " strong { (crate::sysinfo::fmt_count(n)) } " of " (crate::sysinfo::fmt_count(max)) " connections in use"
                (format!(" ({:.0}%).", n as f64 * 100.0 / max.max(1) as f64))
                @if n * 10 >= max * 9 { " " span.badge.badge-bad { "Nearly full: new connections are dropped once it is full." } }
            }
        }
        (panel_flush(&format!("Connection states ({})", list.len()), html! {
            div.table-wrap { table.table {
                thead { tr { th { "Protocol" } th { "From" } th { "To" } th { "Translated (NAT)" } th { "State" } th { "Expires" } } }
                tbody {
                    @if list.is_empty() { (empty_row(6, "No states match.")) }
                    @for x in &list {
                        @let nat = x.rsrc != x.dst || x.rdst != x.src;
                        tr {
                            td { (x.proto) " " span.muted.small { (x.family) } }
                            td.mono { (flow(&x.src, &x.sport)) }
                            td.mono { (flow(&x.dst, &x.dport)) }
                            td.mono.small { @if nat { (flow(&x.rsrc, &x.rsport)) " → " (flow(&x.rdst, &x.rdport)) } }
                            td.small {
                                (x.tcp)
                                @if x.unreplied { " " span.badge.badge-warn { "no reply" } }
                            }
                            td.small { (crate::sysinfo::fmt_uptime(x.expires)) }
                        }
                    }
                }
            } }
        }))
        p.help { "At most 2000 states are listed. Translated: the addresses the reply travels between, when NAT changed them." }
    };
    html(page(&ctx, &["Diagnostics", "States"], body))
}

pub async fn states_reset(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    match st.privileged(&["states", "flush"]).await {
        Ok(_) => back(&st, &s, "/diagnostics/states", "success", "All states were reset."),
        Err(e) => back(&st, &s, "/diagnostics/states", "danger", format!("Resetting the states failed: {}", e.trim())),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn traceroute_hops() {
        assert_eq!(super::hop("PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\nFrom 192.168.50.1 icmp_seq=1 Time to live exceeded\n"), Some(("192.168.50.1".into(), false)));
        assert_eq!(super::hop("PING 1.1.1.1\n64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=8.1 ms\n"), Some(("1.1.1.1".into(), true)));
        assert_eq!(super::hop("PING x\n64 bytes from 2001:db8::1: icmp_seq=1 ttl=57 time=8.1 ms\n"), Some(("2001:db8::1".into(), true)));
        assert_eq!(super::hop("PING x\n\n--- x ping statistics ---\n1 packets transmitted, 0 received\n"), None);
    }
}
