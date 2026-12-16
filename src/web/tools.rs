//! Pages for the optional tools (System > Packages): Diagnostics > Traceroute's mtr tab,
//! Diagnostics > Throughput (iperf3) and Status > Network Ports (ethtool's details).

use super::diag::{fam_opts, run, stream, tool_form, valid_host};
use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use maud::{Markup, html};

pub const MTR: &str = "/usr/bin/mtr";
pub const IPERF3: &str = "/usr/bin/iperf3";
pub const ETHTOOL: &str = "/usr/sbin/ethtool";

fn have(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

fn not_installed(pkg: &str, what: &str) -> Markup {
    html! {
        div.alert.alert-info {
            (what) " needs the " span.mono { (pkg) } " package, which is not installed. "
            a href="/system/packages" { "System > Packages" }
        }
    }
}

/// The streamed output panel: filled while the command runs (static/app.js); without
/// scripts the form posts and the page shows the result.
fn result_panel(out: &str) -> Markup {
    html! {
        section.panel hidden[out.is_empty()] {
            div.panel-heading { h2 { "Result" } }
            div.panel-body.flush { pre.code data-stream-out { (out) } }
        }
    }
}

/// The Traceroute / mtr tabs (the mtr tab only with mtr installed).
pub fn trace_tabs(active: &str) -> Markup {
    if !have(MTR) {
        return html! {};
    }
    tabs(&[("Traceroute", "/diagnostics/traceroute"), ("mtr", "/diagnostics/mtr")], active)
}

// ---------- Diagnostics > Traceroute > mtr ----------

/// mtr's arguments from the form (report mode), or an error message.
fn mtr_args(f: &F) -> std::result::Result<(Vec<String>, u32), String> {
    let host = fget(f, "host");
    if !valid_host(&host) {
        return Err("Invalid host.".into());
    }
    let rounds = fget(f, "count").parse::<u32>().unwrap_or(10).clamp(1, 60);
    let mut a: Vec<String> = ["--report", "--report-wide", "--no-dns", "--show-ips", "-c", &rounds.to_string()].map(String::from).to_vec();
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
    Ok((a, rounds))
}

pub async fn mtr(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if !have(MTR) {
        return html(page(&ctx, &["Diagnostics", "mtr"], not_installed("mtr-tiny", "mtr")));
    }
    let rounds = fget(&f, "count").parse::<u32>().unwrap_or(10).clamp(1, 60);
    let mut out = String::new();
    if !f.is_empty() {
        out = match mtr_args(&f) {
            Err(e) => e,
            Ok((a, n)) => tokio::task::spawn_blocking(move || run("mtr", &a.iter().map(String::as_str).collect::<Vec<_>>(), u64::from(n) + 30)).await.unwrap_or_default(),
        };
    }
    let extra = number_field("Rounds", "count", rounds, "Probes per hop, one per second: 1 to 60.");
    let body = html! {
        (trace_tabs("/diagnostics/mtr"))
        (tool_form(&c, &f, "/diagnostics/mtr", Some("/diagnostics/mtr/stream"), extra))
        div.alert.alert-danger data-stream-err hidden { }
        // Filled once a second while mtr runs (static/app.js); without scripts the form
        // posts and the report below shows when mtr is done.
        section.panel hidden {
            div.panel-heading { h2 { "Route" } span.live-note.muted data-mtr-note {} }
            div.panel-body.flush {
                table.table.no-stack data-nosort {
                    thead { tr { th { "Hop" } th { "Address" } th { "Loss" } th { "Sent" } th { "Last" } th { "Average" } th { "Best" } th { "Worst" } th { "Std. dev." } } }
                    tbody data-stream-out="mtr" {}
                }
            }
        }
        @if !out.is_empty() { (panel_flush("Report", html! { pre.code { (out) } })) }
        p.help { "mtr sends probes to every hop on the way, round after round; the table updates every second. Loss is the share of probes a hop did not answer: loss at one hop only, with none further on, is usually a router that rate-limits its answers, not real loss. Last, Average, Best and Worst are round-trip times in milliseconds; Std. dev. is their spread." }
    };
    html(page(&ctx, &["Diagnostics", "mtr"], body))
}

/// Per-hop statistics from `mtr --raw` events, as mtr's report shows them.
#[derive(Default)]
pub struct MtrStats {
    /// Per hop (index = hop - 1): address, probes sent (seq -> when), replies (seq -> µs).
    hops: Vec<(String, HashMap<u64, std::time::Instant>, HashMap<u64, u64>)>,
}

impl MtrStats {
    fn hop(&mut self, pos: usize) -> &mut (String, HashMap<u64, std::time::Instant>, HashMap<u64, u64>) {
        while self.hops.len() <= pos {
            self.hops.push(Default::default());
        }
        &mut self.hops[pos]
    }

    /// One raw line: "x POS SEQ" (sent), "h POS ADDR" (host), "p POS USEC SEQ" (reply).
    pub fn line(&mut self, l: &str, now: std::time::Instant) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok());
        match (f.first().copied(), n(1)) {
            (Some("x"), Some(pos)) if pos < 64 => {
                if let Some(seq) = n(2) {
                    self.hop(pos as usize).1.insert(seq, now);
                }
            }
            (Some("h"), Some(pos)) if pos < 64 => {
                if let Some(a) = f.get(2) {
                    self.hop(pos as usize).0 = a.to_string();
                }
            }
            (Some("p"), Some(pos)) if pos < 64 => {
                if let (Some(us), Some(seq)) = (n(2), n(3)) {
                    self.hop(pos as usize).2.insert(seq, us);
                }
            }
            _ => {}
        }
    }

    /// The table so far. A probe counts as lost once it is `grace` old without a reply
    /// (at the end: any probe without one).
    pub fn snapshot(&self, now: std::time::Instant, grace: std::time::Duration, done: bool) -> serde_json::Value {
        let mut last = self.hops.iter().rposition(|h| !h.0.is_empty()).map(|i| i + 1).unwrap_or(0);
        // Probes sent past the destination get its answer too: the table ends at its first row.
        if last > 0 {
            let dest = &self.hops[last - 1].0;
            last = self.hops.iter().position(|h| &h.0 == dest).map(|i| i + 1).unwrap_or(last);
        }
        let hops: Vec<serde_json::Value> = self.hops[..last]
            .iter()
            .enumerate()
            .map(|(i, (addr, sent, replies))| {
                let settled = sent.iter().filter(|(seq, t)| done || replies.contains_key(seq) || now.duration_since(**t) >= grace).count();
                let got: Vec<f64> = replies.values().map(|us| *us as f64 / 1000.0).collect();
                let lost = settled.saturating_sub(replies.len().min(settled));
                let ms = |v: f64| (v * 10.0).round() / 10.0;
                let (avg, best, worst, sd) = if got.is_empty() {
                    (None, None, None, None)
                } else {
                    let avg = got.iter().sum::<f64>() / got.len() as f64;
                    let sd = (got.iter().map(|x| (x - avg).powi(2)).sum::<f64>() / got.len() as f64).sqrt();
                    (Some(ms(avg)), Some(ms(got.iter().cloned().fold(f64::MAX, f64::min))), Some(ms(got.iter().cloned().fold(0.0, f64::max))), Some(ms(sd)))
                };
                let last_ms = replies.iter().max_by_key(|(seq, _)| **seq).map(|(_, us)| ms(*us as f64 / 1000.0));
                serde_json::json!({
                    "hop": i + 1,
                    "address": if addr.is_empty() { None } else { Some(addr) },
                    "sent": settled,
                    "loss": if settled == 0 { 0.0 } else { (lost as f64 * 1000.0 / settled as f64).round() / 10.0 },
                    "last": last_ms, "avg": avg, "best": best, "worst": worst, "stdev": sd,
                })
            })
            .collect();
        serde_json::json!({ "hops": hops, "done": done })
    }
}

/// mtr as it runs: one JSON line per second with the whole table,
/// {"hops":[{"hop":1,"address":"10.0.2.2","sent":3,"loss":0.0,"last":0.5,"avg":..,"best":..,"worst":..,"stdev":..}],"done":false},
/// the last with "done": true; or {"error":"..."}.
pub async fn mtr_stream(Form(f): Form<F>) -> Response {
    use tokio::io::AsyncBufReadExt;
    let (mut a, rounds) = match mtr_args(&f) {
        Ok(x) => x,
        Err(e) => return (axum::http::StatusCode::BAD_REQUEST, e).into_response(),
    };
    // Raw events instead of the report printed at the end.
    a.retain(|x| x != "--report" && x != "--report-wide" && x != "--show-ips");
    a.insert(0, "--raw".into());
    let (tx, rx) = tokio::sync::mpsc::channel::<axum::body::Bytes>(16);
    tokio::spawn(async move {
        let line = |v: serde_json::Value| axum::body::Bytes::from(format!("{v}\n"));
        let child = tokio::process::Command::new("mtr").args(&a).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = tx.send(line(serde_json::json!({ "error": format!("mtr: {e}") }))).await;
                return;
            }
        };
        let mut out = tokio::io::BufReader::new(child.stdout.take().expect("piped")).lines();
        let mut err = child.stderr.take().expect("piped");
        let mut stats = MtrStats::default();
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(rounds) + 30);
        let grace = std::time::Duration::from_secs(2);
        loop {
            tokio::select! {
                l = out.next_line() => match l {
                    Ok(Some(l)) => stats.line(&l, std::time::Instant::now()),
                    _ => break,
                },
                _ = tick.tick() => {
                    if tx.send(line(stats.snapshot(std::time::Instant::now(), grace, false))).await.is_err() {
                        return; // the browser went away; kill_on_drop stops mtr
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        let _ = child.kill().await;
        let snap = stats.snapshot(std::time::Instant::now(), grace, true);
        if snap["hops"].as_array().is_none_or(|h| h.is_empty()) {
            let mut e = String::new();
            let _ = tokio::io::AsyncReadExt::read_to_string(&mut err, &mut e).await;
            let msg = e.lines().find(|l| !l.trim().is_empty()).unwrap_or("mtr got no answers.").trim().to_string();
            let _ = tx.send(line(serde_json::json!({ "error": msg }))).await;
        } else {
            let _ = tx.send(line(snap)).await;
        }
    });
    super::diag::stream_body(rx, "application/x-ndjson")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtr_raw() {
        let t0 = std::time::Instant::now();
        let mut m = MtrStats::default();
        for l in ["x 0 33000", "h 0 10.0.2.2", "p 0 512 33000", "x 1 33001", "x 1 33002", "h 1 192.0.2.1", "p 1 9000 33001", "x 0 33003", "p 0 1500 33003"] {
            m.line(l, t0);
        }
        // Hop 2's second probe is still in flight: not lost yet.
        let s = m.snapshot(t0, std::time::Duration::from_secs(2), false);
        assert_eq!(s["hops"][0]["sent"], 2);
        assert_eq!(s["hops"][0]["loss"], 0.0);
        assert_eq!(s["hops"][0]["best"], 0.5);
        assert_eq!(s["hops"][0]["last"], 1.5);
        assert_eq!(s["hops"][1]["sent"], 1);
        assert_eq!(s["hops"][1]["address"], "192.0.2.1");
        // At the end it is lost.
        // A probe past the destination answers from it: no extra row.
        m.line("x 2 33004", t0);
        m.line("h 2 192.0.2.1", t0);
        let s = m.snapshot(t0, std::time::Duration::from_secs(2), true);
        assert_eq!(s["hops"].as_array().unwrap().len(), 2);
        assert_eq!(s["hops"][1]["sent"], 2);
        assert_eq!(s["hops"][1]["loss"], 50.0);
        assert_eq!(s["done"], true);
    }
}

// ---------- Diagnostics > Throughput ----------

/// The iperf3 client's arguments from the form, or an error message.
fn client_args(f: &F) -> std::result::Result<(Vec<String>, u64), String> {
    let host = fget(f, "host");
    if !valid_host(&host) {
        return Err("Invalid server.".into());
    }
    let port = fget(f, "port").parse::<u16>().unwrap_or(5201);
    if port == 0 {
        return Err("Invalid port.".into());
    }
    let secs = fget(f, "secs").parse::<u64>().unwrap_or(10).clamp(3, 60);
    let mut a: Vec<String> = vec!["-c".into(), host, "-p".into(), port.to_string(), "-t".into(), secs.to_string(), "--forceflush".into(), "-f".into(), "m".into()];
    match fget(f, "direction").as_str() {
        "down" => a.push("-R".into()),
        "both" => a.push("--bidir".into()),
        _ => {}
    }
    match fget(f, "family").as_str() {
        "4" => a.push("-4".into()),
        "6" => a.push("-6".into()),
        _ => {}
    }
    if fget(f, "streams").parse::<u8>().is_ok_and(|n| n > 1) {
        a.extend(["-P".to_string(), fget(f, "streams").parse::<u8>().unwrap_or(1).clamp(1, 8).to_string()]);
    }
    Ok((a, secs))
}

/// The interfaces a test server may listen on: enabled, not WAN.
fn server_ifaces(c: &Config) -> Vec<(String, String)> {
    c.lans().map(|i| (i.device.clone(), format!("{} ({})", i.label(), i.device))).collect()
}

fn server_secs(f: &F) -> u64 {
    fget(f, "secs").parse::<u64>().unwrap_or(120).clamp(30, 600)
}

pub async fn throughput(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if !have(IPERF3) {
        return html(page(&ctx, &["Diagnostics", "Throughput"], not_installed("iperf3", "The throughput test")));
    }
    let mut out = String::new();
    if !f.is_empty() && fget(&f, "mode") != "server" {
        out = match client_args(&f) {
            Err(e) => e,
            Ok((a, secs)) => tokio::task::spawn_blocking(move || run("iperf3", &a.iter().map(String::as_str).collect::<Vec<_>>(), secs + 20)).await.unwrap_or_default(),
        };
    }
    let ifaces = server_ifaces(&c);
    let dir = [("up", "Upload: the firewall sends"), ("down", "Download: the server sends"), ("both", "Both directions at once")];
    let body = html! {
        form method="post" action="/diagnostics/throughput" data-busy="Running…" data-stream="/diagnostics/throughput/stream" {
            input type="hidden" name="mode" value="client";
            (panel("Test Against a Server", html! {
                p.panel-note { "The firewall connects to an iperf3 server (a machine running " span.mono { "iperf3 -s" } ", or a public server) and measures the throughput between them." }
                (text_field("Server", "host", &fget(&f, "host"), "Host name or IP address of the iperf3 server."))
                (number_field("Port", "port", fget(&f, "port").parse::<u16>().unwrap_or(5201), "5201 unless the server uses another."))
                (select_field("Direction", "direction", &fget(&f, "direction"), &dir, ""))
                (number_field("Seconds", "secs", fget(&f, "secs").parse::<u64>().unwrap_or(10).clamp(3, 60), "3 to 60."))
                (number_field("Parallel streams", "streams", fget(&f, "streams").parse::<u8>().unwrap_or(1).clamp(1, 8), "1 to 8; more streams can fill a fast link."))
                (select_field("IP version", "family", &fget(&f, "family"), &fam_opts(), ""))
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Run" } }
        }
        form method="post" action="/diagnostics/throughput" data-busy="Waiting for a test…" data-stream="/diagnostics/throughput/server" {
            input type="hidden" name="mode" value="server";
            (panel("Be the Server", html! {
                p.panel-note {
                    "The firewall waits for one test from a machine on a LAN: run " span.mono { "iperf3 -c <firewall address>" } " there. "
                    "Port 5201 (TCP and UDP) is opened on the chosen interface only while it waits; it closes after the test or when the time runs out. "
                    "This measures the machine's connection to the firewall, not to the internet."
                }
                @if ifaces.is_empty() { div.alert.alert-warning { "No LAN interface is enabled." } }
                @else {
                    (select_field("Interface", "device", &fget(&f, "device"), &as_opts(&ifaces), ""))
                    (number_field("Wait at most", "secs", server_secs(&f), "Seconds, 30 to 600."))
                }
            }))
            div.form-actions { button.btn.btn-primary type="submit" disabled[ifaces.is_empty()] { "Start server" } }
        }
        (result_panel(&out))
        p.help { "Results are in Mbit/s. Retr counts TCP retransmissions, a sign of loss. The firewall's own processor can limit the result: a test through the firewall, between two other machines, measures routing instead." }
    };
    html(page(&ctx, &["Diagnostics", "Throughput"], body))
}

pub async fn throughput_stream(Form(f): Form<F>) -> Response {
    match client_args(&f) {
        Ok((a, secs)) => stream("iperf3", a, secs + 20),
        Err(e) => (axum::http::StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// The server runs as root (it opens the port in the firewall): `vsfw throughput server`.
pub async fn throughput_server(State(st): State<S>, Form(f): Form<F>) -> Response {
    let dev = fget(&f, "device");
    let c = st.config().await;
    if !server_ifaces(&c).iter().any(|(d, _)| *d == dev) {
        return (axum::http::StatusCode::BAD_REQUEST, "Choose a LAN interface.").into_response();
    }
    let secs = server_secs(&f);
    let exe = "/usr/sbin/vsfw";
    let args: Vec<String> = ["-n", exe, "throughput", "server", "--device", &dev, "--secs", &secs.to_string()].map(String::from).to_vec();
    stream("sudo", args, secs + 15)
}

// ---------- Status > Network Ports ----------

struct Port {
    dev: String,
    label: String,
    sys: HashMap<&'static str, String>,
    stats: Vec<(&'static str, u64)>,
    driver: String,
    info: String,
    link: String,
    driver_stats: String,
}

const STATS: &[(&str, &str)] = &[
    ("rx_bytes", "Received bytes"),
    ("tx_bytes", "Sent bytes"),
    ("rx_errors", "Receive errors"),
    ("tx_errors", "Send errors"),
    ("rx_dropped", "Received, dropped"),
    ("tx_dropped", "Send, dropped"),
    ("rx_crc_errors", "CRC errors"),
    ("collisions", "Collisions"),
];

fn sysfs(dev: &str, f: &str) -> String {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/{f}")).unwrap_or_default().trim().to_string()
}

/// The network cards: devices backed by hardware (or a virtual machine's device).
fn ports(c: &Config) -> Vec<Port> {
    let mut devs: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| std::path::Path::new(&format!("/sys/class/net/{n}/device")).exists()).collect())
        .unwrap_or_default();
    devs.sort();
    let eth = have(ETHTOOL);
    devs.into_iter()
        .map(|dev| {
            let label = c.interfaces.iter().filter(|i| i.device == dev).map(|i| i.label()).collect::<Vec<_>>().join(", ");
            let mut sys = HashMap::new();
            for k in ["operstate", "carrier", "speed", "duplex", "mtu", "address"] {
                sys.insert(k, sysfs(&dev, k));
            }
            let stats = STATS.iter().filter_map(|(k, _)| sysfs(&dev, &format!("statistics/{k}")).parse::<u64>().ok().map(|v| (*k, v))).collect();
            let driver = std::fs::read_link(format!("/sys/class/net/{dev}/device/driver")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or_default();
            let (info, link, driver_stats) = if eth {
                (run(ETHTOOL, &["-i", &dev], 5), ethtool_link(&run(ETHTOOL, &[&dev], 5)), run(ETHTOOL, &["-S", &dev], 5))
            } else {
                Default::default()
            };
            Port { dev, label, sys, stats, driver, info, link, driver_stats }
        })
        .collect()
}

/// `ethtool <dev>` without the lines an unprivileged run cannot read.
fn ethtool_link(out: &str) -> String {
    out.lines().filter(|l| !l.contains("Operation not permitted") && !l.starts_with("Settings for")).map(|l| l.trim_start_matches('\t')).collect::<Vec<_>>().join("\n")
}

fn info_field(info: &str, key: &str) -> String {
    info.lines().find_map(|l| l.strip_prefix(&format!("{key}: "))).unwrap_or("").trim().to_string()
}

fn speed(p: &Port) -> String {
    match p.sys.get("speed").and_then(|s| s.parse::<i64>().ok()) {
        Some(s) if s >= 1000 && s % 1000 == 0 => format!("{} Gbit/s", s / 1000),
        Some(s) if s > 0 => format!("{s} Mbit/s"),
        _ => "unknown".into(),
    }
}

fn ports_page(list: &[Port]) -> Markup {
    let eth = have(ETHTOOL);
    html! {
        @if !eth {
            div.alert.alert-info {
                "Firmware versions, supported link modes and driver statistics need the " span.mono { "ethtool" } " package. "
                a href="/system/packages" { "System > Packages" }
            }
        }
        (panel_flush("Network Ports", html! {
            table.table.align-top {
                thead { tr { th { "Port" } th { "Link" } th { "Driver" } th { "Counters" } } }
                tbody {
                    @if list.is_empty() { (empty_row(4, "No network cards found.")) }
                    @for p in list {
                        @let up = p.sys.get("carrier").map(String::as_str) == Some("1");
                        tr {
                            td.nowrap {
                                strong.mono { (p.dev) }
                                @if !p.label.is_empty() { br; (p.label) }
                                br; span.mono.muted.small { (p.sys.get("address").map(String::as_str).unwrap_or("")) }
                            }
                            td.nowrap {
                                @if up { span.badge.badge-ok { "up" } } @else { span.badge.badge-bad { "no link" } }
                                @if up {
                                    br; (speed(p))
                                    @let d = p.sys.get("duplex").map(String::as_str).unwrap_or("");
                                    @if !d.is_empty() && d != "unknown" { ", " (d) " duplex" }
                                }
                                br; span.muted.small { "MTU " (p.sys.get("mtu").map(String::as_str).unwrap_or("")) }
                            }
                            td {
                                span.mono { (p.driver) }
                                @if eth {
                                    @let fw = info_field(&p.info, "firmware-version");
                                    @let ver = info_field(&p.info, "version");
                                    @let bus = info_field(&p.info, "bus-info");
                                    @if !ver.is_empty() { " " span.muted.small { (ver) } }
                                    @if !fw.is_empty() && fw != "N/A" { br; span.small { "Firmware " (fw) } }
                                    @if !bus.is_empty() { br; span.mono.muted.small { (bus) } }
                                }
                            }
                            td {
                                table.counters {
                                    @for (k, v) in &p.stats {
                                        @let name = STATS.iter().find(|s| s.0 == *k).map(|s| s.1).unwrap_or(k);
                                        @if k.ends_with("bytes") || *v > 0 {
                                            tr { td.muted { (name) } td.mono { (if k.ends_with("bytes") { super::usage::bytes(*v) } else { v.to_string() }) } }
                                        }
                                    }
                                }
                                @if eth && !p.link.trim().is_empty() {
                                    details { summary { "Link modes" } pre.code.small { (p.link) } }
                                }
                                @if eth && !p.driver_stats.trim().is_empty() && !p.driver_stats.contains("no stats available") {
                                    details { summary { "Driver statistics" } pre.code.small { (p.driver_stats) } }
                                }
                            }
                        }
                    }
                }
            }
        }))
        p.help { "Counters run from the last start of the firewall (or of the driver). Errors and drops that keep growing point at a cable, a port or a duplex mismatch. Virtual machines' cards often report no speed." }
    }
}

pub async fn network_ports(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let body = tokio::task::spawn_blocking(move || ports_page(&ports(&c))).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Network Ports"], body))
}
