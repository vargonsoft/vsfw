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
    let extra = number_field("Rounds", "count", rounds, "Probes per hop, one per second: 1 to 60. The report shows when all rounds are done.");
    let body = html! {
        (trace_tabs("/diagnostics/mtr"))
        (tool_form(&c, &f, "/diagnostics/mtr", Some("/diagnostics/mtr/stream"), extra))
        (result_panel(&out))
        p.help { "mtr sends probes to every hop on the way, round after round. Loss% is the share of probes a hop did not answer: loss at one hop only, with none further on, is usually a router that rates-limits its answers, not real loss. Avg, Best and Wrst are round-trip times in milliseconds; StDev is their spread." }
    };
    html(page(&ctx, &["Diagnostics", "mtr"], body))
}

pub async fn mtr_stream(Form(f): Form<F>) -> Response {
    match mtr_args(&f) {
        Ok((a, n)) => stream("mtr", a, u64::from(n) + 30),
        Err(e) => (axum::http::StatusCode::BAD_REQUEST, e).into_response(),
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
