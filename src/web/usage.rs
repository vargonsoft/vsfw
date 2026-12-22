//! Status > Client Usage: which clients used the most internet traffic in the last
//! hour, day, week or month (counted by the vsfw-usage service, src/usage.rs).

use super::ui::*;
use super::*;
use crate::model::*;
use crate::usage::{RANGES, Usage};
use axum::Extension;
use axum::extract::Query;
use maud::{Markup, html};
use std::collections::HashMap;

/// IPv4 addresses before IPv6, else in the same order: tables sort by the first.
fn v4_first<'a>(addrs: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = addrs.collect();
    v.sort_by_key(|a| a.contains(':'));
    v
}

const HERE: &str = "/status/usage";

/// Bytes in binary units, as the other pages show sizes.
pub fn bytes(n: u64) -> String {
    const U: &[&str] = &["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    loop {
        v /= 1024.0;
        if v < 1024.0 || i == U.len() - 1 {
            break;
        }
        i += 1;
    }
    if v < 10.0 { format!("{v:.2} {}", U[i]) } else if v < 100.0 { format!("{v:.1} {}", U[i]) } else { format!("{v:.0} {}", U[i]) }
}

/// Names for MAC addresses: those entered on Status > Devices, static DHCP mappings
/// (host name or description), then current leases.
fn names(c: &Config) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let leases = std::fs::read_to_string(super::leases::LEASE_FILE).unwrap_or_default();
    for l in super::leases::parse_leases(&leases) {
        if !l.v6 && !l.hostname.is_empty() {
            m.insert(l.id.to_ascii_lowercase(), l.hostname);
        }
    }
    for d in &c.dhcp4 {
        for s in &d.static_maps {
            let n = if !s.hostname.is_empty() { &s.hostname } else { &s.description };
            if !n.is_empty() {
                m.insert(s.mac.to_ascii_lowercase(), n.clone());
            }
        }
    }
    for d in c.devices.iter().filter(|d| !d.name.is_empty()) {
        m.insert(d.mac.to_ascii_lowercase(), d.name.clone());
    }
    m
}

fn body(c: &Config, range: &str) -> Markup {
    let (id, label, secs) = RANGES.iter().find(|r| r.0 == range).copied().unwrap_or(RANGES[1]);
    let u = Usage::load(&crate::usage::usage_file());
    let now = crate::apply::now();
    let rows = u.totals(secs, now);
    let names = names(c);
    let (all_dn, all_up) = rows.iter().fold((0, 0), |(a, b), r| (a + r.2, b + r.3));
    let top = rows.first().map(|r| r.2 + r.3).unwrap_or(0).max(1);
    let tabs_list: Vec<(&str, String)> = RANGES.iter().map(|r| (r.1, format!("{HERE}?range={}", r.0))).collect();
    let tab_refs: Vec<(&str, &str)> = tabs_list.iter().map(|(l, h)| (*l, h.as_str())).collect();
    let active = format!("{HERE}?range={id}");
    let running = u.updated > 0 && now.saturating_sub(u.updated) < 300;
    html! {
        (tabs(&tab_refs, &active))
        p.lead {
            "Traffic between each device and the internet (the WAN interfaces), counted by the firewall. "
            "A device's addresses (IPv4 and IPv6) add up under its MAC address; VPN peers show by address. "
            @if label == RANGES[0].1 { "The last hour is counted by the minute." } @else { "Longer ranges are counted by the hour, the current hour included." }
        }
        @if !running {
            div.alert.alert-warning {
                @if c.wans().next().is_none() { "No WAN interface is assigned, so nothing is counted." }
                @else if u.updated == 0 { "No usage has been counted yet. Counting starts once the configuration is applied (service vsfw-usage); the first totals appear after a minute." }
                @else { "The counts are not current: service vsfw-usage last saved them " (super::backup::when(u.updated)) ". See Status > Services." }
            }
        }
        (panel(&format!("All clients: {label}"), html! {
            div.traffic-chart data-src={ (HERE) "/data?range=" (id) } data-range=(id) data-names="Download,Upload" aria-label="Internet traffic of all clients" {}
            p.help { "Average rate " @if secs <= 3600 { "each minute" } @else { "each hour" } ": download (to the client) and upload. "
                "Each device's own graph is in its row; select the row for a larger one, under it." }
        }))
        (panel_flush(&format!("{label}: {} down, {} up", bytes(all_dn), bytes(all_up)), html! {
            table.table {
                thead { tr { th { "Device" } th { "Addresses" } th { "Download" } th { "Upload" } th { "Total" } th.w-bar { "Share" } th.w-spark { "Graph" } } }
                tbody {
                    @if rows.is_empty() { (empty_row(7, "No traffic counted in this period.")) }
                    @for (key, d, dn, up) in &rows {
                        @let name = names.get(&d.mac).cloned().unwrap_or_default();
                        @let src = format!("{HERE}/data?range={id}&device={}", super::leases::enc(key));
                        @let who = if name.is_empty() { key.trim_start_matches("ip ").to_string() } else { name.clone() };
                        tr.usage-row data-graph=(src) data-range=(id) data-who=(who) tabindex="0" aria-expanded="false" title="Select for a larger graph" {
                            td data-sort=(if name.is_empty() { key.to_string() } else { name.to_lowercase() }) {
                                @if !name.is_empty() { (name) br; }
                                @if !d.mac.is_empty() { span.mono.small.muted { (super::maclookup::link(&d.mac)) } } @else if name.is_empty() { span.muted { "VPN or other routed client" } }
                            }
                            td.mono.small {
                                @let addrs = v4_first(d.addrs.iter().rev().map(|a| a.0.as_str()));
                                @for (i, a) in addrs.iter().take(3).enumerate() { @if i > 0 { br; } (a) }
                                // The rest on a click (no script needed).
                                @if addrs.len() > 3 {
                                    details.addr-more {
                                        summary { "and " (addrs.len() - 3) " more" }
                                        @for (i, a) in addrs.iter().skip(3).enumerate() { @if i > 0 { br; } (a) }
                                    }
                                }
                            }
                            td data-sort=(dn) { (bytes(*dn)) }
                            td data-sort=(up) { (bytes(*up)) }
                            td data-sort=(dn + up) { strong { (bytes(dn + up)) } }
                            td.w-bar data-sort=(dn + up) {
                                div.usage-bar title={ (format!("{:.1}", (dn + up) as f64 * 100.0 / (all_dn + all_up).max(1) as f64)) "% of all traffic" } {
                                    span.dn style={ "width:" (format!("{:.1}", *dn as f64 * 100.0 / top as f64)) "%" } {}
                                    span.up style={ "width:" (format!("{:.1}", *up as f64 * 100.0 / top as f64)) "%" } {}
                                }
                            }
                            td.w-spark { (spark(&u.series(Some(key.as_str()), secs, now).1)) }
                        }
                    }
                }
            }
        }))
        @if u.updated > 0 { p.help { "Updated once a minute; last " (super::backup::when(u.updated)) ". Traffic between local networks is not counted." } }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>, Query(q): Query<F>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let range = q.get("range").cloned().unwrap_or_else(|| "day".into());
    let b = tokio::task::spawn_blocking(move || body(&c, &range)).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Client Usage"], b))
}

/// A small graph of one device's series (download filled, upload as a line), scaled to
/// its own peak; at most 96 points (neighbors summed).
fn spark(pts: &[(u64, f64, f64)]) -> Markup {
    const W: f64 = 120.0;
    const H: f64 = 26.0;
    let per = pts.len().div_ceil(96).max(1);
    let v: Vec<(f64, f64)> = pts.chunks(per).map(|c| (c.iter().map(|p| p.1).sum::<f64>() / c.len() as f64, c.iter().map(|p| p.2).sum::<f64>() / c.len() as f64)).collect();
    let max = v.iter().map(|p| p.0.max(p.1)).fold(0.0, f64::max);
    if v.len() < 2 || max <= 0.0 {
        return html! {};
    }
    let x = |i: usize| i as f64 * W / (v.len() - 1) as f64;
    let y = |a: f64| H - 1.0 - a / max * (H - 2.0);
    let line = |k: usize| v.iter().enumerate().map(|(i, p)| format!("{}{:.1} {:.1}", if i == 0 { "M" } else { "L" }, x(i), y(if k == 0 { p.0 } else { p.1 }))).collect::<String>();
    let dn = line(0);
    html! {
        svg.spark viewBox={ "0 0 " (W) " " (H) } preserveAspectRatio="none" aria-hidden="true" {
            path.spark-dn d={ (dn) "L" (W) " " (H) "L0 " (H) "Z" } {}
            path.spark-up d=(line(1)) {}
        }
    }
}

/// The graph's data: {step, points: [[time, download, upload]]} in bits per second.
pub async fn data(Query(q): Query<F>) -> Response {
    let secs = RANGES.iter().find(|r| Some(r.0) == q.get("range").map(String::as_str)).map(|r| r.2).unwrap_or(RANGES[1].2);
    let device = q.get("device").cloned();
    let body = tokio::task::spawn_blocking(move || {
        let u = Usage::load(&crate::usage::usage_file());
        let (step, pts) = u.series(device.as_deref(), secs, crate::apply::now());
        serde_json::json!({ "step": step, "zero": true, "points": pts.iter().map(|p| [p.0 as f64, p.1.round(), p.2.round()]).collect::<Vec<_>>() }).to_string()
    })
    .await
    .unwrap_or_default();
    ([(axum::http::header::CONTENT_TYPE, "application/json"), (axum::http::header::CACHE_CONTROL, "no-store")], body).into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn byte_units() {
        assert_eq!(super::bytes(512), "512 B");
        assert_eq!(super::bytes(1536), "1.50 KiB");
        assert_eq!(super::bytes(50 * 1048576), "50.0 MiB");
        assert_eq!(super::bytes(300 * 1073741824), "300 GiB");
    }
}
