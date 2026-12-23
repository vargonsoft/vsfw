//! Interfaces > Wireless: WiFi radios as access points, and their networks (SSIDs).

use super::ui::*;
use super::*;
use crate::model::*;
use axum::Extension;
use axum::extract::Path;
use maud::{Markup, PreEscaped, html};

const BASE: &str = "/interfaces/wireless";

/// A WiFi card found on this system.
#[derive(Default, Clone)]
pub struct Card {
    pub device: String,
    pub phy: String,
    /// "2.4 GHz", "5 GHz", "6 GHz".
    pub bands: Vec<&'static str>,
    pub ap: bool,
    pub wifi6: bool,
    /// Detects radar as an access point: needed for 5 GHz channels 52 to 144 and 160 MHz.
    pub radar: bool,
    pub driver: String,
}

impl Card {
    /// Why the card cannot serve this radio, if it cannot.
    pub fn refuses(&self, r: &Radio) -> Option<String> {
        let dfs = r.band == "5g" && (matches!(r.channel, 52..=144) || r.width == 160);
        (r.enabled && !r.is_client() && self.ap && !self.radar && dfs).then(|| {
            format!("{} cannot detect radar, which 5 GHz channels 52 to 144 and 160 MHz require. Choose channel 36 to 48 or 149 to 165, with at most 80 MHz.", self.device)
        })
    }
}

/// `iw phy X info`: bands, access point mode, WiFi 6, radar detection (listed in the
/// interface combinations of cards that have it).
pub fn parse_phy_info(text: &str) -> (Vec<&'static str>, bool, bool, bool) {
    let mut bands = vec![];
    let (mut in_modes, mut ap, mut he) = (false, false, false);
    let radar = text.contains("radar detect widths");
    for line in text.lines() {
        let t = line.trim();
        match t {
            "Band 1:" => bands.push("2.4 GHz"),
            "Band 2:" => bands.push("5 GHz"),
            "Band 4:" => bands.push("6 GHz"),
            _ => {}
        }
        if t.starts_with("HE Iftypes") {
            he = true;
        }
        if t == "Supported interface modes:" {
            in_modes = true;
            continue;
        }
        if in_modes {
            if let Some(m) = t.strip_prefix("* ") {
                if m == "AP" {
                    ap = true;
                }
            } else {
                in_modes = false;
            }
        }
    }
    (bands, ap, he, radar)
}

/// The WiFi cards: devices with a `wireless` directory that are not a network's extra device.
pub fn cards(c: &Config) -> Vec<Card> {
    let extra = |d: &str| c.wifi.radios.iter().any(|r| r.networks.iter().skip(1).any(|s| s.device == d));
    let mut v = vec![];
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let dev = e.file_name().to_string_lossy().to_string();
        if !e.path().join("wireless").exists() || extra(&dev) {
            continue;
        }
        v.push(card(&dev, &e.path()));
    }
    v.sort_by(|a, b| a.device.cmp(&b.device));
    v
}

fn card(dev: &str, path: &std::path::Path) -> Card {
    let phy = std::fs::read_to_string(path.join("phy80211/name")).unwrap_or_default().trim().to_string();
    let driver = std::fs::read_link(path.join("device/driver")).ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or_default();
    let info = std::process::Command::new("iw").args(["phy", &phy, "info"]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    let (bands, ap, wifi6, radar) = parse_phy_info(&info);
    Card { device: dev.to_string(), phy, bands, ap, wifi6, radar, driver }
}

/// The card behind a device, when the system has it and iw describes it.
fn card_of(dev: &str) -> Option<Card> {
    let p = std::path::Path::new("/sys/class/net").join(dev);
    p.join("wireless").exists().then(|| card(dev, &p)).filter(|k| !k.bands.is_empty())
}

/// A client card's connection, from `iw dev X link` (needs no root).
#[derive(Default, Clone)]
pub struct Link {
    pub connected: bool,
    pub ssid: String,
    pub signal: String,
    pub bitrate: String,
    pub freq: String,
}

pub fn parse_link(text: &str) -> Link {
    let mut l = Link { connected: text.starts_with("Connected to"), ..Default::default() };
    for line in text.lines().map(str::trim) {
        if let Some((k, v)) = line.split_once(": ") {
            match k {
                "SSID" => l.ssid = v.to_string(),
                "signal" => l.signal = v.to_string(),
                "tx bitrate" => l.bitrate = v.split_whitespace().take(2).collect::<Vec<_>>().join(" "),
                "freq" => l.freq = v.split('.').next().unwrap_or(v).to_string(),
                _ => {}
            }
        }
    }
    l
}

fn link(dev: &str) -> Link {
    let o = std::process::Command::new("iw").args(["dev", dev, "link"]).output();
    parse_link(&o.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default())
}

/// A client connected to one of the access point's networks, from `iw dev X station dump`.
#[derive(Default, Clone, Debug, PartialEq)]
pub struct Station {
    pub device: String,
    pub mac: String,
    pub signal: String,
    pub bitrate: String,
    /// Seconds.
    pub connected: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn parse_stations(dev: &str, text: &str) -> Vec<Station> {
    let mut out: Vec<Station> = vec![];
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Station ") {
            out.push(Station { device: dev.to_string(), mac: rest.split_whitespace().next().unwrap_or("").to_ascii_lowercase(), ..Default::default() });
            continue;
        }
        let (Some(st), Some((k, v))) = (out.last_mut(), line.trim().split_once(':')) else { continue };
        let v = v.trim();
        let num = || v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
        match k {
            "signal" => st.signal = v.split_whitespace().take(1).chain(["dBm"]).collect::<Vec<_>>().join(" "),
            "tx bitrate" => st.bitrate = v.split_whitespace().take(2).collect::<Vec<_>>().join(" "),
            "connected time" => st.connected = num(),
            "rx bytes" => st.rx_bytes = num(),
            "tx bytes" => st.tx_bytes = num(),
            _ => {}
        }
    }
    out
}

/// Every client connected to the access points now.
pub fn all_stations(c: &Config) -> Vec<Station> {
    stations(c)
}

fn stations(c: &Config) -> Vec<Station> {
    let mut out = vec![];
    for r in c.wifi.radios.iter().filter(|r| r.enabled && !r.is_client()) {
        for n in r.networks.iter().filter(|n| n.enabled) {
            if let Ok(o) = std::process::Command::new("iw").args(["dev", &n.device, "station", "dump"]).output() {
                out.extend(parse_stations(&n.device, &String::from_utf8_lossy(&o.stdout)));
            }
        }
    }
    out
}

fn duration(s: u64) -> String {
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        3600..86400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86400, s % 86400 / 3600),
    }
}

fn bytes(b: u64) -> String {
    match b {
        0..1_000_000 => format!("{:.1} kB", b as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", b as f64 / 1e6),
        _ => format!("{:.2} GB", b as f64 / 1e9),
    }
}

/// What uses a network's device: an interface or a bridge.
fn used_by(c: &Config, dev: &str) -> Markup {
    if let Some(i) = c.interfaces.iter().find(|i| i.device == dev) {
        return html! { a href={ "/interfaces/" (i.id) } { (i.label()) } };
    }
    if let Some(b) = c.bridges.iter().find(|b| b.members.iter().any(|m| m == dev)) {
        return html! { a href="/interfaces/bridges" { "bridge " (b.device) } };
    }
    html! { span.text-warn { "not assigned" } }
}

fn in_use(c: &Config, dev: &str) -> Option<String> {
    if let Some(i) = c.interfaces.iter().find(|i| i.device == dev || i.vlan_parent == dev) {
        return Some(format!("interface {}", i.label()));
    }
    c.bridges.iter().find(|b| b.members.iter().any(|m| m == dev)).map(|b| format!("bridge {}", b.device))
}

fn security_label(s: &str) -> &'static str {
    match s {
        "wpa2-wpa3" => "WPA2/WPA3",
        "wpa3" => "WPA3",
        "wpa2" => "WPA2",
        _ => "Open",
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let c2 = c.clone();
    let (found, hostapd, state, links, needs, stas, leases) = tokio::task::spawn_blocking(move || {
        let links: Vec<(String, Link)> = c2.wifi.radios.iter().filter(|r| r.is_client()).map(|r| (r.device.clone(), link(&r.device))).collect();
        let leases = crate::web::leases::parse_leases(&std::fs::read_to_string(crate::web::leases::LEASE_FILE).unwrap_or_default());
        (cards(&c2), std::path::Path::new("/usr/sbin/hostapd").exists(), crate::packages::service_state("vsfw-hostapd.service"), links, crate::firmware::scan(), stations(&c2), leases)
    })
    .await
    .unwrap_or_default();
    let supplicant = std::path::Path::new("/usr/sbin/wpa_supplicant").exists();
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let drivers = std::path::Path::new(&format!("/usr/lib/modules/{}/kernel/net/mac80211", release.trim())).exists();
    let mut devs: Vec<String> = found.iter().map(|x| x.device.clone()).collect();
    for r in &c.wifi.radios {
        if !devs.contains(&r.device) {
            devs.push(r.device.clone());
        }
    }
    let body = html! {
        p.lead {
            "The firewall's WiFi cards, as access points or as clients. An access point's networks (SSIDs) each have a device of their own, used like a network port: "
            "assign it to an interface for a subnet of its own (a guest network), or add it to a bridge to share a LAN's subnet. "
            "A card in client mode joins another network; assign its device to an interface, normally a WAN."
        }
        @if !drivers {
            div.alert.alert-warning {
                "The running kernel has no WiFi drivers: images before 2026.12.16 left them out. They come with the next kernel update (System > Updates), after a restart."
            }
        }
        @for n in needs.iter().filter(|n| n.missing) {
            div.alert.alert-warning {
                "WiFi card " (n.bus.to_uppercase()) " " span.mono { (n.id) } " (" span.mono { (n.ids) } ", driver " span.mono { (n.module) } ") has no firmware: it shows here once its firmware is installed. "
                a href="/system/packages" { "System > Packages: " (n.package) }
            }
        }
        @if !hostapd && c.wifi.radios.iter().any(|r| !r.is_client()) {
            div.alert.alert-warning { "The access point software is not installed. " a href="/system/packages" { "System > Packages: WiFi access point" } }
        }
        @if !supplicant && c.wifi.radios.iter().any(|r| r.is_client()) {
            div.alert.alert-warning { "The WiFi client software is not installed. " a href="/system/packages" { "System > Packages: WiFi client" } }
        }
        @if c.wifi.radios.iter().any(|r| r.enabled && !r.is_client()) && hostapd {
            @if state == "active" || ctx.dirty {
                p.muted { "Access point service: " strong { (if state.is_empty() { "unknown" } else { &state }) } }
            } @else {
                div.alert.alert-danger { "The access point service is not running (" (state) "): the access points are off. Its messages: " a href="/status/logs/wifi" { "Status > Logs > WiFi" } "." }
            }
        }
        @for (k, r) in found.iter().filter_map(|k| c.wifi.radios.iter().find(|r| r.device == k.device).map(|r| (k, r))) {
            @if let Some(m) = k.refuses(r) { div.alert.alert-danger { (m) } }
        }
        form method="post" {
            (panel("Settings", html! {
                (country_select(&c.wifi.country))
            }))
            div.form-actions { button.btn.btn-primary type="submit" { "Save" } }
        }
        @if devs.is_empty() && !needs.iter().any(|n| n.missing) {
            div.alert.alert-info { "No WiFi card found. A card's driver may need its firmware package; USB adapters and cards passed through to a virtual machine show here once the system sees them." }
        }
        @for dev in &devs {
            @let card = found.iter().find(|x| x.device == *dev);
            @let radio = c.wifi.radios.iter().find(|r| r.device == *dev);
            (panel_flush(&format!("WiFi card {dev}"), html! {
                p.panel-note {
                    @match card {
                        Some(k) => {
                            @if !k.phy.is_empty() { (k.phy) ", " }
                            (if k.driver.is_empty() { "driver unknown" } else { &k.driver }) ", "
                            (if k.bands.is_empty() { "bands unknown (iw is not installed?)".to_string() } else { k.bands.join(" and ") })
                            @if k.wifi6 { ", WiFi 6" }
                            @if k.ap && !k.radar && k.bands.contains(&"5 GHz") { ", no radar detection (5 GHz channels 36 to 48 and 149 to 165, at most 80 MHz)" }
                            @if !k.ap && !k.bands.is_empty() { ". " span.text-danger { "This card cannot be an access point." } }
                        }
                        None => span.text-warn { "Not on this system" },
                    }
                    @if let Some(r) = radio.filter(|r| !r.is_client()) {
                        ". " @if r.enabled { (if r.band == "5g" { "5 GHz" } else { "2.4 GHz" }) ", channel " (if r.channel == 0 { "automatic".to_string() } else { r.channel.to_string() }) ", " (r.width) " MHz" } @else { span.muted { "off" } }
                    }
                }
                @if let Some(r) = radio.filter(|r| r.is_client()) {
                    @let l = links.iter().find(|x| x.0 == *dev).map(|x| x.1.clone()).unwrap_or_default();
                    table.table {
                        thead { tr { th { "Joins network" } th { "Security" } th { "Connection" } th { "Used by" } } }
                        tbody {
                            tr class=[(!r.enabled).then_some("disabled")] {
                                td { (r.client.ssid) @if r.client.hidden { " " span.badge.badge-muted { "hidden" } } }
                                td { (security_label(&r.client.security)) }
                                td {
                                    @if !r.enabled { span.muted { "off" } }
                                    @else if l.connected {
                                        span.badge.badge-ok { "connected" } br;
                                        span.small.muted { (l.signal) @if !l.bitrate.is_empty() { ", " (l.bitrate) } @if !l.freq.is_empty() { ", " (l.freq) " MHz" } }
                                    } @else { span.badge.badge-warn { "not connected" } }
                                }
                                td { (used_by(&c, dev)) }
                            }
                        }
                    }
                    div.panel-body {
                        a.btn.btn-default href=(format!("{BASE}/{dev}/client")) { "Client settings" } " "
                        (post_text_btn(&format!("{BASE}/{dev}/delete"), "Remove", "Remove the client settings", "btn-danger", Some(&format!("Remove the client settings of {dev}?"))))
                    }
                } @else if let Some(r) = radio {
                    table.table {
                        thead { tr { th.w-switch { "On" } th { "Network (SSID)" } th { "Security" } th { "Device" } th { "Used by" } th.actions { "Actions" } } }
                        tbody {
                            @for (n, net) in r.networks.iter().enumerate() {
                                @let href = format!("{BASE}/{dev}/net/{n}");
                                tr class=[(!net.enabled).then_some("disabled")] data-href=(href) tabindex="0" title="Edit network" {
                                    td { @if n > 0 { (switch_btn(&format!("{BASE}/{dev}/net/{n}/toggle"), net.enabled, "this network", None)) } }
                                    td { (net.ssid) @if net.hidden { " " span.badge.badge-muted { "hidden" } } }
                                    td { (security_label(&net.security)) @if net.isolate { br; span.muted.small { "clients isolated" } } }
                                    td.mono { (net.device) }
                                    td { (used_by(&c, &net.device)) }
                                    td.actions {
                                        a.icon-btn href=(href) title="Edit" aria-label="Edit" { (PreEscaped(ICON_EDIT)) }
                                        @if n > 0 { (post_btn(&format!("{BASE}/{dev}/net/{n}/delete"), ICON_DELETE, "Delete", "danger", Some(&format!("Delete network {}?", net.ssid)))) }
                                    }
                                }
                            }
                        }
                    }
                    @let mine: Vec<&Station> = stas.iter().filter(|x| r.networks.iter().any(|n| n.device == x.device)).collect();
                    @if r.enabled {
                        p.panel-note { strong { "Connected clients: " (mine.len()) } }
                        @if !mine.is_empty() {
                            table.table {
                                thead { tr { th { "Network" } th { "Client" } th { "Signal" } th { "Speed" } th { "Connected for" } th { "Received / sent" } } }
                                tbody {
                                    @for x in &mine {
                                        @let l = leases.iter().find(|l| !l.v6 && l.id == x.mac);
                                        tr {
                                            td { (r.networks.iter().find(|n| n.device == x.device).map(|n| n.ssid.as_str()).unwrap_or("")) }
                                            td {
                                                @if let Some(l) = l { @if !l.hostname.is_empty() { (l.hostname) br; } span.mono.small { (l.ip) } br; }
                                                span.mono.small.muted { (super::maclookup::link(&x.mac)) }
                                            }
                                            td { (x.signal) }
                                            td { (x.bitrate) }
                                            td { (duration(x.connected)) }
                                            td.nowrap { (bytes(x.rx_bytes)) " / " (bytes(x.tx_bytes)) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div.panel-body {
                        a.btn.btn-success href=(format!("{BASE}/{dev}/net/new")) { (PreEscaped(ICON_ADD)) " Add network" } " "
                        a.btn.btn-default href=(format!("{BASE}/{dev}/radio")) { "Radio settings" } " "
                        (post_text_btn(&format!("{BASE}/{dev}/delete"), "Remove", "Remove the access point", "btn-danger", Some(&format!("Remove the access point on {dev} and all its networks?"))))
                    }
                } @else {
                    div.panel-body {
                        a.btn.btn-primary href=(format!("{BASE}/{dev}/radio")) { "Set up an access point" } " "
                        a.btn.btn-default href=(format!("{BASE}/{dev}/client")) { "Join a network (client)" }
                    }
                }
            }))
        }
        p.help {
            "Changing a radio or network restarts the access points (or the clients) when applied: connections come back within a few seconds. "
            "Traffic between the networks and the LAN follows the firewall rules of their interfaces; a network on a bridge is part of that bridge's LAN."
        }
    };
    html(page(&ctx, &["Interfaces", "Wireless"], body))
}

fn country_select(current: &str) -> Markup {
    html! {
        div.form-row {
            label for="country" { "Country" }
            div.field {
                select #country name="country" {
                    option value="" selected[current.is_empty()] { "Choose the country the firewall is in" }
                    @for (code, name) in crate::countries::COUNTRIES {
                        option value=(code) selected[*code == current] { (name) " (" (code) ")" }
                    }
                }
                (help("Decides the channels and transmit powers allowed."))
            }
        }
    }
}

pub async fn save_country(State(st): State<S>, Extension(s): Extension<Sess>, Form(f): Form<F>) -> Response {
    let country = fget(&f, "country");
    let r = st
        .mutate(|c| {
            if !country.is_empty() && crate::countries::name(&country).is_none() {
                return Err(vec!["Unknown country.".into()]);
            }
            c.wifi.country = country.clone();
            Ok(())
        })
        .await;
    match r {
        Ok(()) => back(&st, &s, BASE, "success", "WiFi settings saved. Apply the change to use them."),
        Err(e) => back(&st, &s, BASE, "danger", e.join("\n")),
    }
}

fn channel_opts() -> Vec<(String, String)> {
    let mut v = vec![("0".to_string(), "Automatic (if the card supports it)".to_string())];
    v.extend(WIFI_CHANNELS_2G.iter().map(|c| (c.to_string(), format!("{c} (2.4 GHz)"))));
    v.extend(WIFI_CHANNELS_5G.iter().map(|c| (c.to_string(), format!("{c} (5 GHz{})", if (52..=144).contains(c) { ", radar detection" } else { "" }))));
    v
}

fn net_fields(s: &Ssid, first: bool) -> Markup {
    html! {
        @if !first {
            (check_field("Disabled", "disabled", !s.enabled, "Disable this network", ""))
        }
        (text_field("Network name (SSID)", "ssid", &s.ssid, "Up to 32 bytes."))
        (select_field("Security", "security", &s.security, WIFI_SECURITY, "WPA2 and WPA3 lets older devices connect with WPA2 and newer ones use WPA3."))
        div.form-row {
            label for="passphrase" { "Password" }
            div.field {
                input #passphrase type="password" name="passphrase" autocomplete="new-password" placeholder=(if s.passphrase.is_empty() { "" } else { "(unchanged)" });
                (help("8 to 63 characters. Blank keeps the current password."))
            }
        }
        (check_field("Hidden", "hidden", s.hidden, "Do not broadcast the network name", "Hiding the name does not make a network more secure, and some devices connect less reliably."))
        (check_field("Client isolation", "isolate", s.isolate, "Clients of this network cannot reach each other", "For guest networks."))
    }
}

fn radio_form(dev: &str, r: &Radio, first: Option<&Ssid>, errs: &[String]) -> Markup {
    let ch = channel_opts();
    html! {
        (errors(errs))
        form method="post" {
            (panel(&format!("Radio {dev}"), html! {
                (check_field("Enable", "enabled", r.enabled, "Serve the networks of this card", ""))
                (select_field("Band", "band", &r.band, &[("2g", "2.4 GHz: longer range, slower"), ("5g", "5 GHz: faster, shorter range")], ""))
                (select_field("Channel", "channel", &r.channel.to_string(), &as_opts(&ch), "The channel must belong to the band. 5 GHz channels 52 to 144 wait a minute for radar before starting."))
                (select_field("Channel width", "width", &r.width.to_string(), &[("20", "20 MHz"), ("40", "40 MHz"), ("80", "80 MHz (5 GHz)"), ("160", "160 MHz (5 GHz, channels 36 to 64 or 100 to 128)")], "Wider is faster where few other networks are around. 20 MHz is the usual choice on 2.4 GHz. 160 MHz always includes radar channels (52 to 64, or 100 to 128): the access point listens for radar for a minute before it starts (ten minutes on channels 120 to 128 in some countries), and changes channel when it detects radar. Not every card supports 160 MHz."))
                (check_field("WiFi 6", "wifi6", r.wifi6, "Enable 802.11ax (cards with WiFi 6 only)", ""))
                (text_field("Description", "description", &r.description, ""))
            }))
            @if let Some(s) = first {
                (panel("First Network", net_fields(s, true)))
            }
            (save_bar(BASE))
        }
    }
}

pub async fn radio_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(dev): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if !is_device_name(&dev) {
        return not_found();
    }
    let body = match c.wifi.radios.iter().find(|r| r.device == dev) {
        Some(r) if r.is_client() => return Redirect::to(&format!("{BASE}/{dev}/client")).into_response(),
        Some(r) => radio_form(&dev, r, None, &[]),
        None => {
            let r = Radio { device: dev.clone(), enabled: true, band: "2g".into(), channel: 6, width: 20, ..Default::default() };
            let first = Ssid { enabled: true, device: dev.clone(), security: "wpa2-wpa3".into(), ..Default::default() };
            radio_form(&dev, &r, Some(&first), &[])
        }
    };
    html(page(&ctx, &["Interfaces", "Wireless", &dev], body))
}

fn ssid_from_form(f: &F, old: &Ssid, first: bool) -> Ssid {
    let pass = fget(f, "passphrase");
    Ssid {
        enabled: first || !fon(f, "disabled"),
        device: old.device.clone(),
        ssid: fget(f, "ssid").trim().to_string(),
        security: fget(f, "security"),
        passphrase: if pass.is_empty() { old.passphrase.clone() } else { pass },
        hidden: fon(f, "hidden"),
        isolate: fon(f, "isolate"),
    }
}

pub async fn radio_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(dev): Path<String>, Form(f): Form<F>) -> Response {
    if !is_device_name(&dev) {
        return not_found();
    }
    let mut new_first = None;
    let d = dev.clone();
    let hw = tokio::task::spawn_blocking(move || card_of(&d)).await.unwrap_or_default();
    let res = st
        .mutate(|c| {
            let existing = c.wifi.radios.iter().position(|r| r.device == dev);
            if existing.is_some_and(|i| c.wifi.radios[i].is_client()) {
                return Err(vec![format!("{dev} is in client mode. Remove its client settings first.")]);
            }
            let mut r = existing.map(|i| c.wifi.radios[i].clone()).unwrap_or_else(|| Radio { device: dev.clone(), ..Default::default() });
            r.enabled = fon(&f, "enabled");
            r.band = fget(&f, "band");
            r.channel = fnum(&f, "channel").unwrap_or(0) as u16;
            r.width = fnum(&f, "width").unwrap_or(20) as u16;
            r.wifi6 = fon(&f, "wifi6");
            r.description = fget(&f, "description").trim().to_string();
            if existing.is_none() {
                let s = ssid_from_form(&f, &Ssid { device: dev.clone(), ..Default::default() }, true);
                new_first = Some(s.clone());
                r.networks = vec![s];
            }
            let mut e: Vec<String> = validate_radio(&r).into_iter().map(|m| format!("{}{}", m[..1].to_uppercase(), &m[1..])).collect();
            e.extend(hw.as_ref().and_then(|k| k.refuses(&r)));
            if r.enabled && c.wifi.country.is_empty() {
                e.push("Choose the country (Interfaces > Wireless, Settings) first.".into());
            }
            if !e.is_empty() {
                return Err(e);
            }
            match existing {
                Some(i) => c.wifi.radios[i] = r,
                None => c.wifi.radios.push(r),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) if new_first.is_some() => back(&st, &s, BASE, "success", format!("Access point set up on {dev}. Assign {dev} to an interface (Interfaces > Assignments) or add it to a bridge, then apply.")),
        Ok(()) => back(&st, &s, BASE, "success", "Radio saved. Apply the change to use it."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let c = st.config().await;
            let r = c.wifi.radios.iter().find(|r| r.device == dev).cloned();
            let mut shown = r.clone().unwrap_or_else(|| Radio { device: dev.clone(), ..Default::default() });
            shown.enabled = fon(&f, "enabled");
            shown.band = fget(&f, "band");
            shown.channel = fnum(&f, "channel").unwrap_or(0) as u16;
            shown.width = fnum(&f, "width").unwrap_or(20) as u16;
            shown.wifi6 = fon(&f, "wifi6");
            shown.description = fget(&f, "description");
            let first = r.is_none().then(|| ssid_from_form(&f, &Ssid { device: dev.clone(), ..Default::default() }, true));
            html(page(&ctx, &["Interfaces", "Wireless", &dev], radio_form(&dev, &shown, first.as_ref(), &e)))
        }
    }
}

pub async fn radio_delete(State(st): State<S>, Extension(s): Extension<Sess>, Path(dev): Path<String>) -> Response {
    let res = st
        .mutate(|c| {
            let i = c.wifi.radios.iter().position(|r| r.device == dev).ok_or(vec!["There is no access point on that card.".to_string()])?;
            if c.wifi.radios[i].is_client() {
                if let Some(u) = in_use(c, &dev) {
                    return Err(vec![format!("{dev} is used by {u}. Give it another network port first.")]);
                }
            }
            for net in &c.wifi.radios[i].networks {
                if let Some(u) = in_use(c, &net.device) {
                    return Err(vec![format!("{} is used by {u}. Give it another network port first.", net.device)]);
                }
            }
            c.wifi.radios.remove(i);
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, BASE, "success", "Access point removed. Apply the change to stop it."),
        Err(e) => back(&st, &s, BASE, "danger", e.join("\n")),
    }
}

fn client_form(dev: &str, r: &Radio, errs: &[String]) -> Markup {
    let k = &r.client;
    let sec: Vec<(&str, &str)> = vec![("wpa2-wpa3", "WPA2 or WPA3 (whichever the network offers)"), ("wpa3", "WPA3 only"), ("wpa2", "WPA2 only"), ("open", "Open: no password")];
    html! {
        (errors(errs))
        form method="post" {
            (panel(&format!("WiFi Client on {dev}"), html! {
                (check_field("Enable", "enabled", r.enabled, "Join this network", ""))
                (text_field("Network name (SSID)", "ssid", &k.ssid, "The network to join."))
                (select_field("Security", "security", &k.security, &sec, ""))
                div.form-row {
                    label for="passphrase" { "Password" }
                    div.field {
                        input #passphrase type="password" name="passphrase" autocomplete="off" placeholder=(if k.passphrase.is_empty() { "" } else { "(unchanged)" });
                        (help("The network's password. Blank keeps the current one."))
                    }
                }
                (check_field("Hidden network", "hidden", k.hidden, "The network does not broadcast its name", "Searches for it by name."))
            }))
            p.help { "Then assign " span.mono { (dev) } " to an interface (Interfaces > Assignments), normally a WAN with DHCP." }
            (save_bar(BASE))
        }
    }
}

pub async fn client_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path(dev): Path<String>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if !is_device_name(&dev) {
        return not_found();
    }
    let r = match c.wifi.radios.iter().find(|r| r.device == dev) {
        Some(r) if !r.is_client() => return Redirect::to(&format!("{BASE}/{dev}/radio")).into_response(),
        Some(r) => r.clone(),
        None => Radio { device: dev.clone(), enabled: true, mode: "client".into(), client: WifiClient { security: "wpa2-wpa3".into(), ..Default::default() }, ..Default::default() },
    };
    html(page(&ctx, &["Interfaces", "Wireless", &dev, "Client"], client_form(&dev, &r, &[])))
}

pub async fn client_save(State(st): State<S>, Extension(s): Extension<Sess>, Path(dev): Path<String>, Form(f): Form<F>) -> Response {
    if !is_device_name(&dev) {
        return not_found();
    }
    let mut shown = None;
    let res = st
        .mutate(|c| {
            let existing = c.wifi.radios.iter().position(|r| r.device == dev);
            if existing.is_some_and(|i| !c.wifi.radios[i].is_client()) {
                return Err(vec![format!("{dev} is an access point. Remove the access point first.")]);
            }
            let old = existing.map(|i| c.wifi.radios[i].client.clone()).unwrap_or_default();
            let pass = fget(&f, "passphrase");
            let r = Radio {
                device: dev.clone(),
                enabled: fon(&f, "enabled"),
                mode: "client".into(),
                client: WifiClient {
                    ssid: fget(&f, "ssid").trim().to_string(),
                    security: fget(&f, "security"),
                    passphrase: if pass.is_empty() { old.passphrase } else { pass },
                    hidden: fon(&f, "hidden"),
                },
                ..Default::default()
            };
            shown = Some(r.clone());
            let mut e: Vec<String> = validate_radio(&r).into_iter().map(|m| format!("{}{}", m[..1].to_uppercase(), &m[1..])).collect();
            if r.enabled && c.wifi.country.is_empty() {
                e.push("Choose the country (Interfaces > Wireless, Settings) first.".into());
            }
            if c.bridges.iter().any(|b| b.members.contains(&dev)) {
                e.push(format!("{dev} is a bridge port; a card in client mode cannot be one."));
            }
            if !e.is_empty() {
                return Err(e);
            }
            match existing {
                Some(i) => c.wifi.radios[i] = r,
                None => c.wifi.radios.push(r),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, BASE, "success", format!("Client settings saved. Assign {dev} to an interface (normally a WAN) if it is not yet, then apply.")),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let r = shown.unwrap_or_else(|| Radio { device: dev.clone(), mode: "client".into(), ..Default::default() });
            html(page(&ctx, &["Interfaces", "Wireless", &dev, "Client"], client_form(&dev, &r, &e)))
        }
    }
}

fn net_form(dev: &str, net: &Ssid, first: bool, errs: &[String]) -> Markup {
    html! {
        (errors(errs))
        form method="post" {
            (panel(&format!("Network on {dev}"), html! {
                div.form-row { span.label { "Device" } div.field.static-value { span.mono { (net.device) } div.help { "Assign this device to an interface, or add it to a bridge." } } }
                (net_fields(net, first))
            }))
            (save_bar(BASE))
        }
    }
}

/// The next free device for an extra network: wlan0_1, wlan0_2, ...
fn next_device(c: &Config, radio: &str) -> String {
    (1..)
        .map(|n| {
            let suffix = format!("_{n}");
            let base: String = radio.chars().take(15 - suffix.len()).collect();
            format!("{base}{suffix}")
        })
        .find(|d| c.wifi.ssid_of(d).is_none() && !c.interfaces.iter().any(|i| i.device == *d))
        .unwrap_or_default()
}

pub async fn net_edit(State(st): State<S>, Extension(s): Extension<Sess>, Path((dev, idx)): Path<(String, String)>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let Some(r) = c.wifi.radios.iter().find(|r| r.device == dev) else { return not_found() };
    let (net, first) = match parse_idx(&idx) {
        Some(Idx::New) => (Ssid { enabled: true, device: next_device(&c, &dev), security: "wpa2-wpa3".into(), ..Default::default() }, false),
        Some(Idx::At(i)) => match r.networks.get(i) {
            Some(n) => (n.clone(), i == 0),
            None => return not_found(),
        },
        None => return not_found(),
    };
    html(page(&ctx, &["Interfaces", "Wireless", &dev, if idx == "new" { "Add network" } else { "Edit network" }], net_form(&dev, &net, first, &[])))
}

pub async fn net_save(State(st): State<S>, Extension(s): Extension<Sess>, Path((dev, idx)): Path<(String, String)>, Form(f): Form<F>) -> Response {
    let Some(idx) = parse_idx(&idx) else { return not_found() };
    let mut shown = None;
    let res = st
        .mutate(|c| {
            let next = next_device(c, &dev);
            let ri = c.wifi.radios.iter().position(|r| r.device == dev).ok_or(vec!["There is no access point on that card.".to_string()])?;
            let (old, first) = match idx {
                Idx::New => (Ssid { device: next, ..Default::default() }, false),
                Idx::At(i) => (c.wifi.radios[ri].networks.get(i).cloned().ok_or(vec!["The network does not exist.".to_string()])?, i == 0),
            };
            let net = ssid_from_form(&f, &old, first);
            shown = Some((net.clone(), first));
            let e = validate_ssid(&net);
            if !e.is_empty() {
                return Err(e);
            }
            match idx {
                Idx::New => c.wifi.radios[ri].networks.push(net),
                Idx::At(i) => c.wifi.radios[ri].networks[i] = net,
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) if matches!(idx, Idx::New) => {
            let d = shown.map(|x| x.0.device).unwrap_or_default();
            back(&st, &s, BASE, "success", format!("Network added on device {d}. Assign {d} to an interface (Interfaces > Assignments) or add it to a bridge, then apply."))
        }
        Ok(()) => back(&st, &s, BASE, "success", "Network saved. Apply the change to use it."),
        Err(e) => {
            let ctx = st.ctx(&s).await;
            let (net, first) = shown.unwrap_or_default();
            html(page(&ctx, &["Interfaces", "Wireless", &dev, "Edit network"], net_form(&dev, &net, first, &e)))
        }
    }
}

pub async fn net_op(State(st): State<S>, Extension(s): Extension<Sess>, Path((dev, idx, op)): Path<(String, usize, String)>) -> Response {
    let res = st
        .mutate(|c| {
            let ri = c.wifi.radios.iter().position(|r| r.device == dev).ok_or(vec!["There is no access point on that card.".to_string()])?;
            if idx == 0 || idx >= c.wifi.radios[ri].networks.len() {
                return Err(vec!["The first network belongs to the radio: change or remove the radio instead.".into()]);
            }
            match op.as_str() {
                "toggle" => {
                    let n = &mut c.wifi.radios[ri].networks[idx];
                    n.enabled = !n.enabled;
                }
                "delete" => {
                    let d = c.wifi.radios[ri].networks[idx].device.clone();
                    if let Some(u) = in_use(c, &d) {
                        return Err(vec![format!("{d} is used by {u}. Give it another network port first.")]);
                    }
                    c.wifi.radios[ri].networks.remove(idx);
                }
                _ => return Err(vec!["Unknown action.".into()]),
            }
            Ok(())
        })
        .await;
    match res {
        Ok(()) => Redirect::to(BASE).into_response(),
        Err(e) => back(&st, &s, BASE, "danger", e.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phy_info() {
        let t = "Wiphy phy0\n\tBand 1:\n\t\tCapabilities: 0x1ff\n\tBand 2:\n\t\tHE Iftypes: managed\n\tSupported interface modes:\n\t\t * IBSS\n\t\t * managed\n\t\t * AP\n\t\t * monitor\n\tBand 4:\n";
        assert_eq!(parse_phy_info(t), (vec!["2.4 GHz", "5 GHz", "6 GHz"], true, true, false));
        assert_eq!(parse_phy_info("\tSupported interface modes:\n\t\t * managed\n\tBand 1:\n"), (vec!["2.4 GHz"], false, false, false));
        let with = "\tvalid interface combinations:\n\t\t * #{ AP, mesh point } <= 8,\n\t\t   total <= 8, #channels <= 1, radar detect widths: { 20 MHz (no HT), 20 MHz, 40 MHz, 80 MHz }\n";
        assert!(parse_phy_info(with).3);
        // A MediaTek MT7925 (mt7925e): an access point without radar detection.
        let k = Card { device: "wlp1s0".into(), bands: vec!["2.4 GHz", "5 GHz"], ap: true, ..Default::default() };
        let r = |ch: u16, w: u16| Radio { device: "wlp1s0".into(), enabled: true, band: "5g".into(), channel: ch, width: w, ..Default::default() };
        assert!(k.refuses(&r(36, 80)).is_none() && k.refuses(&r(149, 80)).is_none());
        assert!(k.refuses(&r(52, 20)).is_some() && k.refuses(&r(36, 160)).is_some() && k.refuses(&r(100, 80)).is_some());
        assert!(Card { radar: true, ..k }.refuses(&r(36, 160)).is_none());
    }

    #[test]
    fn station_dump() {
        let t = "Station 02:00:00:00:01:00 (on wlan0_1)\n\tinactive time:\t120 ms\n\trx bytes:\t5321\n\trx packets:\t40\n\ttx bytes:\t2345678\n\tsignal:  \t-30 [-30, -30] dBm\n\ttx bitrate:\t54.0 MBit/s\n\tconnected time:\t3725 seconds\nStation 02:00:00:00:02:00 (on wlan0_1)\n\tsignal:  \t-61 dBm\n";
        let s = parse_stations("wlan0_1", t);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], Station { device: "wlan0_1".into(), mac: "02:00:00:00:01:00".into(), signal: "-30 dBm".into(), bitrate: "54.0 MBit/s".into(), connected: 3725, rx_bytes: 5321, tx_bytes: 2345678 });
        assert_eq!(s[1].signal, "-61 dBm");
        assert_eq!((duration(3725), bytes(2345678)), ("1 h 2 min".to_string(), "2.3 MB".to_string()));
    }

    #[test]
    fn link_info() {
        let t = "Connected to 02:00:00:00:00:00 (on wlan1)\n\tSSID: Cafe\n\tfreq: 2437.0\n\tRX: 1234 bytes (10 packets)\n\tsignal: -30 dBm\n\ttx bitrate: 54.0 MBit/s\n";
        let l = parse_link(t);
        assert!(l.connected);
        assert_eq!((l.ssid.as_str(), l.signal.as_str(), l.bitrate.as_str(), l.freq.as_str()), ("Cafe", "-30 dBm", "54.0 MBit/s", "2437"));
        assert!(!parse_link("Not connected.\n").connected);
    }

    #[test]
    fn extra_devices() {
        let mut c = Config::default();
        assert_eq!(next_device(&c, "wlan0"), "wlan0_1");
        c.wifi.radios.push(Radio { device: "wlan0".into(), networks: vec![Ssid { device: "wlan0".into(), ..Default::default() }, Ssid { device: "wlan0_1".into(), ..Default::default() }], ..Default::default() });
        assert_eq!(next_device(&c, "wlan0"), "wlan0_2");
        assert_eq!(next_device(&c, "wlp0s20f3abcdef"), "wlp0s20f3abcd_1");
    }
}
