//! Status > Devices: the devices on the local networks, with names, icons and details
//! the owner can set (the history behind it: src/devices.rs).

use super::ui::*;
use super::*;
use crate::devices::{self, History, ICONS, Seen};
use crate::model::*;
use crate::usage::Usage;
use axum::Extension;
use axum::extract::{Path as UrlPath, Query};
use maud::{Markup, PreEscaped, html};
use std::collections::{BTreeSet, HashMap};

const HERE: &str = "/status/devices";
/// (id, label, seen within seconds; None: all, never seen included).
const RANGES: &[(&str, &str, Option<u64>)] = &[("online", "Online", Some(devices::ONLINE)), ("day", "Last 24 hours", Some(86400)), ("month", "Last 30 days", Some(30 * 86400)), ("all", "All", None)];

const TYPES: &[&str] = &["Desktop computer", "Set-top box", "Refrigerator", "Washing machine", "Dryer", "Dishwasher", "Oven", "Air conditioner", "Hub or bridge", "VoIP phone", "E-reader", "Single-board computer", "Solar inverter", "Car charger", "Lock", "Alarm system"];
const SYSTEMS: &[&str] = &["Android", "Android TV", "ChromeOS", "Debian", "DSM", "Fedora", "FreeBSD", "Home Assistant OS", "iOS", "iPadOS", "Linux", "macOS", "OpenWrt", "Proxmox VE", "Raspberry Pi OS", "Roku OS", "Tizen", "TrueNAS", "tvOS", "Ubuntu", "watchOS", "webOS", "Windows"];

/// All that is known about one device, the owner's entries first.
struct Device {
    mac: String,
    info: DeviceInfo,
    seen: Seen,
    /// The DHCP static mapping: interface id, its number there, the mapping.
    map: Option<(String, usize, StaticMap4)>,
    vendor: String,
    /// The host name its given name puts into local DNS.
    dns: Option<String>,
    /// This firewall itself: its host name, and its interfaces with this MAC address.
    own: Option<(String, String)>,
}

impl Device {
    /// The name to show and where it is from; None when it has none.
    fn name(&self, domain: &str) -> Option<(String, &'static str)> {
        let m = self.map.as_ref().map(|m| &m.2);
        let ptr = self.seen.ptr.strip_suffix(&format!(".{domain}")).unwrap_or(&self.seen.ptr);
        [
            (self.info.name.as_str(), "entered here"),
            (self.own.as_ref().map(|o| o.0.as_str()).unwrap_or(""), "this firewall's host name"),
            (m.map(|m| m.hostname.as_str()).unwrap_or(""), "DHCP static mapping"),
            (m.map(|m| m.description.as_str()).unwrap_or(""), "DHCP static mapping's description"),
            (self.seen.dhcp_name.as_str(), "sent by the device with DHCP"),
            (ptr, "reverse DNS"),
        ]
        .into_iter()
        .find(|x| !x.0.is_empty())
        .map(|(n, f)| (n.to_string(), f))
    }

    fn icon(&self) -> &'static str {
        if self.info.icon.is_empty() { self.guess() } else { devices::icon(&self.info.icon).0 }
    }

    fn guess(&self) -> &'static str {
        if self.own.is_some() {
            return "router";
        }
        let m = self.map.as_ref().map(|m| &m.2);
        let vendor = if self.info.manufacturer.is_empty() { &self.vendor } else { &self.info.manufacturer };
        devices::guess(&[&self.info.kind, &self.info.name, m.map(|m| m.hostname.as_str()).unwrap_or(""), m.map(|m| m.description.as_str()).unwrap_or(""), &self.seen.dhcp_name, &self.seen.ptr], vendor)
    }

    /// The device type: entered, else the icon's name.
    fn kind(&self) -> String {
        match (self.info.kind.as_str(), self.icon()) {
            ("", "unknown") => String::new(),
            ("", i) => devices::icon(i).1.into(),
            (k, _) => k.into(),
        }
    }

    fn manufacturer(&self) -> &str {
        if self.info.manufacturer.is_empty() { &self.vendor } else { &self.info.manufacturer }
    }

    fn online(&self, now: u64) -> bool {
        self.seen.last > 0 && now.saturating_sub(self.seen.last) < devices::ONLINE
    }

    /// Addresses to list: IPv4 first, then IPv6, most recently used first; those of the
    /// last day before it was last seen, or the newest one.
    fn addrs(&self) -> Vec<&str> {
        let mut v: Vec<&devices::Addr> = self.seen.addrs.iter().rev().filter(|a| !devices::is_link_local(&a.ip)).collect();
        let recent = |a: &&devices::Addr| a.last + 86400 > self.seen.last;
        if v.iter().any(recent) {
            v.retain(recent);
        } else {
            v.truncate(1);
        }
        v.sort_by_key(|a| a.ip.contains(':'));
        let mut out: Vec<&str> = v.iter().map(|a| a.ip.as_str()).collect();
        if let Some(ip) = self.map.as_ref().map(|m| m.2.ip.as_str()).filter(|ip| !ip.is_empty() && out.is_empty()) {
            out.push(ip);
        }
        out
    }
}

/// Every device: seen, entered here, or with a DHCP static mapping. `only`: this MAC
/// address, known or not.
fn inventory(c: &Config, only: Option<&str>) -> (History, Vec<Device>) {
    let usage = Usage::load(&crate::usage::usage_file());
    let mut h = History::load(&devices::beside(&crate::usage::usage_file()));
    h.observe(c, &usage, crate::apply::now());
    h.drop_deleted(&devices::deleted(&crate::usage::usage_file()));
    let macs: BTreeSet<String> = match only {
        Some(m) => [m.to_string()].into(),
        None => {
            let maps = c.dhcp4.iter().flat_map(|d| &d.static_maps).map(|s| s.mac.to_ascii_lowercase());
            h.devices.keys().cloned().chain(c.devices.iter().map(|d| d.mac.to_ascii_lowercase())).chain(maps).collect()
        }
    };
    let vendors = super::maclookup::vendor_names(&macs);
    let dns: HashMap<String, String> = if c.dns.enabled && c.dns.register_dhcp { c.device_dns_names().into_iter().collect() } else { HashMap::new() };
    let own = devices::own(c);
    let v = macs
        .into_iter()
        .map(|mac| Device {
            info: c.device(&mac).cloned().unwrap_or_else(|| DeviceInfo { mac: mac.clone(), ..Default::default() }),
            seen: h.devices.get(&mac).cloned().unwrap_or_default(),
            map: c.dhcp4.iter().find_map(|d| d.static_maps.iter().enumerate().find(|(_, s)| s.mac.eq_ignore_ascii_case(&mac)).map(|(n, s)| (d.interface.clone(), n, s.clone()))),
            vendor: vendors.get(&mac).cloned().unwrap_or_default(),
            dns: dns.get(&mac).cloned(),
            own: own.get(&mac).map(|v| (c.system.hostname.clone(), v.iter().map(|i| i.label()).collect::<Vec<_>>().join(", "))),
            mac,
        })
        .collect();
    (h, v)
}

fn svg(id: &str) -> Markup {
    let (_, name, body) = devices::icon(id);
    html! { svg.dev-icon viewBox="0 0 24 24" role="img" aria-label=(name) { title { (name) } (PreEscaped(body)) } }
}

fn status(d: &Device, now: u64) -> Markup {
    html! {
        @if d.online(now) { span.badge.badge-ok { "Online" } }
        @else if d.seen.last > 0 { span.badge.badge-muted { "Offline" } }
        @else { span.badge.badge-muted { "Not seen" } }
    }
}

fn own_badge() -> Markup {
    html! { span.badge.badge-info { "This firewall" } }
}

fn private_badge() -> Markup {
    html! { span.badge.badge-info title="A random or software-made address, not the maker's. Phones and computers use a different one per network, and some change it from time to time: the same device can then be listed more than once." { "Private MAC" } }
}

fn iface_label(c: &Config, d: &Device) -> String {
    if let Some((_, ifaces)) = &d.own {
        return ifaces.clone();
    }
    let dev = &d.seen.dev;
    let by_ip = || d.addrs().first().and_then(|ip| c.lans().find(|i| i.net4().is_some_and(|n| in_net4(ip, &n))));
    c.lans().find(|i| i.device == *dev && !dev.is_empty()).or_else(by_ip).map(|i| i.label()).unwrap_or_default()
}

fn list_body(c: &Config, range: &str) -> Markup {
    let range = RANGES.iter().find(|r| r.0 == range).unwrap_or(&RANGES[1]);
    let now = crate::apply::now();
    let (h, all) = inventory(c, None);
    let within = |d: &Device, secs: Option<u64>| secs.is_none_or(|s| d.seen.last > 0 && now.saturating_sub(d.seen.last) < s);
    let tabs_list: Vec<(String, String)> = RANGES.iter().map(|r| (format!("{} ({})", r.1, all.iter().filter(|d| within(d, r.2)).count()), format!("{HERE}?range={}", r.0))).collect();
    let tab_refs: Vec<(&str, &str)> = tabs_list.iter().map(|(l, h)| (l.as_str(), h.as_str())).collect();
    let mut rows: Vec<(&Device, String)> = all.iter().filter(|d| within(d, range.2)).map(|d| (d, d.name(&c.system.domain).map(|n| n.0).unwrap_or_default())).collect();
    // The firewall first, then by name, the unnamed last.
    rows.sort_by_key(|(d, n)| (d.own.is_none(), n.is_empty(), n.to_lowercase(), d.mac.clone()));
    html! {
        (tabs(&tab_refs, &format!("{HERE}?range={}", range.0)))
        p.lead {
            "The devices on the local networks, this firewall included, by MAC address. Select one for its details, and to give it a name, an icon and a description."
        }
        @if c.wans().next().is_none() || now.saturating_sub(History::load(&devices::beside(&crate::usage::usage_file())).updated) > 300 {
            div.alert.alert-warning { "The device history is not being recorded: only what is on the network now is certain. Service vsfw-usage records it once a minute (Status > Services)." }
        }
        div.table-filter {
            input type="search" data-filter-table="devices" placeholder="Filter: name, address, MAC, vendor, type" aria-label="Filter the devices" hidden;
        }
        (panel_flush(&format!("Devices: {}", range.1), html! {
            div.table-wrap { table #devices.table {
                thead { tr { th { "Name" } th { "Addresses" } th { "MAC address" } th { "Interface" } th { "Status" } th { "Last seen" } th { "First seen" } } }
                tbody {
                    @if rows.is_empty() { (empty_row(7, "No devices seen in this period.")) }
                    @for (d, name) in &rows {
                        @let href = format!("{HERE}/{}", d.mac);
                        @let addrs = d.addrs();
                        tr data-href=(href) tabindex="0" title="Device details" {
                            td data-sort=(if name.is_empty() { format!("~{}", d.mac) } else { name.to_lowercase() }) {
                                div.dev-name {
                                    (svg(d.icon()))
                                    div {
                                        a href=(href) { @if name.is_empty() { "Unnamed" } @else { (name) } }
                                        @if d.own.is_some() { " " (own_badge()) }
                                        @let about = [d.kind(), d.info.model.clone()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ");
                                        @if !about.is_empty() { div.small.muted { (about) } }
                                    }
                                }
                            }
                            td.mono.small {
                                @for (i, a) in addrs.iter().take(3).enumerate() { @if i > 0 { br; } span.nowrap[!a.contains(':')] { (a) } }
                                @if addrs.len() > 3 {
                                    details.addr-more {
                                        summary { "and " (addrs.len() - 3) " more" }
                                        @for (i, a) in addrs.iter().skip(3).enumerate() { @if i > 0 { br; } span.nowrap[!a.contains(':')] { (a) } }
                                    }
                                }
                            }
                            td data-sort=(d.mac) {
                                span.mono.small.nowrap { (d.mac) } br;
                                @if !d.manufacturer().is_empty() { span.small.muted { (d.manufacturer()) } }
                                @else if devices::is_private(&d.mac) { (private_badge()) }
                            }
                            td { (iface_label(c, d)) }
                            td { (status(d, now)) }
                            td.small { @if d.seen.last > 0 { (super::backup::when(d.seen.last)) } }
                            td.small { @if d.seen.first > 0 { (super::backup::when(d.seen.first)) } }
                        }
                    }
                }
            } }
        }))
        p.help {
            "Seen: the device answered the firewall, was connected by WiFi, renewed its DHCP lease or exchanged traffic with the internet. "
            "Every 5 minutes the firewall sends a packet to quiet devices that were there in the last day; a device in standby may not answer it. "
            "Recording began " (super::backup::when(h.started)) ". Devices not seen for a year are forgotten, with a private MAC address after 90 days; those with details entered here stay under All."
        }
    }
}

#[derive(serde::Deserialize, Default)]
pub struct Q {
    #[serde(default)]
    range: String,
}

pub async fn list(State(st): State<S>, Extension(s): Extension<Sess>, Query(q): Query<Q>) -> Response {
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let b = tokio::task::spawn_blocking(move || list_body(&c, &q.range)).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Devices"], b))
}

/// The MAC address in the page's address, in the form used throughout.
fn mac_arg(s: &str) -> Option<String> {
    super::maclookup::parse_mac(s).filter(|m| m.len() == 6 && m[0] & 1 == 0).map(|m| super::maclookup::fmt(&m))
}

fn detail(c: &Config, d: &Device, can_edit: bool) -> Markup {
    let now = crate::apply::now();
    let i = &d.info;
    let name = d.name(&c.system.domain);
    let own = |v: &str| v.is_empty().then(|| html! { " " span.small.muted { "(from the IEEE registry)" } });
    let usage = Usage::load(&crate::usage::usage_file());
    let wifi = super::wireless::all_stations(c).into_iter().find(|s| s.mac.eq_ignore_ascii_case(&d.mac));
    let lease = d.seen.lease.as_ref().filter(|l| l.expires == 0 || l.expires > now);
    let v6: Vec<super::leases::Lease> = std::fs::read_to_string(super::leases::LEASE_FILE)
        .map(|t| super::leases::parse_leases(&t))
        .unwrap_or_default()
        .into_iter()
        .filter(|l| l.v6 && (d.seen.addrs.iter().any(|a| a.ip == l.ip) || super::maclookup::parse_mac(&d.mac).is_some_and(|m| super::maclookup::duid_has(&l.id, &m))))
        .collect();
    let row = |k: &str, v: Markup| html! { tr { th { (k) } td { (v) } } };
    html! {
        div.dev-head {
            (svg(d.icon()))
            div {
                h2 { (name.as_ref().map(|n| n.0.as_str()).unwrap_or("Unnamed device")) }
                div.muted { (status(d, now)) " " @if d.own.is_some() { (own_badge()) } @if d.seen.last > 0 && !d.online(now) { "last seen " (super::backup::when(d.seen.last)) } }
            }
        }
        @if can_edit {
            div.form-actions {
                a.btn.btn-primary href={ (HERE) "/" (d.mac) "/edit" } { "Edit details" }
                a.btn.btn-default href=(HERE) { "All devices" }
                @if d.own.is_none() { a.btn.btn-danger href={ (HERE) "/" (d.mac) "/delete" } { "Delete device" } }
            }
        }
        (panel("Device", html! {
            table.table.kv { tbody {
                (row("Name", html! { @match &name {
                    Some((n, from)) => { (n) " " span.small.muted { "(" (from) ")" } }
                    None => span.muted { "none" },
                } }))
                @if !i.name.is_empty() && !d.seen.dhcp_name.is_empty() { (row("Name sent with DHCP", html! { (d.seen.dhcp_name) })) }
                (row("DNS name", html! {
                    @if !d.seen.ptr.is_empty() { span.mono { (d.seen.ptr) } } @else { span.muted { "none" } }
                }))
                @if !d.kind().is_empty() { (row("Type", html! { (d.kind()) @if i.kind.is_empty() && i.icon.is_empty() && d.own.is_none() { " " span.small.muted { "(guessed)" } } })) }
                @if !d.manufacturer().is_empty() { (row("Manufacturer", html! { (d.manufacturer()) @if let Some(m) = own(&i.manufacturer) { (m) } })) }
                @if !i.model.is_empty() { (row("Model", html! { (i.model) })) }
                @if !i.os.is_empty() || !i.os_version.is_empty() { (row("Operating system", html! { (i.os) " " (i.os_version) })) }
                @if !i.notes.is_empty() { (row("Notes", html! { div.pre-line { (i.notes) } })) }
                (row("MAC address", html! {
                    (super::maclookup::link(&d.mac)) " " @if devices::is_private(&d.mac) { (private_badge()) }
                }))
                @let iface = iface_label(c, d);
                @if !iface.is_empty() { (row("Interface", html! { (iface) })) }
                @if let Some(w) = &wifi { (row("WiFi", html! { "On " span.mono { (w.device) } ", signal " (w.signal) @if !w.bitrate.is_empty() { ", " (w.bitrate) } ", connected " (w.connected / 60) " min" })) }
                @if d.seen.first > 0 {
                    (row("First seen", super::backup::when(d.seen.first)))
                    (row("Last seen", super::backup::when(d.seen.last)))
                }
            } }
        }))
        @if d.own.is_none() { (panel("DHCP", html! {
            table.table.kv { tbody {
                @match lease {
                    Some(l) => {
                        (row("IPv4 lease", html! { span.mono { (l.ip) } }))
                        (row("Held since", html! { @if l.since == 0 { span.muted { "before the device history began" } } @else { (super::backup::when(l.since)) } }))
                        (row("Last renewed", super::backup::when(l.renewed)))
                        (row("Expires", html! { @if l.expires == 0 { "never" } @else { (super::backup::when(l.expires)) " (" (super::leases::remaining(l.expires, now)) ")" } }))
                    }
                    None => (row("IPv4 lease", html! { span.muted { "none: the device is away, has a fixed address of its own, or uses another DHCP server" } })),
                }
                @for l in &v6 {
                    (row("DHCPv6 lease", html! { span.mono { (l.ip) } ", " @if l.expires == 0 { "does not expire" } @else { "expires " (super::backup::when(l.expires)) } }))
                }
                (row("Static mapping", html! {
                    @match (&d.map, lease) {
                        (Some((ifid, n, m)), _) => {
                            a href={ "/services/dhcp/" (ifid) "/static/" (n) } { @if m.ip.is_empty() { "address from the pool" } @else { span.mono { (m.ip) } } }
                            @if !m.hostname.is_empty() { ", host name " (m.hostname) }
                        }
                        (None, l) => {
                            span.muted { "none" }
                            @let ip = l.map(|l| l.ip.as_str()).or_else(|| d.addrs().first().copied()).unwrap_or("");
                            @if let Some(f) = c.lans().find(|f| f.net4().is_some_and(|n| in_net4(ip, &n))) {
                                " " a href={ "/services/dhcp/" (f.id) "/static/new?mac=" (super::leases::enc(&d.mac)) "&ip=" (super::leases::enc(ip)) "&hostname=" (d.dns.as_deref().unwrap_or(&d.seen.dhcp_name)) } { "Add static mapping" }
                            }
                        }
                    }
                }))
            } }
        })) }
        @if !d.seen.addrs.is_empty() {
            (panel_flush("Addresses", html! {
                div.table-wrap { table.table {
                    thead { tr { th { "Address" } th { "First seen" } th { "Last seen" } } }
                    tbody { @for a in d.seen.addrs.iter().rev() { tr {
                        td.mono { (a.ip) @if devices::is_link_local(&a.ip) { " " span.badge.badge-muted { "link-local" } } }
                        td { (super::backup::when(a.first)) }
                        td { (super::backup::when(a.last)) }
                    } } }
                } }
            }))
        }
        @if usage.devices.contains_key(&d.mac) {
            @let total = |s: u64| usage.totals(s, now).into_iter().find(|r| *r.0 == d.mac).map(|r| (r.2, r.3)).unwrap_or((0, 0));
            @let (day, month) = (total(86400), total(30 * 86400));
            (panel("Internet traffic: last 24 hours", html! {
                div.traffic-chart data-src={ "/status/usage/data?range=day&device=" (super::leases::enc(&d.mac)) } data-range="day" data-names="Download,Upload" aria-label="Internet traffic of this device" {}
                p.help {
                    "Last 24 hours: " (super::usage::bytes(day.0)) " down, " (super::usage::bytes(day.1)) " up. Last 30 days: "
                    (super::usage::bytes(month.0)) " down, " (super::usage::bytes(month.1)) " up. " a href="/status/usage" { "Client Usage" }
                }
            }))
        }
    }
}

pub async fn view(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(mac): UrlPath<String>) -> Response {
    let Some(mac) = mac_arg(&mac) else { return not_found() };
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    let can_edit = ctx.user_rec.as_ref().is_some_and(|u| u.can("status", true));
    let title = mac.clone();
    let b = tokio::task::spawn_blocking(move || inventory(&c, Some(&mac)).1.first().map(|d| detail(&c, d, can_edit)).unwrap_or_default()).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Devices", &title], b))
}

/// A text field with suggestions.
fn suggest(label: &str, name: &str, value: &str, placeholder: &str, list: &[&str], h: &str) -> Markup {
    html! {
        div.form-row {
            label for=(name) { (label) }
            div.field {
                input type="text" id=(name) name=(name) value=(value) placeholder=(placeholder) maxlength="100" autocomplete="off" list=[(!list.is_empty()).then(|| format!("{name}-list"))];
                @if !list.is_empty() { datalist id={ (name) "-list" } { @for o in list { option value=(o) {} } } }
                (help(h))
            }
        }
    }
}

fn form(c: &Config, d: &Device, i: &DeviceInfo, errs: &[String]) -> Markup {
    let unnamed = Device { info: DeviceInfo::default(), mac: d.mac.clone(), seen: d.seen.clone(), map: d.map.clone(), vendor: d.vendor.clone(), dns: None, own: d.own.clone() };
    let known = unnamed.name(&c.system.domain).map(|n| n.0).unwrap_or_default();
    let guess = devices::icon(d.guess());
    let mut types: Vec<&str> = ICONS.iter().map(|x| x.1).filter(|x| *x != "Unknown").chain(TYPES.iter().copied()).collect();
    types.sort();
    let mapped = d.map.as_ref().map(|m| m.2.hostname.as_str()).filter(|h| !h.is_empty());
    let dns_help = if let Some((host, _)) = &d.own {
        format!("Any text, shown throughout Status. The name in DNS stays {host}, the firewall's host name (System > General Setup).")
    } else if !c.dns.enabled || !c.dns.register_dhcp {
        "Shown throughout Status. Not added to DNS: registering DHCP names is off (Services > DNS Forwarder).".to_string()
    } else if let Some(h) = mapped {
        format!("Any text. The name in DNS stays {h}, from the DHCP static mapping.")
    } else {
        "Any text. When the device gets its address from this firewall by DHCP, the name also goes into local DNS as a host name (\"Dad's TV\" as dads-tv), once the change is applied. A name another device already has in DNS is not added again.".into()
    };
    html! {
        (errors(errs))
        form method="post" {
            (panel(&format!("Device {}", d.mac), html! {
                (suggest("Name", "name", &i.name, &known, &[], &dns_help))
                div.form-row {
                    span.label { "Icon" }
                    div.field.icon-pick {
                        label title={ "Automatic: " (guess.1) } {
                            input type="radio" name="icon" value="" checked[i.icon.is_empty()];
                            span { (svg(guess.0)) "Automatic" }
                        }
                        @for (id, name, _) in ICONS {
                            label { input type="radio" name="icon" value=(id) checked[i.icon == *id]; span { (svg(id)) (name) } }
                        }
                    }
                }
                (suggest("Type", "kind", &i.kind, "", &types, "Blank: the icon's name."))
                (suggest("Manufacturer", "manufacturer", &i.manufacturer, &d.vendor, &[], "Blank: the vendor registered for the MAC address, which can be the maker of the network chip only."))
                (suggest("Model", "model", &i.model, "", &[], ""))
                (suggest("Operating system", "os", &i.os, "", SYSTEMS, ""))
                (suggest("Version", "os_version", &i.os_version, "", &[], ""))
                (textarea_field("Notes", "notes", &i.notes, 4, ""))
            }))
            (save_bar(&format!("{HERE}/{}", d.mac)))
        }
    }
}

fn delete_form(c: &Config, d: &Device, can_map: bool) -> Markup {
    let name = d.name(&c.system.domain).map(|n| n.0);
    html! {
        form method="post" {
            (panel("Delete device", html! {
                p { "Delete " strong { (name.as_deref().unwrap_or("the unnamed device")) } " (" span.mono { (d.mac) } ") from the devices? Its history and all details entered for it (name, icon, notes) are deleted. This cannot be undone." }
                @if let Some((_, _, m)) = &d.map {
                    @if can_map {
                        (check_field("Static mapping", "map", true, &format!("Also delete its DHCP static mapping{}", if m.ip.is_empty() { String::new() } else { format!(" ({})", m.ip) }), "Takes effect when the change is applied. Kept: the device stays in the list, since every device with a static mapping is in it."))
                    } @else {
                        p { "It has a DHCP static mapping, which this account may not delete: the device stays in the list." }
                    }
                }
                p.help { "A device that is still on the network appears again, as a new one, as soon as it is seen. Its internet traffic stays in Client Usage for up to 31 days." }
            }))
            div.form-actions {
                button.btn.btn-danger type="submit" { "Delete" }
                a.btn.btn-default href={ (HERE) "/" (d.mac) } { "Cancel" }
            }
        }
    }
}

/// May this user change the DHCP static mappings?
fn can_map(ctx: &Ctx) -> bool {
    ctx.user_rec.as_ref().is_some_and(|u| u.can("services", true))
}

pub async fn delete_ask(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(mac): UrlPath<String>) -> Response {
    let Some(mac) = mac_arg(&mac) else { return not_found() };
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if devices::own(&c).contains_key(&mac) {
        return not_found();
    }
    let (title, may) = (mac.clone(), can_map(&ctx));
    let b = tokio::task::spawn_blocking(move || inventory(&c, Some(&mac)).1.first().map(|d| delete_form(&c, d, may)).unwrap_or_default()).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Devices", &title, "Delete"], b))
}

pub async fn delete(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(mac): UrlPath<String>, Form(f): Form<F>) -> Response {
    let Some(mac) = mac_arg(&mac) else { return not_found() };
    let ctx = st.ctx(&s).await;
    let c = st.config().await;
    if devices::own(&c).contains_key(&mac) {
        return not_found();
    }
    let with_map = !fget(&f, "map").is_empty() && can_map(&ctx);
    let failed = |e: String| back(&st, &s, &format!("{HERE}/{mac}"), "danger", format!("The device was not deleted: {e}"));
    if let Err(e) = devices::delete(&crate::usage::usage_file(), &mac, crate::apply::now()) {
        return failed(format!("{e:#}"));
    }
    let is_it = |m: &str| m.eq_ignore_ascii_case(&mac);
    let mapped = |c: &Config| c.dhcp4.iter().flat_map(|d| &d.static_maps).any(|m| is_it(&m.mac));
    let (mut apply, mut kept) = (false, mapped(&c));
    if c.device(&mac).is_some() || (with_map && kept) {
        let res = st
            .mutate(|c| {
                let (before, had) = (c.device_dns_names(), mapped(c));
                c.devices.retain(|d| !is_it(&d.mac));
                if with_map {
                    c.dhcp4.iter_mut().for_each(|d| d.static_maps.retain(|m| !is_it(&m.mac)));
                }
                kept = mapped(c);
                apply = had != kept || (c.dns.enabled && c.dns.register_dhcp && before != c.device_dns_names());
                Ok(())
            })
            .await;
        if let Err(e) = res {
            return failed(e.join(" "));
        }
    }
    let msg = match (kept, apply) {
        (true, _) => "Device history and details deleted. The device stays in the list because of its DHCP static mapping.",
        (_, true) => "Device deleted. Apply the change to remove it from DHCP and DNS.",
        _ => "Device deleted.",
    };
    back(&st, &s, HERE, "success", msg)
}

async fn show_form(st: &S, s: &Sess, mac: String, entered: Option<DeviceInfo>, errs: Vec<String>) -> Response {
    let ctx = st.ctx(s).await;
    let c = st.config().await;
    let title = mac.clone();
    let b = tokio::task::spawn_blocking(move || inventory(&c, Some(&mac)).1.first().map(|d| form(&c, d, entered.as_ref().unwrap_or(&d.info), &errs)).unwrap_or_default()).await.unwrap_or_default();
    html(page(&ctx, &["Status", "Devices", &title, "Edit"], b))
}

pub async fn edit(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(mac): UrlPath<String>) -> Response {
    let Some(mac) = mac_arg(&mac) else { return not_found() };
    show_form(&st, &s, mac, None, vec![]).await
}

pub async fn save(State(st): State<S>, Extension(s): Extension<Sess>, UrlPath(mac): UrlPath<String>, Form(f): Form<F>) -> Response {
    let Some(mac) = mac_arg(&mac) else { return not_found() };
    let i = DeviceInfo {
        mac: mac.clone(),
        name: fget(&f, "name"),
        icon: fget(&f, "icon"),
        kind: fget(&f, "kind"),
        manufacturer: fget(&f, "manufacturer"),
        model: fget(&f, "model"),
        os: fget(&f, "os"),
        os_version: fget(&f, "os_version"),
        notes: fget(&f, "notes").replace("\r\n", "\n"),
    };
    let mut dns_changed = false;
    let res = st
        .mutate(|c| {
            let e = validate_device(&i);
            if !e.is_empty() {
                return Err(e);
            }
            let before = c.device_dns_names();
            match c.devices.iter_mut().find(|d| d.mac.eq_ignore_ascii_case(&mac)) {
                Some(d) => *d = i.clone(),
                None => c.devices.push(i.clone()),
            }
            c.devices.retain(|d| !d.is_blank());
            dns_changed = c.dns.enabled && c.dns.register_dhcp && before != c.device_dns_names();
            Ok(())
        })
        .await;
    match res {
        Ok(()) => back(&st, &s, &format!("{HERE}/{mac}"), "success", if dns_changed { "Device saved. Apply the change to update its name in DNS." } else { "Device saved." }),
        Err(e) => show_form(&st, &s, mac, Some(i), e).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_order() {
        let mut d = Device { mac: "00:00:5e:00:53:01".into(), info: DeviceInfo::default(), seen: Seen::default(), map: None, vendor: "Example Corp".into(), dns: None, own: None };
        assert_eq!(d.name("example.test"), None);
        d.seen.ptr = "den.example.test".into();
        assert_eq!(d.name("example.test").unwrap().0, "den");
        d.seen.dhcp_name = "android-1".into();
        assert_eq!((d.name("example.test").unwrap().0.as_str(), d.icon(), d.kind().as_str()), ("android-1", "phone", "Phone"));
        d.map = Some(("lan".into(), 0, StaticMap4 { description: "Den printer".into(), ..Default::default() }));
        assert_eq!(d.name("example.test").unwrap(), ("Den printer".into(), "DHCP static mapping's description"));
        d.own = Some(("fw".into(), "LAN, Guests".into()));
        assert_eq!((d.name("").unwrap().0.as_str(), d.icon()), ("fw", "router"));
        d.info = DeviceInfo { name: "Big one".into(), icon: "nas".into(), kind: "Backup server".into(), manufacturer: "Acme".into(), ..Default::default() };
        assert_eq!((d.name("").unwrap().0.as_str(), d.icon(), d.kind().as_str(), d.manufacturer()), ("Big one", "nas", "Backup server", "Acme"));
        assert_eq!(mac_arg("00-00-5E-00-53-01").as_deref(), Some("00:00:5e:00:53:01"));
        assert!(mac_arg("ff:ff:ff:ff:ff:ff").is_none() && mac_arg("00:00:5e").is_none());
    }

    #[test]
    fn addresses_listed() {
        let a = |ip: &str, last| devices::Addr { ip: ip.into(), first: 1, last };
        let seen = Seen { last: 1_000_000, addrs: vec![a("192.0.2.9", 100), a("192.0.2.5", 990_000), a("fe80::1", 999_000), a("2001:db8::1", 1_000_000)], ..Default::default() };
        let mut d = Device { mac: String::new(), info: DeviceInfo::default(), seen, map: Some(("lan".into(), 0, StaticMap4 { ip: "192.0.2.7".into(), ..Default::default() })), vendor: String::new(), dns: None, own: None };
        assert_eq!(d.addrs(), vec!["192.0.2.5", "2001:db8::1"]);
        d.seen.addrs.clear();
        assert_eq!(d.addrs(), vec!["192.0.2.7"]);
    }
}
