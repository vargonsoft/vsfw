//! Status > Devices: every device seen on the local networks.
//!
//! The vsfw-usage service (root) calls tick() once a minute: it notes which devices
//! the neighbor tables, DHCP leases, WiFi stations and usage counters show, and keeps
//! when each was first and last seen, its addresses and its lease in devices.json,
//! next to the usage file. What the owner enters (name, icon, ...) is in the
//! configuration (model::DeviceInfo), not here.

use crate::model::Config;
use crate::usage::Usage;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DAY: u64 = 86400;
/// Seen within this time: online. Idle devices are asked for a sign of life every
/// 5 minutes (probe), so one missed answer does not show as offline.
pub const ONLINE: u64 = 12 * 60;
/// Devices not seen for this long are forgotten; private (random) MACs sooner, since
/// phones leave many behind.
const KEEP: u64 = 365 * DAY;
const KEEP_PRIVATE: u64 = 90 * DAY;
const MAX_ADDRS: usize = 40;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Addr {
    pub ip: String,
    pub first: u64,
    pub last: u64,
}

/// An IPv4 lease as watched.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct LeaseSeen {
    pub ip: String,
    /// When it was given; 0: before recording began.
    pub since: u64,
    pub renewed: u64,
    /// 0: never.
    pub expires: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Seen {
    pub first: u64,
    pub last: u64,
    /// The network device it was last seen on ("" when only a lease is known).
    pub dev: String,
    /// Most recently used last.
    pub addrs: Vec<Addr>,
    pub lease: Option<LeaseSeen>,
    /// The host name it last sent with DHCP.
    pub dhcp_name: String,
    /// The name in the lease file: the firewall's own, when it gives the device one.
    pub lease_name: String,
    /// Reverse DNS of its newest address, and when that was looked up.
    pub ptr: String,
    pub ptr_at: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct History {
    /// When recording began.
    pub started: u64,
    pub updated: u64,
    /// By MAC address (lowercase).
    pub devices: BTreeMap<String, Seen>,
}

/// One entry of the neighbor tables.
#[derive(Debug, Clone, PartialEq)]
pub struct Neigh {
    pub ip: String,
    pub dev: String,
    pub mac: String,
    /// Seconds since the device last answered.
    pub age: u64,
}

/// `ip -s -j neigh show`: entries with a MAC address.
pub fn parse_neigh(json: &str) -> Vec<Neigh> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let state = n["state"].as_array().and_then(|s| s.first()).and_then(|s| s.as_str()).unwrap_or("");
            if matches!(state, "FAILED" | "INCOMPLETE" | "NOARP") {
                return None;
            }
            let mac = n["lladdr"].as_str()?.to_ascii_lowercase();
            // Group addresses and 0:0:0:0:0:0 are not devices.
            if !crate::model::is_mac(&mac) || mac == "00:00:00:00:00:00" || u8::from_str_radix(&mac[..2], 16).unwrap_or(1) & 1 == 1 {
                return None;
            }
            let age = if matches!(state, "REACHABLE" | "PERMANENT") { 0 } else { n["confirmed"].as_u64().unwrap_or(0) };
            Some(Neigh { ip: n["dst"].as_str()?.into(), dev: n["dev"].as_str()?.into(), mac, age })
        })
        .collect()
}

/// The firewall's own MAC addresses on the local networks, each with the interfaces
/// that have it: VLANs share their parent's.
pub fn own(c: &Config) -> BTreeMap<String, Vec<&crate::model::Interface>> {
    let mut v: BTreeMap<String, Vec<_>> = BTreeMap::new();
    for i in c.lans() {
        let mac = std::fs::read_to_string(format!("/sys/class/net/{}/address", i.device)).unwrap_or_default().trim().to_ascii_lowercase();
        if crate::model::is_mac(&mac) && mac != "00:00:00:00:00:00" {
            v.entry(mac).or_default().push(i);
        }
    }
    v
}

/// `ip -j addr show`: the firewall's own addresses, in the form of neighbors.
pub fn parse_own(json: &str) -> Vec<Neigh> {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    let mut out = vec![];
    for l in v.as_array().into_iter().flatten() {
        let (Some(dev), Some(mac)) = (l["ifname"].as_str(), l["address"].as_str().filter(|m| crate::model::is_mac(m))) else { continue };
        for ip in l["addr_info"].as_array().into_iter().flatten().filter_map(|a| a["local"].as_str()) {
            out.push(Neigh { ip: ip.into(), dev: dev.into(), mac: mac.to_ascii_lowercase(), age: 0 });
        }
    }
    out
}

/// A random or software-made MAC address (the locally administered bit).
pub fn is_private(mac: &str) -> bool {
    mac.get(..2).and_then(|b| u8::from_str_radix(b, 16).ok()).is_some_and(|b| b & 2 == 2)
}

pub fn is_link_local(ip: &str) -> bool {
    crate::model::is_link_local6(ip)
}

/// The history file next to a usage file.
pub fn beside(usage: &Path) -> PathBuf {
    usage.with_file_name("devices.json")
}

/// Devices the owner deleted, and when. The web interface writes it; the recorder, which
/// keeps the history in memory, applies it. Next to a usage file.
fn deleted_file(usage: &Path) -> PathBuf {
    usage.with_file_name("devices-deleted.json")
}

pub fn deleted(usage: &Path) -> BTreeMap<String, u64> {
    std::fs::read_to_string(deleted_file(usage)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Delete the history of a device. Seen again later, it is a new one.
pub fn delete(usage: &Path, mac: &str, now: u64) -> anyhow::Result<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = deleted(usage);
    v.retain(|_, t| now.saturating_sub(*t) < KEEP);
    v.insert(mac.to_string(), now);
    // Replaced in one step: the recorder may be reading it.
    let (path, tmp) = (deleted_file(usage), usage.with_file_name("devices-deleted.json.new"));
    crate::write_file(&tmp, &serde_json::to_string(&v)?, 0o644)?;
    Ok(std::fs::rename(&tmp, &path)?)
}

impl History {
    /// Drop what is from before each device's deletion.
    pub fn drop_deleted(&mut self, deleted: &BTreeMap<String, u64>) {
        for (mac, &t) in deleted {
            let Some(d) = self.devices.get_mut(mac) else { continue };
            if d.last <= t {
                self.devices.remove(mac);
                continue;
            }
            d.first = d.first.max(t);
            d.addrs.retain(|a| a.last > t || d.lease.as_ref().is_some_and(|l| l.ip == a.ip));
            for a in &mut d.addrs {
                a.first = a.first.max(t);
                a.last = a.last.max(t);
            }
        }
    }

    pub fn load(path: &Path) -> History {
        std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// The device `mac` was there at time `t`.
    fn seen(&mut self, mac: &str, t: u64) -> &mut Seen {
        let d = self.devices.entry(mac.to_string()).or_insert_with(|| Seen { first: t, last: t, ..Default::default() });
        d.first = d.first.min(t);
        d.last = d.last.max(t);
        d
    }

    pub fn add_neigh(&mut self, n: &Neigh, now: u64) {
        // An entry can stay in the table long after the device left; the time since its
        // last answer also overflows on a freshly started kernel.
        if n.age > DAY && self.devices.contains_key(&n.mac) {
            return;
        }
        let t = if n.age > DAY { now } else { now.saturating_sub(n.age) };
        let d = self.seen(&n.mac, t);
        if t >= d.last || d.dev.is_empty() {
            d.dev = n.dev.clone();
        }
        match d.addrs.iter_mut().find(|a| a.ip == n.ip) {
            Some(a) => {
                a.first = a.first.min(t);
                a.last = a.last.max(t);
            }
            None => d.addrs.push(Addr { ip: n.ip.clone(), first: t, last: t }),
        }
        d.addrs.sort_by_key(|a| a.last);
        while d.addrs.len() > MAX_ADDRS {
            d.addrs.remove(0);
        }
    }

    /// An IPv4 lease from the lease file; `given`: the name this firewall gives the
    /// device, `secs`: the configured lease time.
    #[allow(clippy::too_many_arguments)]
    pub fn add_lease(&mut self, mac: &str, ip: &str, host: &str, given: Option<&str>, expires: u64, secs: u64, now: u64) {
        let old = self.devices.get(mac).and_then(|d| d.lease.clone());
        let known = old.as_ref().is_some_and(|l| l.ip == ip && (l.expires == 0 || l.expires >= now.saturating_sub(120) || l.expires == expires));
        // The file holds only the end; a changed end means renewed since the last look.
        let start = if expires == 0 { now } else { expires.saturating_sub(secs).min(now) };
        let lease = match &old {
            Some(l) if known => LeaseSeen { ip: ip.into(), since: l.since, renewed: if l.expires == expires { l.renewed } else { start }, expires },
            // Recording has just begun: the lease may be much older.
            _ if self.updated == 0 => LeaseSeen { ip: ip.into(), since: 0, renewed: start, expires },
            _ => LeaseSeen { ip: ip.into(), since: start, renewed: start, expires },
        };
        let t = lease.renewed;
        let d = self.seen(mac, t);
        d.lease = Some(lease);
        if d.lease_name != host {
            // DNS has changed too: look it up again. A name the firewall gave before stays
            // in the lease file until the next renewal: only a name that is new there
            // while none is given is the device's own.
            d.ptr_at = 0;
            d.lease_name = host.into();
            if !host.is_empty() && given.is_none() {
                d.dhcp_name = host.into();
            }
        }
        if !d.addrs.iter().any(|a| a.ip == ip) {
            d.addrs.push(Addr { ip: ip.into(), first: t, last: t });
            d.addrs.sort_by_key(|a| a.last);
        }
    }

    pub fn prune(&mut self, now: u64) {
        self.devices.retain(|m, d| now.saturating_sub(d.last) < if is_private(m) { KEEP_PRIVATE } else { KEEP });
    }

    /// Add what the system shows now. Only devices on `c`'s local networks.
    pub fn observe(&mut self, c: &Config, usage: &Usage, now: u64) {
        let lans: Vec<&str> = c.lans().map(|i| i.device.as_str()).collect();
        for fam in ["-4", "-6"] {
            let out = std::process::Command::new("ip").args(["-s", "-j", fam, "neigh", "show"]).output().map(|o| o.stdout).unwrap_or_default();
            for n in parse_neigh(&String::from_utf8_lossy(&out)).iter().filter(|n| lans.contains(&n.dev.as_str())) {
                self.add_neigh(n, now);
            }
        }
        // The firewall is not in its own neighbor tables.
        for mac in own(c).into_keys() {
            self.seen(&mac, now);
        }
        let out = std::process::Command::new("ip").args(["-j", "addr", "show"]).output().map(|o| o.stdout).unwrap_or_default();
        for n in parse_own(&String::from_utf8_lossy(&out)).iter().filter(|n| lans.contains(&n.dev.as_str())) {
            self.add_neigh(n, now);
        }
        let mut given: std::collections::HashMap<String, String> = c.device_dns_names().into_iter().collect();
        for s in c.dhcp4.iter().flat_map(|d| &d.static_maps).filter(|s| !s.hostname.is_empty()) {
            given.insert(s.mac.to_ascii_lowercase(), s.hostname.clone());
        }
        for l in crate::web::leases::parse_leases(&std::fs::read_to_string(crate::web::leases::LEASE_FILE).unwrap_or_default()) {
            if !l.v6 && crate::model::is_mac(&l.id) && (l.expires == 0 || l.expires > now) {
                self.add_lease(&l.id, &l.ip, &l.hostname, given.get(&l.id).map(String::as_str), l.expires, lease_secs(c, &l.id, &l.ip), now);
            }
        }
        for s in crate::web::wireless::all_stations(c) {
            self.seen(&s.mac.to_ascii_lowercase(), now);
        }
        for (mac, u) in &usage.devices {
            if let Some(d) = self.devices.get_mut(mac) {
                d.last = d.last.max(u.last_seen);
                // Counted before this history began.
                if let Some(b) = u.hours.front() {
                    d.first = d.first.min(b.0);
                }
            }
        }
        if self.started == 0 {
            self.started = now;
        }
        self.updated = now;
    }
}

/// The lease time configured for a client.
fn lease_secs(c: &Config, mac: &str, ip: &str) -> u64 {
    let map = c.dhcp4.iter().flat_map(|d| &d.static_maps).find(|s| s.mac.eq_ignore_ascii_case(mac) && s.lease_secs > 0).map(|s| s.lease_secs);
    let pool = || c.lans().find(|i| i.net4().is_some_and(|n| crate::model::in_net4(ip, &n))).and_then(|i| c.dhcp4_for(&i.id)).map(|d| d.lease_secs);
    map.or_else(pool).unwrap_or(0).max(120) as u64
}

/// Reverse DNS names (from the firewall's own forwarder), each looked up once an hour,
/// a few a minute.
fn resolve(h: &mut History, now: u64) {
    let server = ("127.0.0.1".to_string(), 53);
    let due = h.devices.values_mut().filter(|d| now.saturating_sub(d.last) < ONLINE && now.saturating_sub(d.ptr_at) >= 3600);
    for d in due.take(20) {
        let newest = |v6: bool| d.addrs.iter().rev().find(|a| a.ip.contains(':') == v6 && !is_link_local(&a.ip)).map(|a| a.ip.clone());
        let Some(ip) = newest(false).or_else(|| newest(true)) else { continue };
        let name = crate::dnsq::query_name(&ip).0;
        match crate::dnsq::lookup(&server, &name, "PTR") {
            Ok(a) => d.ptr = a.records.iter().find(|r| r.1 == "PTR").map(|r| r.3.trim_end_matches('.').to_string()).unwrap_or_default(),
            // No answer: the forwarder is off or restarting. Next minute again.
            Err(_) => return,
        }
        d.ptr_at = now;
    }
}

/// Make the kernel ask devices that have been quiet for a sign of life: an empty UDP
/// packet (port 9, discard) to a device whose neighbor entry is stale sends an ARP
/// request first. Only addresses seen in the last day; nothing is scanned.
fn probe(h: &History, now: u64) {
    let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") else { return };
    let _ = s.set_nonblocking(true);
    for d in h.devices.values().filter(|d| !d.dev.is_empty() && (120..DAY).contains(&now.saturating_sub(d.last))) {
        if let Some(a) = d.addrs.iter().rev().find(|a| !a.ip.contains(':')) {
            let _ = s.send_to(&[], (a.ip.as_str(), 9));
        }
    }
}

/// Once a minute, from the vsfw-usage service.
pub fn tick(h: &mut History, c: &Config, usage: &Usage, path: &Path, now: u64) -> anyhow::Result<()> {
    h.observe(c, usage, now);
    h.drop_deleted(&deleted(path));
    if c.dns.enabled {
        resolve(h, now);
    }
    if now / 60 % 5 == 0 {
        probe(h, now);
    }
    h.prune(now);
    crate::write_file(path, &serde_json::to_string(h)?, 0o644)
}

/// The icons to choose from: (id, name, SVG content in a 24x24 box, drawn as lines).
pub const ICONS: &[(&str, &str, &str)] = &[
    ("computer", "Computer", r#"<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M9 20h6M12 16v4"/>"#),
    ("laptop", "Laptop", r#"<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.5 19h19l-2-4h-15z"/>"#),
    ("phone", "Phone", r#"<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>"#),
    ("tablet", "Tablet", r#"<rect x="4.5" y="3" width="15" height="18" rx="2"/><path d="M11 18h2"/>"#),
    ("watch", "Watch", r#"<rect x="7" y="7" width="10" height="10" rx="2.5"/><path d="M9 7l.7-4h4.6L15 7M9 17l.7 4h4.6l.7-4M12 10v2.2l1.5 1"/>"#),
    ("tv", "Television", r#"<rect x="2.5" y="4.5" width="19" height="12.5" rx="1.5"/><path d="M7 20.5l1.5-3.5M17 20.5L15.5 17"/>"#),
    ("media", "Media player", r#"<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M10.5 9.7v4.6l3.8-2.3z"/><path d="M6 20h12"/>"#),
    ("console", "Game console", r#"<path d="M7.5 7h9a5 5 0 0 1 4.9 4l.9 4.5a2.3 2.3 0 0 1-4 1.9L16.5 15h-9l-1.8 2.4a2.3 2.3 0 0 1-4-1.9L2.6 11a5 5 0 0 1 4.9-4z"/><path d="M8.5 9.5v3M7 11h3M15 11.8h.01M17 10h.01"/>"#),
    ("printer", "Printer", r#"<path d="M7 8V3h10v5M7 17H4.5A1.5 1.5 0 0 1 3 15.5v-6A1.5 1.5 0 0 1 4.5 8h15A1.5 1.5 0 0 1 21 9.5v6a1.5 1.5 0 0 1-1.5 1.5H17"/><path d="M7 14h10v7H7zM17.5 11h.01"/>"#),
    ("camera", "Camera", r#"<path d="M3.5 6.5l13.5-2 1.2 6-13.5 3z"/><path d="M18 6.5l3-.5.5 3-2.8.7M9 13v4l-5 1.5M4 15.5v5"/>"#),
    ("doorbell", "Doorbell", r#"<rect x="7" y="2.5" width="10" height="19" rx="3"/><circle cx="12" cy="8" r="2"/><circle cx="12" cy="15.5" r="2.5"/>"#),
    ("speaker", "Speaker", r#"<rect x="6" y="2.5" width="12" height="19" rx="2"/><circle cx="12" cy="14.5" r="3.5"/><circle cx="12" cy="7" r="1.3"/>"#),
    ("plug", "Smart plug", r#"<path d="M8.5 3v5M15.5 3v5M6 8h12v3.5a6 6 0 0 1-12 0zM12 17.5V21"/>"#),
    ("light", "Light", r#"<path d="M9 17v-1.5c-2-1.2-3-3-3-5.5a6 6 0 0 1 12 0c0 2.5-1 4.3-3 5.5V17zM9.5 20h5"/>"#),
    ("thermostat", "Thermostat", r#"<circle cx="12" cy="12" r="9"/><path d="M12 12l3.5-3.5M7 15.5a6 6 0 1 1 10 0"/>"#),
    ("sensor", "Sensor", r#"<circle cx="12" cy="12" r="2"/><path d="M8.5 15.5a5 5 0 0 1 0-7M15.5 8.5a5 5 0 0 1 0 7M5.6 18.4a9 9 0 0 1 0-12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>"#),
    ("vacuum", "Robot vacuum", r#"<circle cx="12" cy="12" r="9"/><circle cx="12" cy="9" r="2.5"/><path d="M4 16h16"/>"#),
    ("appliance", "Appliance", r#"<rect x="4.5" y="2.5" width="15" height="19" rx="1.5"/><circle cx="12" cy="14" r="4.5"/><path d="M4.5 7h15M7.5 4.8h.01M10 4.8h.01"/>"#),
    ("car", "Car", r#"<path d="M3 16.5v-4l2.5-1L7.5 7h9l2 4.5 2.5 1v4z"/><path d="M5.5 11.5h13"/><circle cx="7.5" cy="17" r="1.8"/><circle cx="16.5" cy="17" r="1.8"/>"#),
    ("router", "Router", r#"<rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 13V6M17 13V6M7 16.5h.01M10.5 16.5h.01M14 16.5h3"/>"#),
    ("ap", "Access point", r#"<path d="M3.5 9.5a12 12 0 0 1 17 0M6.5 12.7a7.8 7.8 0 0 1 11 0M9.4 15.8a3.7 3.7 0 0 1 5.2 0M12 19h.01"/>"#),
    ("switch", "Network switch", r#"<rect x="2.5" y="8" width="19" height="8" rx="1.5"/><path d="M6 13v-2h2v2M11 13v-2h2v2M16 13v-2h2v2"/>"#),
    ("nas", "Network storage", r#"<rect x="4.5" y="3" width="15" height="18" rx="1.5"/><path d="M8 6.5v8M12 6.5v8M16 6.5v8M8 18h.01M11 18h5"/>"#),
    ("server", "Server", r#"<rect x="3" y="3.5" width="18" height="7" rx="1.5"/><rect x="3" y="13.5" width="18" height="7" rx="1.5"/><path d="M6.5 7h.01M6.5 17h.01M10 7h7M10 17h7"/>"#),
    ("vm", "Virtual machine", r#"<rect x="3" y="3" width="13" height="11" rx="1.5"/><path d="M8 18v1.5A1.5 1.5 0 0 0 9.5 21h10a1.5 1.5 0 0 0 1.5-1.5v-8a1.5 1.5 0 0 0-1.5-1.5"/>"#),
    ("unknown", "Unknown", r#"<circle cx="12" cy="12" r="9"/><path d="M9.3 9.5a2.7 2.7 0 1 1 3.9 2.4c-.8.4-1.2.9-1.2 1.9M12 17h.01"/>"#),
];

pub fn icon(id: &str) -> &'static (&'static str, &'static str, &'static str) {
    ICONS.iter().find(|i| i.0 == id).unwrap_or(&ICONS[ICONS.len() - 1])
}

/// Words that name a kind of device: a whole word of the host name, or, for words
/// starting with "*", any part of it. The first match wins.
const NAME_HINTS: &[(&str, &str)] = &[
    ("phone", "*iphone *phone *android *pixel *oneplus galaxy moto"),
    ("tablet", "*ipad *tablet *kindle"),
    ("watch", "*watch"),
    ("vacuum", "*vacuum *roomba *roborock"),
    ("doorbell", "*doorbell"),
    ("camera", "*camera *webcam cam ipcam nvr"),
    ("thermostat", "*thermostat *ecobee"),
    ("console", "*playstation ps4 ps5 *xbox *nintendo steamdeck"),
    ("media", "*chromecast *appletv *firetv *roku shield"),
    ("tv", "tv *bravia *television webostv"),
    ("speaker", "*speaker *sonos *homepod *soundbar echo"),
    ("printer", "*printer *laserjet *officejet *deskjet *epson brw brn"),
    ("plug", "*plug outlet"),
    ("light", "*light *bulb lamp hue"),
    ("sensor", "*sensor *esphome"),
    ("nas", "nas *synology *diskstation *qnap *truenas *unraid"),
    ("laptop", "*laptop *macbook *notebook *thinkpad *chromebook"),
    ("ap", "ap *accesspoint wap"),
    ("switch", "*switch"),
    ("router", "*router *gateway *openwrt *modem"),
    ("server", "*server srv *proxmox pve *docker *pihole *homeassistant"),
    ("vm", "vm"),
    ("computer", "*desktop *imac *macmini pc workstation"),
    ("appliance", "*washer *dryer *dishwasher *fridge *oven"),
    ("car", "*tesla car"),
];
/// The same for makers whose devices are nearly all of one kind (any part of the name).
const VENDOR_HINTS: &[(&str, &str)] = &[
    ("vm", "proxmox|vmware|xensource|parallels|pcs systemtechnik|microsoft hyper"),
    ("nas", "synology|qnap|western digital"),
    ("speaker", "sonos|bose corp"),
    ("console", "nintendo|sony interactive"),
    ("media", "roku"),
    ("tv", "vizio|tcl king|hisense"),
    ("light", "signify|philips lighting|lifx"),
    ("thermostat", "ecobee|nest labs"),
    ("camera", "ring llc|wyze|reolink|hikvision|dahua|amcrest|axis communications|arlo"),
    ("printer", "brother industries|seiko epson|lexmark|kyocera|canon"),
    ("vacuum", "irobot|roborock"),
    ("watch", "garmin|fitbit"),
    ("ap", "ubiquiti|ruckus|aruba"),
    ("switch", "cisco|netgear|juniper|mikrotik|routerboard"),
    ("plug", "tuya|shelly|allterco"),
    ("sensor", "espressif|texas instruments"),
    ("car", "tesla"),
    ("phone", "oneplus|motorola mobility|htc corp"),
    ("server", "super micro|supermicro"),
    ("computer", "raspberry pi|dell |lenovo|asustek|giga-byte|micro-star|intel corp|asrock|liteon|hp inc"),
];

/// The icon that fits a device's names (most telling first) and vendor.
pub fn guess(names: &[&str], vendor: &str) -> &'static str {
    for n in names {
        let n = n.to_ascii_lowercase();
        let host = n.split('.').next().unwrap_or("");
        let joined: String = host.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        // "tv2" is the word "tv" too.
        let words: Vec<&str> = host.split(|c: char| !c.is_ascii_alphanumeric()).flat_map(|w| [w, w.trim_end_matches(|c: char| c.is_ascii_digit())]).collect();
        for (id, hints) in NAME_HINTS {
            if hints.split(' ').any(|h| match h.strip_prefix('*') { Some(p) => joined.contains(p), None => words.contains(&h) }) {
                return id;
            }
        }
    }
    let v = vendor.to_ascii_lowercase() + " ";
    VENDOR_HINTS.iter().find(|(_, h)| h.split('|').any(|h| v.contains(h))).map(|x| x.0).unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn reads_neighbors() {
        let j = r#"[{"dst":"192.0.2.5","dev":"lan0","lladdr":"02:00:00:00:00:0A","used":4,"confirmed":300,"updated":9,"probes":1,"state":["STALE"]},
            {"dst":"2001:db8::5","dev":"lan0","lladdr":"02:00:00:00:00:0a","used":4,"confirmed":30,"updated":9,"probes":1,"state":["REACHABLE"]},
            {"dst":"192.0.2.9","dev":"lan0","state":["FAILED"]},
            {"dst":"192.0.2.255","dev":"lan0","lladdr":"ff:ff:ff:ff:ff:ff","state":["NOARP"]},
            {"dst":"ff02::1","dev":"lan0","lladdr":"33:33:00:00:00:01","state":["STALE"],"confirmed":1}]"#;
        let v = parse_neigh(j);
        assert_eq!(v.iter().map(|n| (n.ip.as_str(), n.mac.as_str(), n.age)).collect::<Vec<_>>(), vec![("192.0.2.5", "02:00:00:00:00:0a", 300), ("2001:db8::5", "02:00:00:00:00:0a", 0)]);
    }

    #[test]
    fn reads_own_addresses() {
        let j = r#"[{"ifname":"lan0","address":"00:00:5E:00:53:01","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":24},{"family":"inet6","local":"fe80::1","prefixlen":64}]},
            {"ifname":"tun0","addr_info":[{"family":"inet","local":"198.51.100.1"}]},{"ifname":"lan1","address":"00:00:5e:00:53:02","addr_info":[]}]"#;
        let n = |ip: &str| Neigh { ip: ip.into(), dev: "lan0".into(), mac: "00:00:5e:00:53:01".into(), age: 0 };
        assert_eq!(parse_own(j), vec![n("192.0.2.1"), n("fe80::1")]);
    }

    #[test]
    fn first_last_and_addresses() {
        let mut h = History::default();
        let n = |ip: &str, age| Neigh { ip: ip.into(), dev: "lan0".into(), mac: "02:00:00:00:00:0a".into(), age };
        h.add_neigh(&n("192.0.2.5", 300), NOW);
        h.add_neigh(&n("2001:db8::5", 0), NOW + 60);
        // The device left; its stale entry stays and does not count as seen.
        h.add_neigh(&n("192.0.2.5", 7200), NOW + 7200 - 300);
        h.add_neigh(&n("192.0.2.5", 3 * DAY), NOW + 3 * DAY);
        let d = &h.devices["02:00:00:00:00:0a"];
        assert_eq!((d.first, d.last, d.dev.as_str()), (NOW - 300, NOW + 60, "lan0"));
        assert_eq!(d.addrs.iter().map(|a| a.ip.as_str()).collect::<Vec<_>>(), vec!["192.0.2.5", "2001:db8::5"]);
        // Private MACs are forgotten after 90 days, others after a year.
        h.devices.insert("00:00:5e:00:53:01".into(), Seen { first: NOW, last: NOW, ..Default::default() });
        h.prune(NOW + 100 * DAY);
        assert_eq!(h.devices.keys().collect::<Vec<_>>(), vec!["00:00:5e:00:53:01"]);
    }

    #[test]
    fn deleting() {
        let m = "00:00:5e:00:53:01";
        let n = |ip: &str| Neigh { ip: ip.into(), dev: "lan0".into(), mac: m.into(), age: 0 };
        let mut h = History::default();
        h.add_neigh(&n("192.0.2.5"), NOW);
        let del = BTreeMap::from([(m.to_string(), NOW + 60)]);
        h.drop_deleted(&del);
        assert!(h.devices.is_empty());
        // Its lease from before does not bring it back.
        h.add_lease(m, "192.0.2.5", "tv", None, NOW + 3600, 3600, NOW + 120);
        h.drop_deleted(&del);
        assert!(h.devices.is_empty());
        // Seen again: it begins anew, and stays.
        h.add_neigh(&n("192.0.2.5"), NOW);
        h.add_neigh(&n("192.0.2.6"), NOW + 180);
        for _ in 0..2 {
            h.drop_deleted(&del);
            let d = &h.devices[m];
            assert_eq!((d.first, d.last, d.addrs.len(), d.addrs[0].ip.as_str()), (NOW + 60, NOW + 180, 1, "192.0.2.6"));
        }
        // The file, next to the usage file.
        let dir = std::env::temp_dir().join(format!("vsfw-devdel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let usage = dir.join("usage.json");
        delete(&usage, "00:00:5e:00:53:02", NOW).unwrap();
        delete(&usage, m, NOW + KEEP).unwrap();
        assert_eq!(deleted(&usage), BTreeMap::from([(m.to_string(), NOW + KEEP)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lease_times() {
        let m = "02:00:00:00:00:0a";
        let mut h = History::default();
        // Found at the first look: held for an unknown time.
        h.add_lease(m, "192.0.2.5", "tv", None, NOW + 3000, 3600, NOW);
        let l = h.devices[m].lease.clone().unwrap();
        assert_eq!((l.since, l.renewed), (0, NOW - 600));
        h.updated = NOW;
        // Renewed half an hour later, then unchanged.
        for t in [1800, 1860] {
            h.add_lease(m, "192.0.2.5", "tv", None, NOW + 1790 + 3600, 3600, NOW + t);
            let l = h.devices[m].lease.clone().unwrap();
            assert_eq!((l.since, l.renewed), (0, NOW + 1790));
        }
        // Another address: a new lease.
        h.devices.get_mut(m).unwrap().ptr_at = NOW;
        h.add_lease(m, "192.0.2.6", "den-tv", Some("den-tv"), NOW + 9000, 3600, NOW + 5410);
        let d = &h.devices[m];
        assert_eq!(d.lease.as_ref().unwrap().since, NOW + 5400);
        // The name the firewall gave it is not the device's own; DNS is looked up again.
        assert_eq!((d.addrs.len(), d.dhcp_name.as_str(), d.last, d.ptr_at), (2, "tv", NOW + 5400, 0));
        // Given again long after it ended: new too.
        h.add_lease(m, "192.0.2.6", "", None, NOW + 103_600, 3600, NOW + 100_030);
        assert_eq!(h.devices[m].lease.as_ref().unwrap().since, NOW + 100_000);
    }

    #[test]
    fn guesses_icons() {
        assert_eq!(guess(&["Dads-iPhone"], ""), "phone");
        assert_eq!(guess(&["living-room-tv2.example.test"], "Proxmox Server Solutions GmbH"), "tv");
        assert_eq!(guess(&["", "apollo"], "Synology Incorporated"), "nas"); // not "ap"
        assert_eq!(guess(&["DESKTOP-AB12"], ""), "computer");
        assert_eq!(guess(&["host"], "Example Corp"), "unknown");
        for (id, _) in NAME_HINTS.iter().chain(VENDOR_HINTS) {
            assert_eq!(icon(id).0, *id);
        }
        assert!(is_private("0a:00:00:00:00:01") && !is_private("00:00:5e:00:53:01"));
    }
}
