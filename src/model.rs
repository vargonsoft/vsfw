//! The vsfw configuration model. This is the single source of truth: the web UI
//! edits it, the importer produces it, and the generators turn it into system
//! config files. It is stored as TOML (default /etc/vsfw/config.toml, mode 0600).
//!
//! Interfaces have a short id ("wan", "lan", "opt1", ...) that rules, DHCP and
//! NAT refer to. Each has a role: "wan" (upstream: NAT, blocks, default route)
//! or "lan" (internal).
//!
//! Addresses in rules use a small text syntax so they're easy to edit:
//!   any | self | <id>-net | <id>-address | <ip> | <ip/prefix> | <alias name>
//! Ports: "" (any), "80", "1000-2000", or the name of a port alias.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

pub const CONFIG_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub version: u32,
    /// Master switch for Dynamic DNS updates (each entry also has its own).
    /// Imports leave it off, so a new firewall doesn't fight the old one.
    pub ddns_enabled: bool,
    pub system: System,
    pub management: Management,
    pub nat: Nat,
    pub dns: Dns,
    pub upnp: Upnp,
    pub interfaces: Vec<Interface>,
    pub aliases: Vec<Alias>,
    pub rules: Vec<Rule>,
    /// Firewall > Schedules: weekly time ranges that rules can be limited to.
    pub schedules: Vec<Schedule>,
    pub dhcp4: Vec<Dhcp4>,
    pub dhcp6: Vec<Dhcp6>,
    pub users: Vec<User>,
    pub ddns: Vec<Ddns>,
    pub logging: Logging,
    pub routes: Vec<StaticRoute>,
    pub gateway_monitor: GatewayMonitor,
    /// The WAN whose gateway is the default route, per IP version (interface
    /// id); empty: the first WAN. The other WANs' default routes are backups.
    pub default_wan4: String,
    pub default_wan6: String,
    pub ntp: Ntp,
    /// Smart queue management (CAKE) per WAN.
    pub sqm: Vec<Sqm>,
    /// Firewall > Traffic Shaper: priorities and bandwidth limits.
    pub qos: Qos,
    /// Interfaces > Bridges: devices that join network ports into one network.
    pub bridges: Vec<Bridge>,
    /// Interfaces > Wireless: WiFi access points.
    pub wifi: Wifi,
    pub updates: Updates,
    pub notifications: Notifications,
    pub geoip: Geoip,
    /// VPN > Tailscale.
    pub tailscale: Tailscale,
    /// System > Backup: full backups, automatic backups and where they are copied.
    pub backup: Backup,
    /// Status > Devices: what the owner entered about devices, by MAC address.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<DeviceInfo>,
}

/// What the owner entered about one device (Status > Devices). Empty fields are
/// guessed or looked up.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct DeviceInfo {
    /// Lowercase, with colons.
    pub mac: String,
    /// Any text; dns_label() of it goes into local DNS.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// An id from crate::devices::ICONS.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub icon: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub manufacturer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub notes: String,
}

impl DeviceInfo {
    /// Nothing entered: not worth a record.
    pub fn is_blank(&self) -> bool {
        *self == DeviceInfo { mac: self.mac.clone(), ..Default::default() }
    }
}

/// A device name as a host name: "Dad's TV" -> "dads-tv". None when nothing usable is left.
pub fn dns_label(name: &str) -> Option<String> {
    let mut o = String::new();
    for ch in name.chars().filter(|c| !matches!(c, '\'' | '\u{2019}')) {
        if ch.is_ascii_alphanumeric() {
            o.push(ch.to_ascii_lowercase());
        } else if !o.is_empty() && !o.ends_with('-') {
            o.push('-');
        }
    }
    o.truncate(63);
    let o = o.trim_end_matches('-').to_string();
    is_hostname(&o).then_some(o)
}

pub fn validate_device(d: &DeviceInfo) -> Vec<String> {
    let mut e = vec![];
    if !is_mac(&d.mac) {
        e.push(format!("'{}' is not a MAC address.", d.mac));
    }
    for (what, v) in [("name", &d.name), ("type", &d.kind), ("manufacturer", &d.manufacturer), ("model", &d.model), ("operating system", &d.os), ("version", &d.os_version)] {
        if v.chars().count() > 100 || v.chars().any(char::is_control) {
            e.push(format!("The {what} must be one line of at most 100 characters."));
        }
    }
    if d.notes.chars().count() > 4000 {
        e.push("The notes must be at most 4000 characters.".into());
    }
    if !d.icon.is_empty() && !crate::devices::ICONS.iter().any(|i| i.0 == d.icon) {
        e.push(format!("Unknown icon '{}'.", d.icon));
    }
    e
}

/// Email and webhook notifications (the vsfw-notify service).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Notifications {
    pub email: NotifyEmail,
    pub webhook: NotifyWebhook,
    /// Ids from crate::notify::EVENTS.
    pub events: Vec<String>,
}

impl Default for Notifications {
    fn default() -> Self {
        Notifications {
            email: NotifyEmail::default(),
            webhook: NotifyWebhook::default(),
            events: ["gateway", "rollback", "ddns", "updates", "services"].map(String::from).to_vec(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotifyEmail {
    pub enabled: bool,
    pub server: String,
    pub port: u16,
    /// starttls | tls | none
    pub security: String,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
    /// A PEM file with the CA of a private mail server; blank: the system's CAs.
    pub ca_file: String,
}

impl Default for NotifyEmail {
    fn default() -> Self {
        NotifyEmail { enabled: false, server: String::new(), port: 587, security: "starttls".into(), username: String::new(), password: String::new(), from: String::new(), to: vec![], ca_file: String::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NotifyWebhook {
    pub enabled: bool,
    pub url: String,
    /// json | ntfy | discord | slack
    pub format: String,
}

impl Default for NotifyWebhook {
    fn default() -> Self {
        NotifyWebhook { enabled: false, url: String::new(), format: "json".into() }
    }
}

fn valid_mailbox(s: &str) -> bool {
    matches!(s.split_once('@'), Some((l, d)) if !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'))
        && s.chars().all(|c| c.is_ascii_graphic() && !"<>,;\"()[]\\".contains(c))
}

pub fn validate_notifications(n: &Notifications) -> Vec<String> {
    let mut e = vec![];
    let m = &n.email;
    if m.enabled {
        if m.server.is_empty() || !m.server.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
            e.push("Notifications: the mail server must be a host name or address.".into());
        }
        if m.port == 0 {
            e.push("Notifications: the mail server port must be 1-65535.".into());
        }
        if !["starttls", "tls", "none"].contains(&m.security.as_str()) {
            e.push(format!("Notifications: unknown security '{}'.", m.security));
        }
        if !m.username.is_empty() && m.security == "none" {
            e.push("Notifications: a mail login needs STARTTLS or TLS; the password would cross the network unencrypted.".into());
        }
        if [&m.username, &m.password, &m.ca_file].iter().any(|s| s.contains(['\r', '\n'])) {
            e.push("Notifications: the mail login and CA file cannot contain line breaks.".into());
        }
        if !valid_mailbox(&m.from) {
            e.push(format!("Notifications: '{}' is not an email address (From).", m.from));
        }
        if m.to.is_empty() {
            e.push("Notifications: at least one recipient is needed.".into());
        }
        for t in m.to.iter().filter(|t| !valid_mailbox(t)) {
            e.push(format!("Notifications: '{t}' is not an email address."));
        }
        if !m.ca_file.is_empty() && !m.ca_file.starts_with('/') {
            e.push("Notifications: the CA file must be an absolute path.".into());
        }
    }
    let w = &n.webhook;
    if w.enabled {
        if !(w.url.starts_with("https://") || w.url.starts_with("http://")) || w.url.contains(char::is_whitespace) {
            e.push("Notifications: the webhook URL must start with https:// or http://.".into());
        }
        if !["json", "ntfy", "discord", "slack"].contains(&w.format.as_str()) {
            e.push(format!("Notifications: unknown webhook format '{}'.", w.format));
        }
    }
    for ev in n.events.iter().filter(|ev| !crate::notify::EVENTS.iter().any(|(id, ..)| id == ev)) {
        e.push(format!("Notifications: unknown event '{ev}'."));
    }
    e
}

/// Automatic Debian updates (the vsfw-updates timer).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Updates {
    /// off | security | all
    pub auto: String,
    /// Daily, local time "HH:MM".
    pub time: String,
    /// Restart afterwards when a new kernel (or a package) needs it.
    pub reboot: bool,
}

impl Default for Updates {
    fn default() -> Self {
        Updates { auto: "off".into(), time: "04:00".into(), reboot: false }
    }
}

pub fn valid_hhmm(s: &str) -> bool {
    matches!(s.split_once(':'), Some((h, m)) if h.len() == 2 && m.len() == 2 && h.parse::<u8>().is_ok_and(|h| h < 24) && m.parse::<u8>().is_ok_and(|m| m < 60))
}

/// System > Backup. A full backup holds the configuration and the firewall's state
/// (certificates, SSH host keys, DHCP leases, Tailscale identity, history), encrypted
/// with the passphrase (see crate::backup).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Backup {
    /// Encrypts every full backup. Without it the firewall makes none.
    pub passphrase: String,
    /// Automatic backups: off | daily | weekly.
    pub schedule: String,
    /// Local time "HH:MM".
    pub time: String,
    /// Weekly backups: Mon .. Sun.
    pub weekday: String,
    /// Backups kept on the firewall (/var/lib/vsfw/backups).
    pub keep: u32,
    /// Where each new backup is copied.
    pub destinations: Vec<BackupDest>,
}

impl Default for Backup {
    fn default() -> Self {
        Backup { passphrase: String::new(), schedule: "off".into(), time: "03:30".into(), weekday: "Sun".into(), keep: 7, destinations: vec![] }
    }
}

/// A place backups are copied to. The fields used depend on the kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct BackupDest {
    pub name: String,
    /// sftp | smb | webdav | s3 | email
    pub kind: String,
    pub enabled: bool,
    /// sftp, smb: server name or address. 0 port: the protocol's default.
    pub host: String,
    pub port: u16,
    /// sftp, smb: folder on the server; s3: key prefix (folder) in the bucket.
    pub path: String,
    /// sftp, smb, webdav: sign-in. sftp without a password uses the firewall's backup key.
    pub username: String,
    pub password: String,
    /// smb: share name and (optional) domain or workgroup.
    pub share: String,
    pub domain: String,
    /// webdav: the folder's URL.
    pub url: String,
    /// s3: endpoint URL (https://s3.<region>.amazonaws.com, a Backblaze B2 or MinIO address).
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    /// email: recipients; blank: those of System > Notifications.
    pub to: Vec<String>,
    /// Backups kept there (older ones are deleted); 0: all. Not for email.
    pub keep: u32,
}

pub const BACKUP_KINDS: &[(&str, &str)] = &[
    ("sftp", "SFTP (SSH server, NAS)"),
    ("smb", "SMB / Windows share (NAS)"),
    ("webdav", "WebDAV (Nextcloud, ownCloud, NAS)"),
    ("s3", "S3-compatible storage (AWS, Backblaze B2, MinIO, Wasabi)"),
    ("email", "Email attachment"),
];

pub const WEEKDAYS: &[&str] = &["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

pub fn validate_backup(b: &Backup) -> Vec<String> {
    let mut e = vec![];
    if !b.passphrase.is_empty() && b.passphrase.chars().count() < 10 {
        e.push("Backup: the passphrase needs at least 10 characters.".into());
    }
    if !["off", "daily", "weekly"].contains(&b.schedule.as_str()) {
        e.push(format!("Backup: unknown schedule '{}'.", b.schedule));
    }
    if b.schedule != "off" && b.passphrase.is_empty() {
        e.push("Backup: automatic backups need a passphrase.".into());
    }
    if !valid_hhmm(&b.time) {
        e.push(format!("Backup: '{}' is not a time (HH:MM).", b.time));
    }
    if !WEEKDAYS.contains(&b.weekday.as_str()) {
        e.push(format!("Backup: '{}' is not a weekday (Mon .. Sun).", b.weekday));
    }
    if !(1..=365).contains(&b.keep) {
        e.push("Backup: keep 1 to 365 backups on the firewall.".into());
    }
    for (n, d) in b.destinations.iter().enumerate() {
        if b.destinations[..n].iter().any(|x| x.name == d.name) {
            e.push(format!("Backup destination '{}': the name is used twice.", d.name));
        }
        e.extend(validate_backup_dest(d).into_iter().map(|x| format!("Backup destination '{}': {x}", d.name)));
    }
    e
}

pub fn validate_backup_dest(d: &BackupDest) -> Vec<String> {
    let mut e = vec![];
    let need = |e: &mut Vec<String>, v: &str, what: &str| {
        if v.trim().is_empty() {
            e.push(format!("{what} is required."));
        }
    };
    if d.name.trim().is_empty() || d.name.chars().any(|c| c.is_control()) {
        e.push("a name is required.".into());
    }
    let url_ok = |u: &str| u.starts_with("https://") || u.starts_with("http://");
    match d.kind.as_str() {
        "sftp" => {
            need(&mut e, &d.host, "The server");
            need(&mut e, &d.username, "The user name");
        }
        "smb" => {
            need(&mut e, &d.host, "The server");
            need(&mut e, &d.share, "The share");
            need(&mut e, &d.username, "The user name");
        }
        "webdav" => {
            if !url_ok(&d.url) {
                e.push("the folder URL must start with https:// or http://.".into());
            }
        }
        "s3" => {
            if !url_ok(&d.endpoint) {
                e.push("the endpoint must start with https:// or http://.".into());
            }
            need(&mut e, &d.bucket, "The bucket");
            need(&mut e, &d.region, "The region");
            need(&mut e, &d.access_key, "The access key");
            need(&mut e, &d.secret_key, "The secret key");
        }
        "email" => {
            if d.to.iter().any(|t| !t.contains('@')) {
                e.push("each recipient must be an email address.".into());
            }
        }
        k => e.push(format!("unknown kind '{k}'.")),
    }
    if [&d.host, &d.path, &d.share, &d.username, &d.domain, &d.bucket].iter().any(|v| v.chars().any(|c| c.is_control() || c == '"')) {
        e.push("names and paths cannot hold quotes or control characters.".into());
    }
    if d.kind == "smb" && [&d.path, &d.share].iter().any(|v| v.contains(';')) {
        e.push("the share and the folder cannot hold a semicolon.".into());
    }
    if [&d.password, &d.secret_key, &d.access_key].iter().any(|v| v.chars().any(|c| c.is_control())) {
        e.push("passwords and keys cannot hold control characters.".into());
    }
    if !d.host.is_empty() && !is_hostname_or_ip(&d.host) {
        e.push(format!("'{}' is not a host name or address.", d.host));
    }
    e
}

pub fn validate_updates(u: &Updates) -> Vec<String> {
    let mut e = vec![];
    if !["off", "security", "all"].contains(&u.auto.as_str()) {
        e.push(format!("Updates: unknown mode '{}'.", u.auto));
    }
    if !valid_hhmm(&u.time) {
        e.push(format!("Updates: '{}' is not a time (HH:MM).", u.time));
    }
    e
}

/// QoS priority classes: the key, the label, and the DSCP value that puts traffic in
/// CAKE's matching diffserv4 tin (Voice, Video, Best Effort, Bulk).
pub const QOS_PRIORITIES: &[(&str, &str, u8)] = &[
    ("highest", "Highest: calls, games, DNS", 46),
    ("high", "High: video calls, streaming", 34),
    ("normal", "Normal", 0),
    ("low", "Low: backups, downloads, updates", 8),
];

/// Interfaces > Wireless: WiFi radios as access points (hostapd).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Wifi {
    /// ISO 3166 country code (crate::countries): which channels and powers are allowed.
    pub country: String,
    pub radios: Vec<Radio>,
}

/// A WiFi card (its network device, e.g. wlan0) and the networks it serves.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Radio {
    pub device: String,
    pub enabled: bool,
    /// "ap" (serves networks; also when empty) or "client" (joins a network, e.g. as a WAN).
    pub mode: String,
    /// Client mode: the network to join.
    pub client: WifiClient,
    /// "2g" (2.4 GHz) or "5g".
    pub band: String,
    /// 0: chosen automatically (needs driver support).
    pub channel: u16,
    /// Channel width in MHz: 20, 40, 80 or 160 (5 GHz).
    pub width: u16,
    /// WiFi 6 (802.11ax) on cards that have it.
    pub wifi6: bool,
    pub description: String,
    /// The first network is the radio's own device; the others get devices of their own.
    pub networks: Vec<Ssid>,
}

/// The network a radio in client mode joins.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct WifiClient {
    pub ssid: String,
    /// "wpa2-wpa3" (whichever the network offers), "wpa3", "wpa2" or "open".
    pub security: String,
    pub passphrase: String,
    /// The network does not broadcast its name.
    pub hidden: bool,
}

impl Radio {
    pub fn is_client(&self) -> bool {
        self.mode == "client"
    }
}

/// One network (SSID) of a radio. Its device is used like a network port: an interface's
/// port, or a bridge member.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Ssid {
    pub enabled: bool,
    /// The network device: the radio's for the first network, e.g. wlan0_1 for others.
    pub device: String,
    pub ssid: String,
    /// "wpa2", "wpa3", "wpa2-wpa3" or "open".
    pub security: String,
    pub passphrase: String,
    pub hidden: bool,
    /// Clients of this network cannot reach each other directly.
    pub isolate: bool,
}

pub const WIFI_SECURITY: &[(&str, &str)] = &[
    ("wpa2-wpa3", "WPA2 and WPA3 (recommended)"),
    ("wpa3", "WPA3 only"),
    ("wpa2", "WPA2 only"),
    ("open", "Open: no password, not encrypted"),
];

pub const WIFI_CHANNELS_2G: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
pub const WIFI_CHANNELS_5G: &[u16] = &[36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];

impl Wifi {
    /// The SSID using a device, with its radio.
    pub fn ssid_of(&self, dev: &str) -> Option<(&Radio, &Ssid)> {
        self.radios.iter().find_map(|r| r.networks.iter().find(|s| s.device == dev).map(|s| (r, s)))
    }
}

pub fn validate_wifi(c: &Config) -> Vec<String> {
    let mut e = vec![];
    let w = &c.wifi;
    let on = w.radios.iter().any(|r| r.enabled);
    if on && crate::countries::name(&w.country).is_none() {
        e.push("WiFi: choose the country the firewall is in (Interfaces > Wireless).".into());
    }
    let mut devs = std::collections::BTreeSet::new();
    for r in &w.radios {
        e.extend(validate_radio(r).into_iter().map(|m| format!("WiFi {}: {m}", r.device)));
        for s in &r.networks {
            if !devs.insert(s.device.clone()) {
                e.push(format!("WiFi: device {} is used twice.", s.device));
            }
        }
        if r.is_client() && c.bridges.iter().any(|b| b.members.contains(&r.device)) {
            e.push(format!("WiFi {}: a card in client mode cannot be a bridge port.", r.device));
        }
        if r.enabled && c.interfaces.iter().any(|i| i.is_wan() && r.networks.iter().any(|s| s.device == i.device)) {
            e.push(format!("WiFi {}: a WAN cannot use an access point's network.", r.device));
        }
    }
    e
}

pub fn validate_radio(r: &Radio) -> Vec<String> {
    let mut e = vec![];
    if !is_device_name(&r.device) {
        e.push(format!("'{}' is not a valid device name.", r.device));
    }
    if r.is_client() {
        let k = &r.client;
        if k.ssid.is_empty() || k.ssid.len() > 32 || k.ssid.chars().any(char::is_control) {
            e.push("the network name must be 1 to 32 bytes long, without control characters.".into());
        }
        match k.security.as_str() {
            "open" => {}
            "wpa2" | "wpa2-wpa3" | "wpa3" => {
                let n = k.passphrase.chars().count();
                if !(8..=63).contains(&n) || !k.passphrase.chars().all(|c| (' '..='~').contains(&c)) {
                    e.push("the password must be 8 to 63 printable ASCII characters.".into());
                }
            }
            _ => e.push("unknown security.".into()),
        }
        if !r.networks.is_empty() {
            e.push("a card in client mode serves no networks of its own.".into());
        }
        return e;
    }
    if !matches!(r.mode.as_str(), "" | "ap") {
        e.push(format!("unknown mode '{}'.", r.mode));
    }
    let channels = match r.band.as_str() {
        "2g" => WIFI_CHANNELS_2G,
        "5g" => WIFI_CHANNELS_5G,
        _ => {
            e.push("the band must be 2.4 GHz or 5 GHz.".into());
            &[][..]
        }
    };
    if r.channel != 0 && !channels.is_empty() && !channels.contains(&r.channel) {
        e.push(format!("channel {} is not a {} channel.", r.channel, if r.band == "2g" { "2.4 GHz" } else { "5 GHz" }));
    }
    match (r.band.as_str(), r.width) {
        (_, 20) | ("2g", 40) | ("5g", 40) => {}
        ("5g", 80) if r.channel != 165 => {}
        ("5g", 80) => e.push("channel 165 allows 20 MHz only.".into()),
        ("5g", 160) if matches!(r.channel, 36..=64 | 100..=128) => {}
        ("5g", 160) => e.push("160 MHz needs a channel from 36 to 64 or from 100 to 128 (not automatic).".into()),
        _ => e.push(format!("a width of {} MHz is not possible on this band.", r.width)),
    }
    if r.networks.is_empty() {
        e.push("at least one network is needed.".into());
    }
    if let Some(first) = r.networks.first() {
        if first.device != r.device {
            e.push("the first network must use the radio's own device.".into());
        }
    }
    for s in &r.networks {
        e.extend(validate_ssid(s).into_iter().map(|m| format!("network '{}': {m}", s.ssid)));
    }
    e
}

pub fn validate_ssid(s: &Ssid) -> Vec<String> {
    let mut e = vec![];
    if s.ssid.is_empty() || s.ssid.len() > 32 {
        e.push("the network name must be 1 to 32 bytes long.".into());
    }
    if s.ssid.chars().any(char::is_control) {
        e.push("the network name cannot contain control characters.".into());
    }
    if !is_device_name(&s.device) {
        e.push(format!("'{}' is not a valid device name.", s.device));
    }
    match s.security.as_str() {
        "open" => {}
        "wpa2" | "wpa2-wpa3" | "wpa3" => {
            let n = s.passphrase.chars().count();
            if !(8..=63).contains(&n) || !s.passphrase.chars().all(|c| (' '..='~').contains(&c)) {
                e.push("the password must be 8 to 63 printable ASCII characters.".into());
            }
        }
        _ => e.push("unknown security.".into()),
    }
    e
}

/// A bridge: a device (br0) that joins network ports into one network, like a switch.
/// An interface uses it as its network port.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Bridge {
    /// The device name, e.g. br0.
    pub device: String,
    /// Network ports (devices) joined to it.
    pub members: Vec<String>,
    /// Spanning tree protocol, against loops when two members reach the same switch.
    pub stp: bool,
    pub description: String,
}

pub fn validate_bridge(c: &Config, b: &Bridge) -> Vec<String> {
    let mut e = vec![];
    let name = &b.device;
    if !is_device_name(name) || name.contains('.') {
        e.push(format!("Bridge name '{name}' is not a valid device name: letters, digits, - and _, at most 15 characters. Example: br0."));
    }
    if c.bridges.iter().filter(|x| x.device == *name).count() > 1 {
        e.push(format!("There is more than one bridge {name}."));
    }
    if b.members.is_empty() {
        e.push(format!("Bridge {name}: at least one network port is needed."));
    }
    for m in &b.members {
        if !is_device_name(m) {
            e.push(format!("Bridge {name}: '{m}' is not a valid device name."));
        } else if m == name || c.bridges.iter().any(|x| x.device == *m) {
            e.push(format!("Bridge {name}: a bridge cannot be a member of a bridge."));
        } else if c.bridges.iter().any(|x| x.device != *name && x.members.contains(m)) {
            e.push(format!("Bridge {name}: {m} is already a member of another bridge."));
        } else if let Some(i) = c.interfaces.iter().find(|i| i.device == *m) {
            e.push(format!("Bridge {name}: {m} is the network port of interface {}. A bridge member has no addresses of its own.", i.label()));
        } else if let Some(i) = c.interfaces.iter().find(|i| i.vlan_parent == *m) {
            e.push(format!("Bridge {name}: {m} carries VLAN interface {}. Put the VLAN on the bridge instead.", i.label()));
        }
    }
    if b.members.iter().collect::<std::collections::BTreeSet<_>>().len() != b.members.len() {
        e.push(format!("Bridge {name}: a port is listed twice."));
    }
    if c.interfaces.iter().any(|i| i.device == *name && i.is_wan()) {
        e.push(format!("Bridge {name}: a WAN cannot use a bridge."));
    }
    e
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Qos {
    /// First match wins.
    pub rules: Vec<QosRule>,
    pub limits: Vec<BandwidthLimit>,
}

/// A priority for connections through a WAN, matched on the upload side: the LAN
/// host (before outbound NAT) and the remote end.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct QosRule {
    pub enabled: bool,
    /// A QOS_PRIORITIES key.
    pub priority: String,
    /// Address spec of the LAN side ("any" or empty: any).
    pub local: String,
    /// Address spec of the internet side.
    pub remote: String,
    /// any | tcp | udp | tcp/udp
    pub protocol: String,
    /// Port, range or port alias: the remote port of connections from the LAN, or the
    /// local port of a forwarded service.
    pub port: String,
    pub description: String,
}

/// A speed cap on internet traffic of hosts: each host on its own, or all together.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct BandwidthLimit {
    pub enabled: bool,
    /// Address spec: host, network, interface subnet or alias.
    pub target: String,
    /// Each host gets the speeds (true), or the hosts share them (false).
    pub per_host: bool,
    /// kbit/s; 0 = not limited.
    pub download_kbit: u32,
    pub upload_kbit: u32,
    pub description: String,
}

fn spec_or_any(s: &str) -> &str {
    if s.is_empty() { "any" } else { s }
}

pub fn validate_qos_rule(c: &Config, r: &QosRule) -> Vec<String> {
    let mut e = vec![];
    if !QOS_PRIORITIES.iter().any(|p| p.0 == r.priority) {
        e.push(format!("Unknown priority '{}'.", r.priority));
    }
    for (what, a) in [("Local hosts", &r.local), ("Remote hosts", &r.remote)] {
        e.extend(check_addr(c, spec_or_any(a)).map(|m| format!("{what}: {m}")));
    }
    if !["any", "tcp", "udp", "tcp/udp"].contains(&r.protocol.as_str()) {
        e.push(format!("Unknown protocol '{}'.", r.protocol));
    }
    if !r.port.is_empty() && r.protocol == "any" {
        e.push("A port needs TCP or UDP.".into());
    }
    e.extend(check_port(c, &r.port).map(|m| format!("Port: {m}")));
    e
}

pub fn validate_bandwidth_limit(c: &Config, l: &BandwidthLimit) -> Vec<String> {
    let mut e = vec![];
    e.extend(check_addr(c, spec_or_any(&l.target)).map(|m| format!("Hosts: {m}")));
    if l.download_kbit == 0 && l.upload_kbit == 0 {
        e.push("Enter the download or upload limit.".into());
    }
    for (what, v) in [("download", l.download_kbit), ("upload", l.upload_kbit)] {
        if v != 0 && !(64..=10_000_000).contains(&v) {
            e.push(format!("The {what} limit must be between 0.064 and 10000 Mbit/s."));
        }
    }
    e
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Sqm {
    /// WAN interface id.
    pub interface: String,
    pub enabled: bool,
    /// kbit/s; 0 = this direction is not shaped.
    pub download_kbit: u32,
    pub upload_kbit: u32,
    /// Link type: a crate::sqm::LINKS keyword ("" = none).
    pub link: String,
}

pub fn validate_sqm(c: &Config, q: &Sqm) -> Vec<String> {
    let mut e = vec![];
    let name = c.iface(&q.interface).map(|i| i.label()).unwrap_or_else(|| q.interface.clone());
    if !c.iface(&q.interface).is_some_and(|i| i.is_wan()) {
        e.push(format!("Traffic shaper: '{}' is not a WAN interface.", q.interface));
    }
    if !crate::sqm::LINKS.iter().any(|(k, _)| *k == q.link) {
        e.push(format!("Traffic shaper {name}: unknown link type '{}'.", q.link));
    }
    if q.enabled && q.download_kbit == 0 && q.upload_kbit == 0 {
        e.push(format!("Traffic shaper {name}: enter the download or upload speed."));
    }
    for (what, v) in [("download", q.download_kbit), ("upload", q.upload_kbit)] {
        if v != 0 && !(64..=10_000_000).contains(&v) {
            e.push(format!("Traffic shaper {name}: the {what} speed must be between 0.064 and 10000 Mbit/s."));
        }
    }
    e
}

/// Time synchronization (chrony): the servers to follow and the interfaces served.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Ntp {
    /// Synchronize the system clock.
    pub enabled: bool,
    pub servers: Vec<NtpServer>,
    /// Interface ids whose clients may query the firewall's clock (empty = none).
    pub serve: Vec<String>,
}

impl Default for Ntp {
    fn default() -> Self {
        Ntp { enabled: true, servers: vec![NtpServer { address: "2.debian.pool.ntp.org".into(), enabled: true, pool: true, nts: false }], serve: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NtpServer {
    /// Hostname or IP address.
    pub address: String,
    pub enabled: bool,
    /// The name resolves to several servers (a pool); several of them are used.
    pub pool: bool,
    /// Authenticate the server with Network Time Security (RFC 8915).
    pub nts: bool,
}

impl Default for NtpServer {
    fn default() -> Self {
        NtpServer { address: String::new(), enabled: true, pool: false, nts: false }
    }
}

/// A route to a network through a gateway other than the default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct StaticRoute {
    pub enabled: bool,
    /// Destination network in CIDR notation (IPv4 or IPv6).
    pub network: String,
    /// Next hop; blank = the network is directly reachable on the interface;
    /// "dhcp" = the gateway learned on that WAN by DHCP (IPv4) or router advertisements (IPv6).
    pub gateway: String,
    /// Interface id the route leaves through.
    pub interface: String,
    pub description: String,
}

impl Default for StaticRoute {
    fn default() -> Self {
        StaticRoute { enabled: true, network: String::new(), gateway: String::new(), interface: "lan".into(), description: String::new() }
    }
}

/// Thresholds for gateway monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct GatewayMonitor {
    /// Milliseconds of average latency at which a gateway is degraded, and down.
    pub latency_high: u32,
    pub latency_down: u32,
    /// Percent packet loss at which a gateway is degraded, and down.
    pub loss_high: u32,
    pub loss_down: u32,
}

impl Default for GatewayMonitor {
    fn default() -> Self {
        GatewayMonitor { latency_high: 200, latency_down: 500, loss_high: 10, loss_down: 20 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Logging {
    /// Log packets dropped by the default deny rules.
    pub default_deny: bool,
    /// Log packets dropped by "Block private networks" and "Block bogon networks".
    pub protect: bool,
    /// Most log entries per second for the two above (rules with Log set are not limited).
    pub rate: u32,
    /// Most disk space the system journal may use, in MB.
    pub journal_mb: u32,
    /// Sending logs to remote syslog servers.
    pub remote: RemoteSyslog,
}

impl Default for Logging {
    fn default() -> Self {
        Logging { default_deny: true, protect: true, rate: 10, journal_mb: 64, remote: RemoteSyslog::default() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RemoteSyslog {
    pub enabled: bool,
    /// host, host:port, [IPv6]:port; port 514 when not given.
    pub servers: Vec<String>,
    /// "udp", "tcp" or "tls".
    pub protocol: String,
    /// "rfc3164" (BSD) or "rfc5424".
    pub format: String,
    /// Log source ids of Status > Logs; "system" is everything.
    pub sources: Vec<String>,
    /// Interface id whose address entries are sent from; "" = by the routing table.
    pub source: String,
    /// TLS: a PEM file with the servers' CA; "" = the system's CAs.
    pub ca_file: String,
}

impl Default for RemoteSyslog {
    fn default() -> Self {
        RemoteSyslog { enabled: false, servers: vec![], protocol: "udp".into(), format: "rfc3164".into(), sources: vec!["system".into()], source: String::new(), ca_file: String::new() }
    }
}

pub fn validate_remote_syslog(r: &RemoteSyslog) -> Vec<String> {
    let mut e = vec![];
    if !r.enabled {
        return e;
    }
    if r.servers.is_empty() {
        e.push("At least one remote server is needed.".into());
    }
    if r.servers.len() > 4 {
        e.push("At most 4 remote servers.".into());
    }
    for s in &r.servers {
        if crate::syslog::host_port_or(s, crate::syslog::default_port(&r.protocol)).is_none() {
            e.push(format!("'{s}' is not a host name or IP address with an optional port."));
        }
    }
    if !["udp", "tcp", "tls"].contains(&r.protocol.as_str()) {
        e.push(format!("Unknown protocol '{}'.", r.protocol));
    }
    if r.protocol == "tls" {
        for s in &r.servers {
            if let Some((h, _)) = crate::syslog::host_port_or(s, 6514)
                && rustls::pki_types::ServerName::try_from(h.as_str()).is_err()
            {
                e.push(format!("'{s}' cannot be checked against a certificate."));
            }
        }
    }
    if !r.ca_file.is_empty() && !r.ca_file.starts_with('/') {
        e.push("The CA file must be an absolute path.".into());
    }
    if !["rfc3164", "rfc5424"].contains(&r.format.as_str()) {
        e.push(format!("Unknown message format '{}'.", r.format));
    }
    if r.sources.is_empty() {
        e.push("Choose at least one log to send.".into());
    }
    for s in &r.sources {
        if crate::logs::source(s).is_none() {
            e.push(format!("Unknown log '{s}'."));
        }
    }
    e
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: CONFIG_VERSION,
            ddns_enabled: false,
            logging: Logging::default(),
            routes: vec![],
            gateway_monitor: GatewayMonitor::default(),
            default_wan4: String::new(),
            default_wan6: String::new(),
            sqm: vec![],
            qos: Qos::default(),
            bridges: vec![],
            wifi: Wifi::default(),
            updates: Updates::default(),
            notifications: Notifications::default(),
            geoip: Geoip::default(),
            tailscale: Tailscale::default(),
            backup: Backup::default(),
            devices: vec![],
            ntp: Ntp::default(),
            system: System::default(),
            management: Management::default(),
            nat: Nat::default(),
            dns: Dns::default(),
            upnp: Upnp::default(),
            interfaces: vec![
                Interface {
                    id: "wan".into(),
                    description: "WAN".into(),
                    role: "wan".into(),
                    device: "eth0".into(),
                    ipv4: "dhcp".into(),
                    ipv6: "dhcp6".into(),
                    block_private: true,
                    block_bogons: true,
                    ..Interface::default()
                },
                Interface {
                    id: "lan".into(),
                    description: "LAN".into(),
                    role: "lan".into(),
                    device: "eth1".into(),
                    ipv4: "192.168.1.1/24".into(),
                    ipv6: "track".into(),
                    track_interface: "wan".into(),
                    ..Interface::default()
                },
            ],
            aliases: vec![],
            schedules: vec![],
            rules: vec![
                Rule { interface: "lan".into(), source: "lan-net".into(), description: "Default allow LAN to any rule".into(), ..Rule::default() },
                Rule {
                    interface: "lan".into(),
                    family: "inet6".into(),
                    source: "lan-net".into(),
                    description: "Default allow LAN IPv6 to any rule".into(),
                    ..Rule::default()
                },
            ],
            dhcp4: vec![Dhcp4::default()],
            dhcp6: vec![],
            users: vec![],
            ddns: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct System {
    pub hostname: String,
    pub domain: String,
    pub timezone: String,
    /// Upstream DNS servers entered by the administrator.
    pub dns_servers: Vec<String>,
    /// Also use the DNS servers the ISP provides on WAN interfaces (DHCP, DHCPv6, RA).
    pub isp_dns: bool,
    /// Servers switched off individually (entered or ISP-provided).
    pub dns_off: Vec<String>,
}

impl Default for System {
    fn default() -> Self {
        System { hostname: "firewall".into(), domain: "home.arpa".into(), timezone: "UTC".into(), dns_servers: vec![], isp_dns: true, dns_off: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub bcrypt_hash: String,
    pub description: String,
    /// Two-factor login: the TOTP secret (base32); empty when not used.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub totp_secret: String,
    /// SSH public keys (authorized_keys lines) that may log in as root.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    /// "" (administrator: everything) or "limited" (the sections in `access`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    /// limited: section (USER_SECTIONS) → "view" or "edit"; absent sections are hidden.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub access: std::collections::BTreeMap<String, String>,
}

/// The parts of the web interface a limited user can be given, with what each covers.
/// Users, backups (restoring changes users) and the pfSense import are for administrators only.
pub const USER_SECTIONS: &[(&str, &str, &str)] = &[
    ("status", "Status", "Services, devices, traffic graphs, leases, routes, logs, generated files. Edit: restart services, name devices."),
    ("interfaces", "Interfaces", "Interface assignments and settings."),
    ("firewall", "Firewall", "Rules, NAT, aliases, schedules and the traffic shaper."),
    ("services", "Services", "DHCP, DNS (except custom options), Dynamic DNS, UPnP and NTP."),
    ("system", "System", "General setup, routing, logging, notifications, certificate and updates."),
    ("diagnostics", "Diagnostics", "View: ARP/NDP and state tables. Edit: ping, traceroute, lookups, port tests, packet capture, removing states."),
];

impl User {
    pub fn is_admin(&self) -> bool {
        self.role != "limited"
    }

    /// May this user see (edit = false) or change (edit = true) a section?
    pub fn can(&self, section: &str, edit: bool) -> bool {
        self.is_admin()
            || match self.access.get(section).map(String::as_str) {
                Some("edit") => true,
                Some("view") => !edit,
                _ => false,
            }
    }

    /// Can change at least one section (and so apply changes).
    pub fn can_edit_any(&self) -> bool {
        self.is_admin() || self.access.values().any(|v| v == "edit")
    }
}

pub fn validate_user_access(u: &User) -> Vec<String> {
    let mut e = vec![];
    if !["", "limited"].contains(&u.role.as_str()) {
        e.push(format!("User {}: unknown role '{}'.", u.name, u.role));
    }
    for (k, v) in &u.access {
        if !USER_SECTIONS.iter().any(|(s, _, _)| s == k) || !["view", "edit"].contains(&v.as_str()) {
            e.push(format!("User {}: unknown access '{k} = {v}'.", u.name));
        }
    }
    if !u.is_admin() && !u.ssh_keys.is_empty() {
        e.push(format!("User {}: SSH keys log in as root, so only administrators can have them.", u.name));
    }
    e
}

pub fn valid_user_name(n: &str) -> bool {
    (1..=32).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b)) && !n.starts_with(['-', '.'])
}

const SSH_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Problems with one authorized_keys line ("type base64 [comment]", no options).
pub fn check_ssh_key(line: &str) -> Result<(), String> {
    use base64::Engine;
    let mut p = line.split_whitespace();
    let (Some(t), Some(b)) = (p.next(), p.next()) else { return Err("expected 'type key [comment]'".into()) };
    if !SSH_KEY_TYPES.contains(&t) {
        return Err(format!("'{}' is not a supported key type (ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256/384/521, sk-...)", t.chars().take(40).collect::<String>()));
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(b).map_err(|_| "the key is not valid base64".to_string())?;
    // The key data starts with its own type name.
    let n = raw.get(..4).map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize).unwrap_or(usize::MAX);
    if raw.get(4..4usize.saturating_add(n)) != Some(t.as_bytes()) {
        return Err("the key data does not match its type".into());
    }
    Ok(())
}

/// How the firewall itself can be managed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Management {
    pub ssh: bool,
    pub webui_port: u16,
    /// Networks allowed to reach SSH and the web UI through WAN interfaces.
    /// Checked before "block private networks", so a lab WAN can still manage it.
    pub wan_allow_from: Vec<String>,
    /// Web interface sessions end after this many minutes without a request.
    pub session_minutes: u32,
    /// The web interface's TLS certificate.
    pub certificate: Certificate,
}

impl Default for Management {
    fn default() -> Self {
        Management { ssh: true, webui_port: 443, wan_allow_from: vec![], session_minutes: 240, certificate: Certificate::default() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Certificate {
    /// self (generated, self-signed) | upload | acme
    pub source: String,
    pub acme: Acme,
}

impl Default for Certificate {
    fn default() -> Self {
        Certificate { source: "self".into(), acme: Acme::default() }
    }
}

/// A certificate from an ACME CA (Let's Encrypt, or a private one such as step-ca).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Acme {
    /// DNS names; the first is the subject. "*.example.com" needs a DNS challenge.
    pub names: Vec<String>,
    /// Contact address for expiry notices (optional).
    pub email: String,
    /// letsencrypt | letsencrypt-staging | a directory URL
    pub server: String,
    /// PEM file with the CA certificate of a private ACME server's HTTPS ("" = public CAs).
    pub ca_file: String,
    /// http (HTTP-01 on port 80 of the WAN) | rfc2136 | cloudflare (DNS-01)
    pub challenge: String,
    /// RFC 2136: server[:port], key name, algorithm, base64 secret, zone ("" = found).
    pub dns_server: String,
    pub key_name: String,
    pub key_algorithm: String,
    pub key_secret: String,
    pub zone: String,
    /// Cloudflare: an API token with Zone.DNS edit permission.
    pub api_token: String,
    /// Seconds to wait after publishing the DNS record, for secondaries to have it.
    pub dns_wait: u32,
}

impl Default for Acme {
    fn default() -> Self {
        Acme {
            names: vec![],
            email: String::new(),
            server: "letsencrypt".into(),
            ca_file: String::new(),
            challenge: "http".into(),
            dns_server: String::new(),
            key_name: String::new(),
            key_algorithm: "hmac-sha256".into(),
            key_secret: String::new(),
            zone: String::new(),
            api_token: String::new(),
            dns_wait: 30,
        }
    }
}

/// Whether a port spec ("80", "8000-8100", a port alias, several separated by spaces or
/// commas) includes `port`.
pub fn port_spec_has(c: &Config, spec: &str, port: u16, depth: u8) -> bool {
    spec.split([' ', ',']).filter(|t| !t.is_empty()).any(|t| {
        if let Some(a) = c.alias(t).filter(|a| a.kind == "port") {
            return depth < 4 && a.entries.iter().any(|e| port_spec_has(c, e, port, depth + 1));
        }
        let (lo, hi) = t.split_once(['-', ':']).unwrap_or((t, t));
        matches!((lo.parse::<u16>(), hi.parse::<u16>()), (Ok(l), Ok(h)) if (l..=h).contains(&port))
    })
}

pub fn validate_certificate(c: &Config) -> Vec<String> {
    let cert = &c.management.certificate;
    let mut e = vec![];
    if !["self", "upload", "acme"].contains(&cert.source.as_str()) {
        e.push(format!("Certificate: unknown source '{}'.", cert.source));
    }
    if cert.source != "acme" {
        return e;
    }
    let a = &cert.acme;
    if a.names.is_empty() {
        e.push("Certificate: enter at least one DNS name.".into());
    }
    for n in &a.names {
        let base = n.strip_prefix("*.").unwrap_or(n);
        if !is_domain(base) || !base.contains('.') {
            e.push(format!("Certificate: '{n}' is not a DNS name."));
        } else if n.starts_with("*.") && a.challenge == "http" {
            e.push(format!("Certificate: the wildcard name '{n}' needs a DNS challenge (RFC 2136 or Cloudflare)."));
        }
    }
    if !a.email.is_empty() && (!a.email.contains('@') || a.email.contains(char::is_whitespace)) {
        e.push(format!("Certificate: '{}' is not an email address.", a.email));
    }
    if !["letsencrypt", "letsencrypt-staging"].contains(&a.server.as_str()) && !a.server.starts_with("https://") {
        e.push("Certificate: the ACME server must be Let's Encrypt or an https:// directory URL.".into());
    }
    match a.challenge.as_str() {
        "http" => {
            if c.nat.port_forwards.iter().any(|p| p.enabled && c.iface(&p.interface).is_some_and(|i| i.is_wan()) && p.protocol.contains("tcp") && port_spec_has(c, &p.dest_port, 80, 0)) {
                e.push("Certificate: a port forward uses TCP port 80 on the WAN, which HTTP-01 validation needs; use a DNS challenge.".into());
            }
        }
        "rfc2136" => {
            if crate::ddns::server_addr(&a.dns_server).is_none() {
                e.push("Certificate: enter the DNS server for RFC 2136 updates.".into());
            }
            if a.key_name.is_empty() || crate::ddns::tsig_secret(&a.key_secret).is_none() {
                e.push("Certificate: enter the TSIG key name and its base64 secret.".into());
            }
            if !crate::ddns::TSIG_ALGORITHMS.contains(&a.key_algorithm.as_str()) {
                e.push(format!("Certificate: unknown key algorithm '{}'.", a.key_algorithm));
            }
        }
        "cloudflare" => {
            if a.api_token.trim().is_empty() {
                e.push("Certificate: enter the Cloudflare API token.".into());
            }
        }
        x => e.push(format!("Certificate: unknown challenge '{x}'.")),
    }
    if a.dns_wait > 600 {
        e.push("Certificate: the DNS wait must be at most 600 seconds.".into());
    }
    e
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Interface {
    /// Short id used everywhere else: wan, lan, opt1, ... (lowercase letters, digits, _).
    pub id: String,
    pub description: String,
    pub enabled: bool,
    /// wan | lan
    pub role: String,
    /// Linux network device, e.g. ens19, or ens19.10 for a VLAN.
    pub device: String,
    /// For a VLAN: the parent device ("" = not a VLAN) and tag.
    pub vlan_parent: String,
    pub vlan_tag: u16,
    /// dhcp | none | a.b.c.d/nn
    pub ipv4: String,
    pub gateway4: String,
    /// Static IPv6 only: the upstream gateway.
    pub gateway6: String,
    /// WAN: ping the gateway to measure latency and loss.
    pub monitor: bool,
    /// Addresses pinged in place of the gateway (blank = the gateway itself).
    pub monitor_ip4: String,
    pub monitor_ip6: String,
    pub dhcp_hostname: String,
    /// DHCP servers whose offers are ignored (e.g. a modem handing out 10.0.0.x).
    pub dhcp_reject_from: Vec<String>,
    /// dhcp6 | track | none | an IPv6 address with prefix
    pub ipv6: String,
    /// DHCPv6: delegated prefix length to request (0 = don't request one).
    pub pd_length: u8,
    /// DHCPv6: ask only for a delegated prefix, no address on this interface.
    pub ipv6_prefix_only: bool,
    /// DHCPv6: ask for each tracking network's /64 separately (Prefix ID 1 and up, by
    /// vsfw-pd), for ISPs that delegate /64s only, one per request (AT&T Fiber).
    pub pd_per_network: bool,
    /// track: the WAN interface whose delegated prefix to use, and which /64 of it.
    pub track_interface: String,
    pub track_prefix_id: u32,
    pub block_private: bool,
    pub block_bogons: bool,
    /// WAN only: translate traffic from LAN networks to this interface's address.
    pub outbound_nat: bool,
    /// 0 = leave the default.
    pub mtu: u32,
}

impl Default for Interface {
    fn default() -> Self {
        Interface {
            id: String::new(),
            description: String::new(),
            enabled: true,
            role: "lan".into(),
            device: String::new(),
            vlan_parent: String::new(),
            vlan_tag: 0,
            ipv4: "none".into(),
            gateway4: String::new(),
            gateway6: String::new(),
            monitor: true,
            monitor_ip4: String::new(),
            monitor_ip6: String::new(),
            dhcp_hostname: String::new(),
            dhcp_reject_from: vec![],
            ipv6: "none".into(),
            pd_length: 64,
            ipv6_prefix_only: false,
            pd_per_network: false,
            track_interface: String::new(),
            track_prefix_id: 0,
            block_private: false,
            block_bogons: false,
            outbound_nat: true,
            mtu: 0,
        }
    }
}

impl Interface {
    pub fn is_wan(&self) -> bool {
        self.role == "wan"
    }
    pub fn is_vlan(&self) -> bool {
        !self.vlan_parent.is_empty()
    }
    pub fn net4(&self) -> Option<String> {
        let (ip, len) = parse_cidr4(&self.ipv4)?;
        Some(format!("{}/{}", network4(ip, len), len))
    }
    pub fn ip4(&self) -> Option<Ipv4Addr> {
        parse_cidr4(&self.ipv4).map(|(ip, _)| ip)
    }
    /// Description, or the id in capitals.
    pub fn label(&self) -> String {
        if self.description.is_empty() { self.id.to_uppercase() } else { self.description.clone() }
    }
}

/// A named list of addresses or ports, usable in rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Alias {
    pub name: String,
    /// host | network | port | url (URL table) | geoip (countries)
    pub kind: String,
    /// Addresses/networks (or ports/ranges), or names of other aliases of the same kind.
    /// url: the list URLs; geoip: ISO 3166 country codes.
    pub entries: Vec<String>,
    pub description: String,
    /// url and geoip: hours between downloads.
    pub refresh_hours: u32,
}

impl Default for Alias {
    fn default() -> Self {
        Alias { name: String::new(), kind: "host".into(), entries: vec![], description: String::new(), refresh_hours: 24 }
    }
}

impl Alias {
    /// URL table and GeoIP aliases: their addresses are downloaded, not configured.
    pub fn is_dynamic(&self) -> bool {
        self.kind == "url" || self.kind == "geoip"
    }
}

/// Where GeoIP aliases' country lists come from; {cc} is the lowercase country code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Geoip {
    pub url4: String,
    pub url6: String,
}

impl Default for Geoip {
    fn default() -> Self {
        Geoip {
            url4: "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone".into(),
            url6: "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone".into(),
        }
    }
}

impl Geoip {
    pub fn urls(&self, cc: &str) -> Vec<String> {
        let cc = cc.to_ascii_lowercase();
        [&self.url4, &self.url6].iter().filter(|u| !u.is_empty()).map(|u| u.replace("{cc}", &cc)).collect()
    }
}

pub fn validate_geoip(g: &Geoip) -> Vec<String> {
    let mut e = vec![];
    for (what, u) in [("IPv4", &g.url4), ("IPv6", &g.url6)] {
        if !u.is_empty() && !(valid_url(u) && u.contains("{cc}")) {
            e.push(format!("GeoIP {what} source: an http:// or https:// URL with {{cc}} where the country code goes."));
        }
    }
    if g.url4.is_empty() && g.url6.is_empty() {
        e.push("GeoIP: at least one source URL is needed.".into());
    }
    e
}

fn valid_url(u: &str) -> bool {
    (u.starts_with("https://") || u.starts_with("http://")) && u.len() > 8 && !u.contains(char::is_whitespace)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Rule {
    pub enabled: bool,
    /// pass | block | reject
    pub action: String,
    /// Interface id the rule applies to (traffic arriving there).
    pub interface: String,
    /// inet | inet6 | inet46
    pub family: String,
    /// any | tcp | udp | tcp/udp | icmp
    pub protocol: String,
    pub source: String,
    pub source_port: String,
    pub destination: String,
    pub destination_port: String,
    pub log: bool,
    pub description: String,
    /// Schedule name: the rule applies only while the schedule is active.
    pub schedule: String,
    /// Pass rules: most concurrent connections per source address (0: no limit).
    pub max_src_conn: u32,
    /// Pass rules: most new connections per source address, "N/S" (N per S seconds).
    pub max_src_rate: String,
    /// Pass rules: most connections through the rule in total (0: no limit).
    pub max_states: u32,
    /// Floating rules (interface "floating"): interface ids; empty: all.
    pub interfaces: Vec<String>,
    /// Floating rules: in | out | any
    pub direction: String,
    /// Separators (action "separator"): blue | green | yellow | red | gray
    pub color: String,
}

/// The pseudo-interface of floating rules.
pub const FLOATING: &str = "floating";

impl Rule {
    pub fn is_separator(&self) -> bool {
        self.action == "separator"
    }
    pub fn is_floating(&self) -> bool {
        self.interface == FLOATING
    }
}

/// A weekly schedule.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Schedule {
    pub name: String,
    pub description: String,
    pub ranges: Vec<TimeRange>,
}

/// Days of the week (1 = Monday ... 7 = Sunday) and a time of day, start
/// inclusive, end exclusive ("24:00": the end of the day).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TimeRange {
    pub days: Vec<u8>,
    pub start: String,
    pub end: String,
}

pub const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Minutes since midnight of "HH:MM" (24:00 allowed).
pub fn hhmm_minutes(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (m < 60 && (h < 24 || (h == 24 && m == 0)) && s.len() <= 5).then_some(h * 60 + m)
}

impl TimeRange {
    /// Whether the range covers this weekday (1-7) and minute of the day.
    pub fn covers(&self, weekday: u8, minute: u32) -> bool {
        let (Some(a), Some(b)) = (hhmm_minutes(&self.start), hhmm_minutes(&self.end)) else { return false };
        self.days.contains(&weekday) && a <= minute && minute < b
    }

    /// "Mon-Fri 08:00-17:00"
    pub fn text(&self) -> String {
        let mut d = self.days.clone();
        d.sort_unstable();
        d.dedup();
        let days = if d.len() == 7 {
            "Daily".to_string()
        } else {
            // Runs of consecutive days as "Mon-Fri".
            let mut parts = vec![];
            let mut i = 0;
            while i < d.len() {
                let mut j = i;
                while j + 1 < d.len() && d[j + 1] == d[j] + 1 {
                    j += 1;
                }
                let name = |x: u8| DAY_NAMES.get(usize::from(x).wrapping_sub(1)).copied().unwrap_or("?");
                parts.push(if j >= i + 2 { format!("{}-{}", name(d[i]), name(d[j])) } else { (i..=j).map(|k| name(d[k])).collect::<Vec<_>>().join(",") });
                i = j + 1;
            }
            parts.join(",")
        };
        format!("{days} {}-{}", self.start, self.end)
    }

    /// Parse "Mon-Fri 08:00-17:00", "Sat,Sun 10:00-14:00" or "Daily 00:00-24:00".
    pub fn parse(s: &str) -> Result<TimeRange, String> {
        let (days, times) = s.trim().rsplit_once(char::is_whitespace).ok_or_else(|| format!("'{s}': days and a time range are needed, e.g. Mon-Fri 08:00-17:00."))?;
        let day = |x: &str| DAY_NAMES.iter().position(|n| n.eq_ignore_ascii_case(x.get(..3).unwrap_or(x))).map(|p| p as u8 + 1);
        let mut out = vec![];
        for part in days.split([',', ' ']).filter(|p| !p.is_empty()) {
            if part.eq_ignore_ascii_case("daily") {
                out.extend(1..=7);
            } else if let Some((a, b)) = part.split_once('-') {
                let (Some(a), Some(b)) = (day(a), day(b)) else { return Err(format!("'{part}' is not a range of days.")) };
                let mut x = a;
                loop {
                    out.push(x);
                    if x == b {
                        break;
                    }
                    x = x % 7 + 1;
                }
            } else {
                out.push(day(part).ok_or_else(|| format!("'{part}' is not a day."))?);
            }
        }
        out.sort_unstable();
        out.dedup();
        let (start, end) = times.split_once('-').ok_or_else(|| format!("'{times}' is not a time range (HH:MM-HH:MM)."))?;
        let r = TimeRange { days: out, start: start.trim().into(), end: end.trim().into() };
        match (hhmm_minutes(&r.start), hhmm_minutes(&r.end)) {
            (Some(a), Some(b)) if a < b && a < 24 * 60 => Ok(r),
            (Some(_), Some(_)) => Err(format!("'{times}': the end must be after the start (use two ranges to cross midnight).")),
            _ => Err(format!("'{times}' is not a time range (HH:MM-HH:MM).")),
        }
    }
}

impl Schedule {
    pub fn active(&self, weekday: u8, minute: u32) -> bool {
        self.ranges.iter().any(|r| r.covers(weekday, minute))
    }
}

pub fn valid_schedule_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && s.starts_with(|c: char| c.is_ascii_alphabetic())
}

pub fn validate_schedule(s: &Schedule) -> Vec<String> {
    let mut e = vec![];
    if !valid_schedule_name(&s.name) {
        e.push(format!("'{}' is not a schedule name: letters, digits and _, starting with a letter, at most 32.", s.name));
    }
    if s.ranges.is_empty() {
        e.push("A schedule needs at least one time range.".into());
    }
    for r in &s.ranges {
        if r.days.is_empty() || r.days.iter().any(|d| !(1..=7).contains(d)) {
            e.push(format!("{}: no valid days.", r.text()));
        }
        if !matches!((hhmm_minutes(&r.start), hhmm_minutes(&r.end)), (Some(a), Some(b)) if a < b) {
            e.push(format!("{}: not a valid time range.", r.text()));
        }
    }
    e
}

impl Default for Rule {
    fn default() -> Self {
        Rule {
            enabled: true,
            action: "pass".into(),
            interface: "lan".into(),
            family: "inet".into(),
            protocol: "any".into(),
            source: "any".into(),
            source_port: String::new(),
            destination: "any".into(),
            destination_port: String::new(),
            log: false,
            description: String::new(),
            schedule: String::new(),
            max_src_conn: 0,
            max_src_rate: String::new(),
            max_states: 0,
            interfaces: vec![],
            direction: "in".into(),
            color: String::new(),
        }
    }
}

/// "N/S": N connections per S seconds.
pub fn parse_rate(s: &str) -> Option<(u32, u32)> {
    let (n, t) = s.split_once('/')?;
    let (n, t): (u32, u32) = (n.trim().parse().ok()?, t.trim().parse().ok()?);
    (n > 0 && t > 0 && t <= 86_400).then_some((n, t))
}

pub const SEPARATOR_COLORS: &[(&str, &str)] = &[("blue", "Blue"), ("green", "Green"), ("yellow", "Yellow"), ("red", "Red"), ("gray", "Gray")];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Nat {
    pub port_forwards: Vec<PortForward>,
    pub one_to_one: Vec<OneToOne>,
    /// automatic | hybrid (the rules below, then automatic) | manual (the rules below only)
    pub outbound_mode: String,
    pub outbound: Vec<OutboundNat>,
}

impl Default for Nat {
    fn default() -> Self {
        Nat { port_forwards: vec![], one_to_one: vec![], outbound_mode: "automatic".into(), outbound: vec![] }
    }
}

/// 1:1 NAT: an external IPv4 address (or network) maps to an internal one, both ways.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OneToOne {
    pub enabled: bool,
    /// A WAN interface id.
    pub interface: String,
    /// IPv4 address or network on the WAN side.
    pub external: String,
    /// IPv4 address or network inside, of the same size.
    pub internal: String,
    /// "any", or the only remote IPv4 addresses (network, address alias) the mapping applies to.
    pub destination: String,
    pub description: String,
}

impl Default for OneToOne {
    fn default() -> Self {
        OneToOne { enabled: true, interface: "wan".into(), external: String::new(), internal: String::new(), destination: "any".into(), description: String::new() }
    }
}

/// A manual outbound NAT rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OutboundNat {
    pub enabled: bool,
    /// A WAN interface id: traffic leaving through it.
    pub interface: String,
    pub source: String,
    pub destination: String,
    /// any | tcp | udp | tcp/udp
    pub protocol: String,
    pub destination_port: String,
    /// "interface" (its address), "none" (no NAT), or an IPv4 address.
    pub translation: String,
    pub description: String,
}

impl Default for OutboundNat {
    fn default() -> Self {
        OutboundNat {
            enabled: true,
            interface: "wan".into(),
            source: "any".into(),
            destination: "any".into(),
            protocol: "any".into(),
            destination_port: String::new(),
            translation: "interface".into(),
            description: String::new(),
        }
    }
}

fn wan_check(c: &Config, id: &str, what: &str) -> Option<String> {
    match c.iface(id) {
        Some(i) if i.is_wan() => None,
        Some(i) => Some(format!("{what} must be on a WAN interface; {} is a LAN interface.", i.label())),
        None => Some(format!("Interface '{id}' does not exist.")),
    }
}

fn v4_remote_ok(c: &Config, s: &str) -> bool {
    s == "any" || is_v4_spec(s) || c.alias(s).is_some_and(|a| a.kind != "port")
}

pub fn validate_one_to_one(c: &Config, o: &OneToOne) -> Vec<String> {
    let mut e: Vec<String> = wan_check(c, &o.interface, "1:1 NAT").into_iter().collect();
    let bits = |s: &str| if is_ipv4(s) { Some(32) } else { parse_cidr4(s).map(|(_, b)| b) };
    match (bits(&o.external), bits(&o.internal)) {
        (Some(a), Some(b)) if a != b => e.push("The external and internal networks must be of the same size.".into()),
        (Some(_), Some(_)) => {}
        (None, _) => e.push(format!("External: '{}' is not an IPv4 address or network.", o.external)),
        (_, None) => e.push(format!("Internal: '{}' is not an IPv4 address or network.", o.internal)),
    }
    for (what, s) in [("External", &o.external), ("Internal", &o.internal)] {
        if let Some((a, b)) = parse_cidr4(s)
            && b < 32
            && u32::from(a) & !(u32::MAX << (32 - b)) != 0
        {
            e.push(format!("{what}: '{s}' has host bits set; give the network address."));
        }
    }
    if !v4_remote_ok(c, &o.destination) {
        e.push("Destination must be Any, an IPv4 address or network, or an address alias.".into());
    }
    e
}

pub fn validate_outbound_nat(c: &Config, o: &OutboundNat) -> Vec<String> {
    let mut e: Vec<String> = wan_check(c, &o.interface, "Outbound NAT").into_iter().collect();
    e.extend(check_addr(c, &o.source).map(|m| format!("Source: {m}")));
    e.extend(check_addr(c, &o.destination).map(|m| format!("Destination: {m}")));
    for (what, s) in [("Source", &o.source), ("Destination", &o.destination)] {
        if is_v6_spec(s) {
            e.push(format!("{what}: outbound NAT is IPv4 only."));
        }
    }
    if !["any", "tcp", "udp", "tcp/udp"].contains(&o.protocol.as_str()) {
        e.push(format!("Unknown protocol '{}'.", o.protocol));
    }
    if !o.destination_port.is_empty() && o.protocol == "any" {
        e.push("A port needs TCP or UDP.".into());
    }
    e.extend(check_port(c, &o.destination_port).map(|m| format!("Destination port: {m}")));
    if !["interface", "none"].contains(&o.translation.as_str()) && !is_ipv4(&o.translation) {
        e.push(format!("Translation: '{}' is not Interface address, No NAT or an IPv4 address.", o.translation));
    }
    e
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PortForward {
    pub enabled: bool,
    /// A WAN interface id.
    pub interface: String,
    /// tcp | udp | tcp/udp
    pub protocol: String,
    /// "any", an IPv4 address/network, or an address alias.
    pub source: String,
    pub dest_port: String,
    pub target: String,
    pub target_port: String,
    pub description: String,
    /// NAT reflection: LAN hosts may use the forward through the WAN address.
    pub reflection: bool,
}

impl Default for PortForward {
    fn default() -> Self {
        PortForward {
            enabled: true,
            interface: "wan".into(),
            protocol: "tcp".into(),
            source: "any".into(),
            dest_port: String::new(),
            target: String::new(),
            target_port: String::new(),
            description: String::new(),
            reflection: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dhcp4 {
    /// Interface id this server runs on.
    pub interface: String,
    pub enabled: bool,
    pub range_start: String,
    pub range_end: String,
    pub lease_secs: u32,
    pub domain: String,
    pub domain_search: Vec<String>,
    pub dns_servers: Vec<String>,
    /// Network boot (PXE): on/off, TFTP server and boot file per client architecture.
    pub pxe_enabled: bool,
    pub pxe_server: String,
    pub pxe_bios: String,
    pub pxe_uefi32: String,
    pub pxe_uefi64: String,
    pub pxe_arm64: String,
    pub static_maps: Vec<StaticMap4>,
}

impl Default for Dhcp4 {
    fn default() -> Self {
        Dhcp4 {
            interface: "lan".into(),
            enabled: true,
            range_start: "192.168.1.100".into(),
            range_end: "192.168.1.199".into(),
            lease_secs: 7200,
            domain: String::new(),
            domain_search: vec![],
            dns_servers: vec![],
            pxe_enabled: false,
            pxe_server: String::new(),
            pxe_bios: String::new(),
            pxe_uefi32: String::new(),
            pxe_uefi64: String::new(),
            pxe_arm64: String::new(),
            static_maps: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct StaticMap4 {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub description: String,
    /// Per-host DNS servers (empty = use the pool's).
    pub dns_servers: Vec<String>,
    /// Per-host lease time (0 = use the pool's).
    pub lease_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dhcp6 {
    pub interface: String,
    pub enabled: bool,
    /// assisted | managed | stateless | slaac | disabled
    pub ra_mode: String,
    /// Host parts appended to the interface's prefix, e.g. "::1000".
    pub range_start: String,
    pub range_end: String,
    pub lease_secs: u32,
    pub dns_servers: Vec<String>,
    pub static_maps: Vec<StaticMap6>,
    /// Router preference in the advertisements: low, medium or high.
    pub ra_priority: String,
    /// Most seconds between unsolicited advertisements (4-1800); 0 = dnsmasq's default (600).
    pub ra_interval: u32,
    /// Router lifetime in seconds: 0 = not a default router; none = three times the interval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ra_lifetime: Option<u32>,
}

/// Problems with the router advertisement timing of a DHCPv6 entry.
pub fn validate_ra(d: &Dhcp6) -> Vec<String> {
    let mut e = vec![];
    if !["low", "medium", "high"].contains(&d.ra_priority.as_str()) {
        e.push(format!("Router priority '{}' is not low, medium or high.", d.ra_priority));
    }
    if d.ra_interval != 0 && !(4..=1800).contains(&d.ra_interval) {
        e.push("The advertisement interval must be in the range 4-1800 seconds.".into());
    }
    if let Some(l) = d.ra_lifetime {
        let iv = if d.ra_interval == 0 { 600 } else { d.ra_interval };
        if l != 0 && (l < iv || l > 9000) {
            e.push(format!("The router lifetime must be 0, or from the interval ({iv}) to 9000 seconds."));
        }
    }
    e
}

impl Default for Dhcp6 {
    fn default() -> Self {
        Dhcp6 {
            interface: "lan".into(),
            enabled: false,
            ra_mode: "slaac".into(),
            range_start: "::1000".into(),
            range_end: "::2000".into(),
            lease_secs: 7200,
            dns_servers: vec![],
            static_maps: vec![],
            ra_priority: "medium".into(),
            ra_interval: 0,
            ra_lifetime: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct StaticMap6 {
    pub duid: String,
    /// Host part, e.g. "::2001".
    pub ip: String,
    pub hostname: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dns {
    pub enabled: bool,
    pub rebind_protection: bool,
    /// Don't forward reverse lookups for private addresses upstream.
    pub bogus_priv: bool,
    /// Put DHCP client hostnames into DNS.
    pub register_dhcp: bool,
    pub rebind_ok_domains: Vec<String>,
    /// Extra dnsmasq lines, passed through as-is.
    pub custom_options: Vec<String>,
    pub host_overrides: Vec<HostOverride>,
    /// Domains answered by other servers (e.g. an internal domain controller).
    pub domain_overrides: Vec<DomainOverride>,
    /// Where the forwarder sends queries: plain (the system DNS servers), tls (DNS
    /// over TLS to tls_servers, through vsfw-dot) or resolver (unbound resolves itself).
    pub upstream: String,
    pub tls_servers: Vec<DotServer>,
    /// resolver: validate answers with DNSSEC.
    pub dnssec: bool,
    /// Secondary DNS servers (addresses) allowed to copy the local domain's zone, DHCP
    /// names included, by zone transfer (AXFR). Empty: no zone transfers.
    pub secondaries: Vec<String>,
    /// SOA refresh in seconds: how often secondaries check the zone for changes
    /// (dnsmasq sends no NOTIFY).
    pub zone_refresh: u32,
}

/// A DNS over TLS server: its address and the name its certificate must carry
/// (blank: the certificate must carry the address).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct DotServer {
    pub address: String,
    pub name: String,
}

pub const DNS_UPSTREAMS: &[(&str, &str)] = &[
    ("plain", "Forward to the system DNS servers (plain DNS)"),
    ("tls", "Forward over TLS to the servers below (DNS over TLS)"),
    ("resolver", "Resolve directly with unbound, from the root servers"),
];

pub fn validate_dns_upstream(d: &Dns) -> Vec<String> {
    let mut e = vec![];
    if !DNS_UPSTREAMS.iter().any(|(k, _)| *k == d.upstream) {
        e.push(format!("Unknown DNS upstream '{}'.", d.upstream));
    }
    if d.upstream != "plain" && !d.enabled {
        e.push("DNS over TLS and the resolver need the DNS forwarder on.".into());
    }
    if d.upstream == "tls" && d.tls_servers.is_empty() {
        e.push("DNS over TLS needs at least one server.".into());
    }
    for a in &d.secondaries {
        if a.parse::<std::net::IpAddr>().is_err() {
            e.push(format!("Secondary DNS servers: '{a}' is not an IP address."));
        }
    }
    if !d.secondaries.is_empty() {
        if !d.enabled {
            e.push("Zone transfers to secondary DNS servers need the DNS forwarder on.".into());
        }
        if !(30..=86400).contains(&d.zone_refresh) {
            e.push("The zone refresh must be between 30 and 86400 seconds.".into());
        }
    }
    for s in &d.tls_servers {
        if s.address.parse::<std::net::IpAddr>().is_err() {
            e.push(format!("DNS over TLS: '{}' is not an IP address.", s.address));
        }
        if !s.name.is_empty() && !is_domain(&s.name) {
            e.push(format!("DNS over TLS: '{}' is not a host name.", s.name));
        }
    }
    e
}

impl Default for Dns {
    fn default() -> Self {
        Dns {
            enabled: true,
            rebind_protection: true,
            bogus_priv: true,
            register_dhcp: true,
            rebind_ok_domains: vec![],
            custom_options: vec![],
            host_overrides: vec![],
            domain_overrides: vec![],
            upstream: "plain".into(),
            tls_servers: vec![],
            dnssec: true,
            secondaries: vec![],
            zone_refresh: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct DomainOverride {
    /// The domain (and everything under it), e.g. "corp.example.com" or "1.168.192.in-addr.arpa".
    pub domain: String,
    /// Server address with an optional port after '#' (dnsmasq's form):
    /// "10.0.0.5", "10.0.0.5#5353", "fd00::5", "fd00::5#5353".
    pub server: String,
    pub description: String,
}

/// "addr" or "addr#port" with an IPv4 or IPv6 address and a port 1-65535.
pub fn valid_dns_server(s: &str) -> bool {
    let (a, p) = s.split_once('#').unwrap_or((s, "53"));
    (is_ipv4(a) || is_ipv6(a)) && p.parse::<u16>().is_ok_and(|p| p > 0)
}

pub fn validate_domain_override(o: &DomainOverride) -> Vec<String> {
    let mut e = vec![];
    if !is_domain(o.domain.trim_end_matches('.')) {
        e.push(format!("'{}' is not a domain name.", o.domain));
    }
    if !valid_dns_server(&o.server) {
        e.push(format!("'{}' is not a server address (an IP address, optionally followed by #port).", o.server));
    }
    e
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct HostOverride {
    pub host: String,
    pub domain: String,
    pub ip: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Ddns {
    pub enabled: bool,
    /// A provider id from crate::ddns::PROVIDERS.
    pub provider: String,
    /// The record name ("@" for the domain itself), or the full hostname when `domain` is blank.
    pub host: String,
    pub domain: String,
    /// Username or API key, for providers that use one.
    pub username: String,
    /// Password, token or API secret.
    pub password: String,
    /// Update URL (custom, other dyndns2 service).
    pub secret: String,
    /// A further value: success text (custom URL), tenant ID (Azure), record ID.
    #[serde(alias = "match_text")]
    pub extra: String,
    /// A (IPv4) or AAAA (IPv6)
    pub record: String,
    /// RFC 2136: TSIG algorithm (hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384, hmac-sha512).
    pub algorithm: String,
    /// RFC 2136: record TTL in seconds.
    pub ttl: u32,
    /// RFC 2136: interface id whose address the update is sent from ("" = automatic,
    /// by the routing table); for servers that allow updates from one address.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// WAN interface id whose address is published.
    pub interface: String,
    /// interface | web
    pub ip_source: String,
    pub description: String,
}

impl Default for Ddns {
    fn default() -> Self {
        Ddns {
            enabled: true,
            provider: "namecheap".into(),
            host: String::new(),
            domain: String::new(),
            username: String::new(),
            password: String::new(),
            secret: String::new(),
            extra: String::new(),
            record: "A".into(),
            algorithm: "hmac-sha256".into(),
            ttl: 60,
            source: String::new(),
            interface: "wan".into(),
            ip_source: "interface".into(),
            description: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Upnp {
    pub enabled: bool,
    pub upnp: bool,
    pub natpmp: bool,
    /// Clients may only create mappings to themselves.
    pub secure_mode: bool,
    /// WAN interface id the mappings are made on.
    pub ext_interface: String,
    /// Internal interface ids whose clients may request mappings.
    pub interfaces: Vec<String>,
    /// How miniupnpd treats the WAN address: "public" (port mapping is off while the
    /// WAN address is private or CGNAT), "private" (map anyway, for a WAN behind another
    /// router that forwards to it) or "stun" (learn the public address by STUN; map
    /// only when the upstream NAT lets unsolicited traffic through).
    pub wan_address: String,
    pub stun_host: String,
    pub stun_port: u16,
}

impl Default for Upnp {
    fn default() -> Self {
        Upnp { enabled: false, upnp: true, natpmp: true, secure_mode: true, ext_interface: "wan".into(), interfaces: vec!["lan".into()], wan_address: "public".into(), stun_host: "stun.l.google.com".into(), stun_port: 19302 }
    }
}

/// VPN > Tailscale: the firewall as a node of a Tailscale network (tailnet).
/// The tailscale package comes from Tailscale's own repository (VPN > Tailscale > Install).
/// tailscaled leaves the firewall alone (netfilter mode off): traffic from the tailnet
/// enters on the "tailscale" interface and only what its rules allow passes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Tailscale {
    pub enabled: bool,
    /// Name in the tailnet; blank: the firewall's host name.
    pub hostname: String,
    /// Subnet router: networks offered to the tailnet. LAN interface ids (their IPv4
    /// network) or networks in CIDR notation.
    pub advertise_routes: Vec<String>,
    /// Offer the firewall as an exit node (tailnet devices send their internet traffic here).
    pub exit_node: bool,
    /// Use the routes other tailnet nodes offer (subnet routes), from the firewall and its LANs.
    pub accept_routes: bool,
    /// Accept direct connections from tailnet peers on the WAN (UDP 41641); otherwise
    /// traffic may be relayed through Tailscale's DERP servers.
    pub direct_port: bool,
    /// The tailnet's MagicDNS domain (for example tail1234.ts.net), filled in from the
    /// status after sign-in: names under it are resolved by Tailscale for the LANs.
    pub magicdns_domain: String,
}

impl Default for Tailscale {
    fn default() -> Self {
        Tailscale { enabled: false, hostname: String::new(), advertise_routes: vec![], exit_node: false, accept_routes: false, direct_port: true, magicdns_domain: String::new() }
    }
}

pub const TAILSCALE_ID: &str = "tailscale";
pub const TAILSCALE_DEV: &str = "tailscale0";
pub const TAILSCALE_PORT: u16 = 41641;
/// Tailscale's address ranges: CGNAT IPv4 and its ULA IPv6 prefix.
pub const TAILNET_V4: &str = "100.64.0.0/10";
pub const TAILNET_V6: &str = "fd7a:115c:a1e0::/48";

/// The tailnet's counterpart of the LAN's default rules (added on request).
pub fn default_tailnet_rule() -> Rule {
    Rule { interface: TAILSCALE_ID.into(), family: "inet46".into(), description: "Default allow tailnet to any rule".into(), ..Rule::default() }
}

/// The tailnet as an interface for the firewall rules (not a network interface vsfw configures).
pub fn tailscale_iface() -> &'static Interface {
    static I: std::sync::OnceLock<Interface> = std::sync::OnceLock::new();
    I.get_or_init(|| Interface {
        id: TAILSCALE_ID.into(),
        description: "Tailscale".into(),
        enabled: true,
        role: "tailscale".into(),
        device: TAILSCALE_DEV.into(),
        ipv4: "none".into(),
        ipv6: "none".into(),
        block_private: false,
        block_bogons: false,
        outbound_nat: false,
        ..Interface::default()
    })
}

pub fn validate_tailscale(c: &Config) -> Vec<String> {
    let t = &c.tailscale;
    let mut e = vec![];
    if !t.hostname.is_empty() && !is_hostname(&t.hostname) {
        e.push(format!("Tailscale: '{}' is not a valid host name.", t.hostname));
    }
    for r in &t.advertise_routes {
        match c.iface(r) {
            Some(i) if i.is_wan() || r == TAILSCALE_ID => e.push(format!("Tailscale: {} cannot be offered as a subnet.", i.label())),
            Some(i) if i.net4().is_none() => e.push(format!("Tailscale: {} has no IPv4 network to offer.", i.label())),
            Some(_) => {}
            None if is_cidr4(r) || is_cidr6(r) => {}
            None => e.push(format!("Tailscale: '{r}' is neither a LAN interface nor a network.")),
        }
    }
    if !t.magicdns_domain.is_empty() && !t.magicdns_domain.split('.').all(|p| !p.is_empty() && p.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')) {
        e.push(format!("Tailscale: '{}' is not a domain.", t.magicdns_domain));
    }
    e
}

impl Config {
    /// The interfaces firewall rules can be on: the configured ones, and the tailnet while Tailscale is on.
    pub fn rule_ifaces(&self) -> Vec<&Interface> {
        let mut v: Vec<&Interface> = self.interfaces.iter().collect();
        if self.tailscale.enabled && !v.iter().any(|i| i.id == TAILSCALE_ID) {
            v.push(tailscale_iface());
        }
        v
    }

    /// The networks the firewall offers the tailnet, in CIDR notation.
    pub fn tailscale_routes(&self) -> Vec<String> {
        let mut v: Vec<String> = vec![];
        for n in self.tailscale.advertise_routes.iter().filter_map(|r| match self.iface(r) { Some(i) => i.net4(), None => Some(r.clone()) }) {
            if !v.contains(&n) {
                v.push(n);
            }
        }
        v
    }
}

// ---------- Config helpers ----------

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&s).with_context(|| format!("loading {}", path.display()))
    }

    /// Parse a configuration file's text (config.toml, a backup or a history version).
    pub fn parse(s: &str) -> Result<Config> {
        let raw: toml::Table = toml::from_str(s).context("not a TOML file")?;
        anyhow::ensure!(raw.contains_key("version") && raw.contains_key("interfaces"), "not a vsfw configuration file");
        let c: Config = toml::from_str(s).context("not a valid vsfw configuration (a config from an older vsfw needs to be imported again)")?;
        anyhow::ensure!(c.version == CONFIG_VERSION, "config version {}; this vsfw reads version {}", c.version, CONFIG_VERSION);
        Ok(c)
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Atomic write with mode 0600 (the file holds password hashes and DDNS secrets).
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let text = self.to_toml()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("toml.tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .with_context(|| format!("writing {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        // Written by root (console, CLI): keep the file owned by the web interface's user,
        // which must be able to read and replace it.
        if let Some((uid, gid)) = config_owner(path) {
            let _ = std::os::unix::fs::chown(&tmp, Some(uid), Some(gid));
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn device(&self, mac: &str) -> Option<&DeviceInfo> {
        self.devices.iter().find(|d| d.mac.eq_ignore_ascii_case(mac))
    }

    /// (MAC, host name) of the named devices whose name goes into local DNS: not those
    /// with a host name in a DHCP static mapping (it stays), and not a name that is
    /// already taken (the first device keeps it).
    pub fn device_dns_names(&self) -> Vec<(String, String)> {
        let maps = || self.dhcp4.iter().flat_map(|d| &d.static_maps).filter(|s| is_hostname(&s.hostname));
        let mut taken: HashSet<String> = maps().map(|s| s.hostname.to_ascii_lowercase()).collect();
        taken.insert(self.system.hostname.to_ascii_lowercase());
        taken.extend(self.dns.host_overrides.iter().filter(|h| h.domain.is_empty() || h.domain.eq_ignore_ascii_case(&self.system.domain)).map(|h| h.host.to_ascii_lowercase()));
        // The firewall itself has its host name.
        let own = crate::devices::own(self);
        self.devices
            .iter()
            .filter(|d| !own.contains_key(&d.mac.to_ascii_lowercase()))
            .filter(|d| !maps().any(|s| s.mac.eq_ignore_ascii_case(&d.mac)))
            .filter_map(|d| Some((d.mac.to_ascii_lowercase(), dns_label(&d.name)?)))
            .filter(|(_, n)| taken.insert(n.clone()))
            .collect()
    }

    /// This configuration with only what the system uses of the devices (their DNS
    /// names): an icon or a note needs no apply.
    pub fn without_device_details(&self) -> Config {
        let mut c = self.clone();
        c.devices = self.device_dns_names().into_iter().map(|(mac, name)| DeviceInfo { mac, name, ..Default::default() }).collect();
        c
    }

    /// This (applied) configuration with the device details of `cur`, except names whose
    /// DNS name was not applied: what Discard goes back to, and what the pending
    /// changes are compared with.
    pub fn with_device_details_of(mut self, cur: &Config) -> Config {
        let (old, new) = (self.device_dns_names(), cur.device_dns_names());
        let get = |v: &[(String, String)], mac: &str| v.iter().find(|x| x.0.eq_ignore_ascii_case(mac)).map(|x| x.1.clone());
        let mut devices = cur.devices.clone();
        for d in &mut devices {
            if get(&old, &d.mac) != get(&new, &d.mac) {
                d.name = self.device(&d.mac).map(|x| x.name.clone()).unwrap_or_default();
            }
        }
        devices.extend(self.devices.iter().filter(|d| cur.device(&d.mac).is_none() && get(&old, &d.mac).is_some()).cloned());
        devices.retain(|d| !d.is_blank());
        self.devices = devices;
        self
    }

    pub fn iface(&self, id: &str) -> Option<&Interface> {
        if id == TAILSCALE_ID && self.tailscale.enabled && !self.interfaces.iter().any(|i| i.id == id) {
            return Some(tailscale_iface());
        }
        self.interfaces.iter().find(|i| i.id == id)
    }

    pub fn iface_mut(&mut self, id: &str) -> Option<&mut Interface> {
        self.interfaces.iter_mut().find(|i| i.id == id)
    }

    pub fn active(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.iter().filter(|i| i.enabled)
    }

    pub fn wans(&self) -> impl Iterator<Item = &Interface> {
        self.active().filter(|i| i.is_wan())
    }

    pub fn lans(&self) -> impl Iterator<Item = &Interface> {
        self.active().filter(|i| !i.is_wan())
    }

    /// The interface that gets the anti-lockout rule: "lan" if it's an
    /// enabled LAN-role interface, else the first one that is.
    pub fn mgmt_lan(&self) -> Option<&Interface> {
        self.lans().find(|i| i.id == "lan").or_else(|| self.lans().next())
    }

    pub fn alias(&self, name: &str) -> Option<&Alias> {
        self.aliases.iter().find(|a| a.name == name)
    }

    pub fn dhcp4_for(&self, id: &str) -> Option<&Dhcp4> {
        self.dhcp4.iter().find(|d| d.interface == id)
    }

    pub fn dhcp6_for(&self, id: &str) -> Option<&Dhcp6> {
        self.dhcp6.iter().find(|d| d.interface == id)
    }

    /// Does this interface get an IPv6 prefix it can hand out?
    pub fn has_ipv6_prefix(&self, i: &Interface) -> bool {
        match i.ipv6.as_str() {
            "track" => self.iface(&i.track_interface).map(|w| w.enabled && w.ipv6 == "dhcp6" && w.pd_length > 0).unwrap_or(false),
            s => is_cidr6(s),
        }
    }

    /// Next free optN id.
    pub fn next_opt_id(&self) -> String {
        (1..).map(|n| format!("opt{n}")).find(|id| self.iface(id).is_none()).unwrap()
    }

    /// Everything that refers to an interface id, so deleting it can be refused.
    pub fn iface_references(&self, id: &str) -> Vec<String> {
        let mut r = vec![];
        let n = self.rules.iter().filter(|x| x.interface == id).count();
        if n > 0 {
            r.push(format!("{n} firewall rules"));
        }
        let n = self.rules.iter().filter(|x| x.is_floating() && x.interfaces.iter().any(|i| i == id)).count();
        if n > 0 {
            r.push(format!("{n} floating rules"));
        }
        let (net, addr) = (format!("{id}-net"), format!("{id}-address"));
        let n = self.rules.iter().filter(|x| [&x.source, &x.destination].iter().any(|s| **s == net || **s == addr)).count();
        if n > 0 {
            r.push(format!("{n} rules using its subnet or address"));
        }
        let n = self.nat.port_forwards.iter().filter(|p| p.interface == id).count();
        if n > 0 {
            r.push(format!("{n} port forwards"));
        }
        let n = self.nat.one_to_one.iter().filter(|p| p.interface == id).count() + self.nat.outbound.iter().filter(|p| p.interface == id).count();
        if n > 0 {
            r.push(format!("{n} NAT mappings"));
        }
        let n = self.nat.outbound.iter().filter(|o| [&o.source, &o.destination].iter().any(|s| **s == net || **s == addr)).count();
        if n > 0 {
            r.push(format!("{n} outbound NAT rules using its subnet or address"));
        }
        let n = self.routes.iter().filter(|x| x.interface == id).count();
        if n > 0 {
            r.push(format!("{n} static routes"));
        }
        if self.dhcp4.iter().any(|d| d.interface == id) {
            r.push("its DHCP server".into());
        }
        if self.ntp.serve.iter().any(|x| x == id) {
            r.push("the NTP server".into());
        }
        if self.dhcp6.iter().any(|d| d.interface == id) {
            r.push("its DHCPv6 server".into());
        }
        if self.interfaces.iter().any(|i| i.ipv6 == "track" && i.track_interface == id) {
            r.push("interfaces tracking its IPv6 prefix".into());
        }
        if self.upnp.ext_interface == id || self.upnp.interfaces.iter().any(|x| x == id) {
            r.push("UPnP settings".into());
        }
        if self.ddns.iter().any(|d| d.interface == id) {
            r.push("dynamic DNS entries".into());
        }
        r
    }

    /// Everything that refers to an alias, so deleting it can be refused.
    pub fn alias_references(&self, name: &str) -> Vec<String> {
        let mut r = vec![];
        let n = self
            .rules
            .iter()
            .filter(|x| [&x.source, &x.destination, &x.source_port, &x.destination_port].iter().any(|s| *s == name))
            .count();
        if n > 0 {
            r.push(format!("{n} firewall rules"));
        }
        let n = self.nat.port_forwards.iter().filter(|p| p.source == name).count();
        if n > 0 {
            r.push(format!("{n} port forwards"));
        }
        let n = self.nat.one_to_one.iter().filter(|p| p.destination == name).count()
            + self.nat.outbound.iter().filter(|o| [&o.source, &o.destination, &o.destination_port].iter().any(|s| *s == name)).count();
        if n > 0 {
            r.push(format!("{n} NAT mappings"));
        }
        for a in &self.aliases {
            if a.name != name && a.entries.iter().any(|e| e == name) {
                r.push(format!("alias {}", a.name));
            }
        }
        r
    }

    /// Rename an alias everywhere it's used.
    pub fn rename_alias(&mut self, old: &str, new: &str) {
        let fix = |s: &mut String| {
            if s == old {
                *s = new.to_string();
            }
        };
        for r in &mut self.rules {
            fix(&mut r.source);
            fix(&mut r.destination);
            fix(&mut r.source_port);
            fix(&mut r.destination_port);
        }
        for p in &mut self.nat.port_forwards {
            fix(&mut p.source);
        }
        for o in &mut self.nat.one_to_one {
            fix(&mut o.destination);
        }
        for o in &mut self.nat.outbound {
            fix(&mut o.source);
            fix(&mut o.destination);
            fix(&mut o.destination_port);
        }
        for a in &mut self.aliases {
            fix(&mut a.name);
            a.entries.iter_mut().for_each(fix);
        }
    }

    /// Expand an alias (and aliases nested in it) into plain entries.
    pub fn expand_alias(&self, name: &str) -> Result<Vec<String>, String> {
        fn go(c: &Config, name: &str, seen: &mut Vec<String>, out: &mut Vec<String>) -> Result<(), String> {
            if seen.iter().any(|s| s == name) {
                return Err(format!("contains itself ({} → {name})", seen.join(" → ")));
            }
            let a = c.alias(name).ok_or_else(|| format!("alias '{name}' does not exist"))?;
            seen.push(name.to_string());
            for e in &a.entries {
                if c.alias(e).is_some() {
                    go(c, e, seen, out)?;
                } else {
                    out.push(e.clone());
                }
            }
            seen.pop();
            Ok(())
        }
        let mut out = vec![];
        go(self, name, &mut vec![], &mut out)?;
        out.sort();
        out.dedup();
        Ok(out)
    }
}

// ---------- address specs ----------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Addr<'a> {
    Any,
    SelfAddr,
    /// <id>-net
    Net(&'a str),
    /// <id>-address
    IfAddr(&'a str),
    V4(&'a str),
    V6(&'a str),
    Alias(&'a str),
}

pub fn parse_addr(s: &str) -> Option<Addr<'_>> {
    if s.is_empty() || s == "any" {
        return Some(Addr::Any);
    }
    if s == "self" {
        return Some(Addr::SelfAddr);
    }
    if is_v4_spec(s) {
        return Some(Addr::V4(s));
    }
    if is_v6_spec(s) {
        return Some(Addr::V6(s));
    }
    if let Some(id) = s.strip_suffix("-net").filter(|id| is_iface_id(id)) {
        return Some(Addr::Net(id));
    }
    if let Some(id) = s.strip_suffix("-address").filter(|id| is_iface_id(id)) {
        return Some(Addr::IfAddr(id));
    }
    is_alias_name(s).then_some(Addr::Alias(s))
}

/// What's wrong with an address spec in this config, if anything.
pub fn check_addr(c: &Config, s: &str) -> Option<String> {
    match parse_addr(s) {
        None => Some(format!("'{s}' is not an address, network, interface subnet or alias.")),
        Some(Addr::Net(id) | Addr::IfAddr(id)) if c.iface(id).is_none() => Some(format!("'{s}' refers to interface '{id}', which does not exist.")),
        Some(Addr::Alias(a)) => match c.alias(a) {
            None => Some(format!("alias '{a}' does not exist.")),
            Some(al) if al.kind == "port" => Some(format!("'{a}' is a port alias, not an address alias.")),
            _ => None,
        },
        _ => None,
    }
}

/// What's wrong with a port spec in this config, if anything.
pub fn check_port(c: &Config, s: &str) -> Option<String> {
    if is_port_spec(s) {
        return None;
    }
    match c.alias(s) {
        Some(a) if a.kind == "port" => None,
        Some(_) => Some(format!("'{s}' is not a port alias.")),
        None => Some(format!("'{s}' is not a port, range or port alias.")),
    }
}

// ---------- small validation / parsing helpers ----------

pub fn parse_cidr4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    (len <= 32).then_some((ip, len))
}

pub fn network4(ip: Ipv4Addr, len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & u32::from(netmask4(len)))
}

pub fn netmask4(len: u8) -> Ipv4Addr {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
    Ipv4Addr::from(mask)
}

pub fn in_net4(ip: &str, net: &str) -> bool {
    match (ip.parse::<Ipv4Addr>(), parse_cidr4(net)) {
        (Ok(a), Some((n, len))) => network4(a, len) == network4(n, len),
        _ => false,
    }
}

pub fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

pub fn is_ipv6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}

/// A link-local IPv6 address (fe80::/10).
pub fn is_link_local6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok_and(|ip| ip.segments()[0] & 0xffc0 == 0xfe80)
}

/// An upstream DNS server: "address" or, for a link-local IPv6 address, "address%interface"
/// with a vsfw interface id. Returns the address and the interface id.
pub fn split_scope(s: &str) -> (&str, Option<&str>) {
    match s.split_once('%') {
        Some((a, i)) => (a, Some(i)),
        None => (s, None),
    }
}

/// Why an upstream DNS server entry is not valid, if it is not.
pub fn dns_server_error(c: &Config, s: &str) -> Option<String> {
    let (a, scope) = split_scope(s);
    if !is_ipv4(a) && !is_ipv6(a) {
        return Some(format!("'{s}' is not an IP address."));
    }
    match (is_link_local6(a), scope) {
        (true, None) => Some(format!("{a} is a link-local address: add the interface it is reached on, as in {a}%lan.")),
        (true, Some(i)) if c.iface(i).is_none() => Some(format!("{s}: interface '{i}' does not exist.")),
        (false, Some(_)) => Some(format!("{s}: only a link-local address takes an interface.")),
        _ => None,
    }
}

/// The server as the resolver writes it: the interface id becomes its device ("fe80::1%ens18").
pub fn dns_server_system(c: &Config, s: &str) -> String {
    match split_scope(s) {
        (a, Some(i)) => format!("{a}%{}", c.iface(i).map(|x| x.device.as_str()).unwrap_or(i)),
        (a, None) => a.to_string(),
    }
}

pub fn is_cidr4(s: &str) -> bool {
    parse_cidr4(s).is_some()
}

pub fn is_cidr6(s: &str) -> bool {
    match s.split_once('/') {
        Some((ip, len)) => is_ipv6(ip) && len.parse::<u8>().map(|l| l <= 128).unwrap_or(false),
        None => false,
    }
}

/// Any IPv4/IPv6 address or network.
pub fn is_ip_or_net(s: &str) -> bool {
    is_v4_spec(s) || is_v6_spec(s)
}

pub fn is_v4_spec(s: &str) -> bool {
    is_ipv4(s) || is_cidr4(s)
}

pub fn is_v6_spec(s: &str) -> bool {
    is_ipv6(s) || is_cidr6(s)
}

/// "" | "80" | "1000-2000"
pub fn is_port_spec(s: &str) -> bool {
    s.is_empty() || port_range(s).is_some()
}

pub fn port_range(s: &str) -> Option<(u16, u16)> {
    let p = |x: &str| x.parse::<u16>().ok().filter(|n| *n > 0);
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (p(a)?, p(b)?),
        None => (p(s)?, p(s)?),
    };
    (a <= b).then_some((a, b))
}

pub fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn is_duid(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() >= 4 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// A host name with or without domain (letters, digits, hyphens, dots), or an IP address.
pub fn is_hostname_or_ip(s: &str) -> bool {
    is_ipv4(s) || is_ipv6(s) || is_domain(s) || is_hostname(s)
}

pub fn is_hostname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !s.starts_with('-') && !s.ends_with('-')
}

pub fn is_domain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_hostname)
}

/// Interface ids: short, lowercase, safe in nftables chain names.
pub fn is_iface_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Alias names: letters, digits and _, not starting with a digit.
pub fn is_alias_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 31
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !["any", "self"].contains(&s)
}

/// Linux network device names: 1-15 characters, no slashes or spaces.
pub fn is_device_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

// ---------- validation ----------

pub fn validate_interface(c: &Config, i: &Interface) -> Vec<String> {
    let mut e = vec![];
    let name = i.label();
    if !is_iface_id(&i.id) {
        e.push(format!("Interface id '{}' must be lowercase letters, digits or _, starting with a letter.", i.id));
    }
    if i.role != "wan" && i.role != "lan" {
        e.push(format!("{name}: type must be WAN or LAN."));
    }
    if !is_device_name(&i.device) {
        e.push(format!("{name}: network device '{}' is not a valid Linux device name (at most 15 characters).", i.device));
    }
    if let Some(b) = c.bridges.iter().find(|b| b.members.iter().any(|m| *m == i.device || *m == i.vlan_parent)) {
        e.push(format!("{name}: {} is a member of bridge {}. Use the bridge as the network port.", if i.is_vlan() { &i.vlan_parent } else { &i.device }, b.device));
    }
    if i.is_wan() && c.bridges.iter().any(|b| b.device == i.device) {
        e.push(format!("{name}: a WAN cannot use a bridge."));
    }
    if i.is_vlan() {
        if !(1..=4094).contains(&i.vlan_tag) {
            e.push(format!("{name}: VLAN tag must be 1-4094."));
        }
        if !is_device_name(&i.vlan_parent) {
            e.push(format!("{name}: VLAN parent '{}' is not a valid device name.", i.vlan_parent));
        }
        if i.vlan_parent == i.device {
            e.push(format!("{name}: a VLAN needs its own device name, e.g. {}.{}.", i.vlan_parent, i.vlan_tag));
        }
    }
    match i.ipv4.as_str() {
        "none" => {}
        "dhcp" if i.is_wan() => {}
        "dhcp" => e.push(format!("{name}: LAN interfaces need a static IPv4 address, or none.")),
        s if is_cidr4(s) => {}
        s => e.push(format!("{name}: IPv4 '{s}' must be DHCP, none, or a.b.c.d/nn.")),
    }
    if !i.gateway4.is_empty() && !is_ipv4(&i.gateway4) {
        e.push(format!("{name}: gateway must be an IPv4 address."));
    }
    if !i.gateway6.is_empty() && !is_ipv6(&i.gateway6) {
        e.push(format!("{name}: IPv6 gateway must be an IPv6 address."));
    }
    if !i.monitor_ip4.is_empty() && !is_ipv4(&i.monitor_ip4) {
        e.push(format!("{name}: IPv4 monitor address must be an IPv4 address."));
    }
    if !i.monitor_ip6.is_empty() && !is_ipv6(&i.monitor_ip6) {
        e.push(format!("{name}: IPv6 monitor address must be an IPv6 address."));
    }
    for r in &i.dhcp_reject_from {
        if !is_ipv4(r) {
            e.push(format!("{name}: '{r}' is not an IPv4 address."));
        }
    }
    match i.ipv6.as_str() {
        "none" => {}
        "dhcp6" if i.is_wan() => {
            if i.pd_length > 64 {
                e.push(format!("{name}: delegated prefix length must be 0-64."));
            }
            if i.pd_per_network && i.pd_length == 0 {
                e.push(format!("{name}: one /64 per network needs prefix delegation (a delegated prefix length above 0)."));
            }
        }
        "dhcp6" => e.push(format!("{name}: only WAN interfaces can use DHCPv6; LAN interfaces track a WAN.")),
        "track" if i.is_wan() => e.push(format!("{name}: a WAN interface cannot track another interface.")),
        "track" => match c.iface(&i.track_interface) {
            Some(w) if w.is_wan() && w.ipv6 == "dhcp6" => {}
            Some(w) => e.push(format!("{name}: can only track a WAN interface that uses DHCPv6, not {}.", w.label())),
            None => e.push(format!("{name}: tracks interface '{}', which does not exist.", i.track_interface)),
        },
        s if is_cidr6(s) => {}
        s => e.push(format!("{name}: IPv6 '{s}' must be DHCPv6, track, none, or an address with prefix.")),
    }
    if i.mtu != 0 && !(576..=9216).contains(&i.mtu) {
        e.push(format!("{name}: MTU must be 576-9216, or empty for the default."));
    }
    e
}

pub fn validate_alias(c: &Config, a: &Alias) -> Vec<String> {
    let mut e = vec![];
    if !is_alias_name(&a.name) {
        e.push(format!("Alias name '{}' may only use letters, digits and _, and cannot start with a digit.", a.name));
    }
    if !["host", "network", "port", "url", "geoip"].contains(&a.kind.as_str()) {
        e.push(format!("Alias {}: type must be host, network, port, url or geoip.", a.name));
    }
    if a.entries.is_empty() {
        e.push(format!("Alias {}: add at least one entry.", a.name));
    }
    if a.is_dynamic() {
        for x in &a.entries {
            let ok = if a.kind == "url" { valid_url(x) } else { x.len() == 2 && x.chars().all(|c| c.is_ascii_alphabetic()) };
            if !ok {
                e.push(format!("Alias {}: '{x}' is not {}.", a.name, if a.kind == "url" { "an http:// or https:// URL" } else { "a two-letter country code" }));
            }
        }
        if !(1..=720).contains(&a.refresh_hours) {
            e.push(format!("Alias {}: the update interval must be 1-720 hours.", a.name));
        }
        return e;
    }
    for x in &a.entries {
        if c.alias(x).is_some_and(Alias::is_dynamic) {
            e.push(format!("Alias {}: '{x}' is a URL table or GeoIP alias; those cannot be nested.", a.name));
            continue;
        }
        let ok = match c.alias(x) {
            Some(other) => (other.kind == "port") == (a.kind == "port"),
            None if a.kind == "port" => !x.is_empty() && is_port_spec(x),
            None => is_ip_or_net(x),
        };
        if !ok {
            e.push(format!("Alias {}: '{x}' is not valid in a {} alias.", a.name, a.kind));
        }
    }
    e
}

/// Validate one firewall rule; returns human-readable problems.
pub fn validate_rule(c: &Config, r: &Rule) -> Vec<String> {
    let mut e = vec![];
    // Rules of the tailnet stay while Tailscale is off (they are not applied then).
    if c.iface(&r.interface).is_none() && !r.is_floating() && r.interface != TAILSCALE_ID {
        e.push(format!("Interface '{}' does not exist.", r.interface));
    }
    if r.is_separator() {
        if r.description.trim().is_empty() {
            e.push("A separator needs a text.".into());
        }
        if !SEPARATOR_COLORS.iter().any(|(k, _)| *k == r.color) {
            e.push(format!("Unknown color '{}'.", r.color));
        }
        return e;
    }
    if !["pass", "block", "reject"].contains(&r.action.as_str()) {
        e.push(format!("Unknown action '{}'.", r.action));
    }
    if r.is_floating() {
        for i in &r.interfaces {
            if c.iface(i).is_none() {
                e.push(format!("Interface '{i}' does not exist."));
            }
        }
        if !["in", "out", "any"].contains(&r.direction.as_str()) {
            e.push(format!("Unknown direction '{}'.", r.direction));
        }
    } else if !r.interfaces.is_empty() {
        e.push("Only floating rules have a list of interfaces.".into());
    }
    if !r.schedule.is_empty() && !c.schedules.iter().any(|s| s.name == r.schedule) {
        e.push(format!("Schedule '{}' does not exist.", r.schedule));
    }
    let limited = r.max_src_conn > 0 || r.max_states > 0 || !r.max_src_rate.is_empty();
    if limited && r.action != "pass" {
        e.push("Connection limits apply to Allow rules only.".into());
    }
    if !r.max_src_rate.is_empty() && parse_rate(&r.max_src_rate).is_none() {
        e.push(format!("'{}' is not a connection rate: N/S, N new connections per S seconds (S at most 86400).", r.max_src_rate));
    }
    if !["inet", "inet6", "inet46"].contains(&r.family.as_str()) {
        e.push(format!("Unknown address family '{}'.", r.family));
    }
    if !["any", "tcp", "udp", "tcp/udp", "icmp"].contains(&r.protocol.as_str()) {
        e.push(format!("Unknown protocol '{}'.", r.protocol));
    }
    e.extend(check_addr(c, &r.source).map(|m| format!("Source: {m}")));
    e.extend(check_addr(c, &r.destination).map(|m| format!("Destination: {m}")));
    let has_ports = !r.source_port.is_empty() || !r.destination_port.is_empty();
    if has_ports && !["tcp", "udp", "tcp/udp"].contains(&r.protocol.as_str()) {
        e.push("Ports can only be set for TCP or UDP.".into());
    }
    e.extend(check_port(c, &r.source_port).map(|m| format!("Source port: {m}")));
    e.extend(check_port(c, &r.destination_port).map(|m| format!("Destination port: {m}")));
    e
}

pub fn validate_port_forward(c: &Config, p: &PortForward) -> Vec<String> {
    let mut e = vec![];
    if !["tcp", "udp", "tcp/udp"].contains(&p.protocol.as_str()) {
        e.push("Protocol must be TCP, UDP or TCP/UDP.".into());
    }
    match c.iface(&p.interface) {
        Some(i) if i.is_wan() => {}
        Some(i) => e.push(format!("Port forwards must be on a WAN interface; {} is a LAN interface.", i.label())),
        None => e.push(format!("Interface '{}' does not exist.", p.interface)),
    }
    let src_ok = p.source == "any" || is_v4_spec(&p.source) || c.alias(&p.source).map(|a| a.kind != "port").unwrap_or(false);
    if !src_ok {
        e.push("Allowed sources must be Any, an IPv4 address or network, or an address alias.".into());
    }
    if p.dest_port.is_empty() || !is_port_spec(&p.dest_port) {
        e.push("External port must be a port or range.".into());
    }
    if !is_ipv4(&p.target) {
        e.push("Internal host must be an IPv4 address.".into());
    }
    if !is_port_spec(&p.target_port) {
        e.push("Internal port must be a port or range.".into());
    }
    if let Some((a, b)) = port_range(&p.target_port) {
        if a != b && p.target_port != p.dest_port {
            e.push("Internal port must be a single port or the same range as the external port.".into());
        }
    }
    e
}

pub fn validate_dhcp4(c: &Config, d: &Dhcp4) -> Vec<String> {
    let Some(i) = c.iface(&d.interface) else {
        return vec![format!("DHCP server: interface '{}' does not exist.", d.interface)];
    };
    let name = i.label();
    let mut e = vec![];
    if d.enabled {
        if i.is_wan() {
            e.push(format!("DHCP server on {name}: DHCP servers only run on LAN interfaces."));
        }
        match i.net4() {
            None => e.push(format!("DHCP server on {name}: the interface needs a static IPv4 address.")),
            Some(net) => {
                for (what, ip) in [("start", &d.range_start), ("end", &d.range_end)] {
                    if !is_ipv4(ip) {
                        e.push(format!("DHCP server on {name}: range {what} must be an IPv4 address."));
                    } else if !in_net4(ip, &net) {
                        e.push(format!("DHCP server on {name}: range {what} {ip} is not in {net}."));
                    }
                }
            }
        }
    }
    let mut macs = HashMap::new();
    for s in &d.static_maps {
        if !is_mac(&s.mac) {
            e.push(format!("DHCP server on {name}: mapping '{}' has a bad MAC '{}'.", s.hostname, s.mac));
        }
        if !s.ip.is_empty() && !is_ipv4(&s.ip) {
            e.push(format!("DHCP server on {name}: mapping '{}' has a bad IP '{}'.", s.hostname, s.ip));
        }
        if let Some(prev) = macs.insert(s.mac.to_lowercase(), s.hostname.clone()) {
            e.push(format!("DHCP server on {name}: MAC {} is used by both '{prev}' and '{}'.", s.mac, s.hostname));
        }
    }
    e
}

/// Whole-config checks the generators rely on.
/// Problems with one static route (empty when it is valid).
pub fn validate_route(c: &Config, r: &StaticRoute) -> Vec<String> {
    let mut e = vec![];
    let v4 = is_cidr4(&r.network);
    let v6 = is_cidr6(&r.network);
    if !v4 && !v6 {
        e.push(format!("Network '{}' must be in CIDR notation. Example: 10.20.0.0/16.", r.network));
    }
    if r.gateway == "dhcp" {
        match c.iface(&r.interface) {
            Some(i) if v4 && i.is_wan() && i.ipv4 == "dhcp" => {}
            Some(i) if v6 && i.is_wan() && i.ipv6 == "dhcp6" => {}
            _ => e.push(format!(
                "Gateway 'dhcp' needs a WAN interface that gets its {} gateway automatically (DHCP for IPv4, DHCPv6 for IPv6).",
                if v6 { "IPv6" } else { "IPv4" }
            )),
        }
    } else if !r.gateway.is_empty() {
        if (v4 && !is_ipv4(&r.gateway)) || (v6 && !is_ipv6(&r.gateway)) || (!v4 && !v6 && !is_ipv4(&r.gateway) && !is_ipv6(&r.gateway)) {
            e.push(format!("Gateway '{}' must be an address of the same family as the network.", r.gateway));
        }
    }
    if c.iface(&r.interface).is_none() {
        e.push(format!("Interface '{}' does not exist.", r.interface));
    }
    e
}

/// Problems with one Dynamic DNS entry (empty when it is complete).
pub fn validate_ddns(d: &Ddns) -> Vec<String> {
    let mut e = vec![];
    let Some(p) = crate::ddns::provider(&d.provider) else {
        return vec![format!("unknown service '{}'.", d.provider)];
    };
    if d.record != "A" && d.record != "AAAA" {
        e.push("the record type must be A or AAAA.".into());
    } else if d.record == "AAAA" && !p.v6 {
        e.push(format!("{} does not support IPv6 (AAAA) records.", p.name));
    }
    let needs_host = !matches!(p.kind, crate::ddns::Kind::FreeDns | crate::ddns::Kind::FreeDns2 | crate::ddns::Kind::Custom);
    if needs_host && d.host.is_empty() {
        e.push("a host is required.".into());
    }
    // OpenDNS: a network label, which may contain spaces.
    if !d.host.is_empty() && d.host != "@" && d.provider != "opendns" && !is_hostname(&d.host) && !is_domain(&d.host) {
        e.push("the host must be a name or @.".into());
    }
    if p.zone.is_some() && !is_domain(&d.domain) {
        e.push(format!("{} is required.", p.zone.unwrap_or("Domain")));
    }
    if p.zone.is_none() && !d.domain.is_empty() && !is_domain(&d.domain) {
        e.push("invalid domain.".into());
    }
    let optional_auth = matches!(p.kind, crate::ddns::Kind::Custom);
    if p.user.is_some() && d.username.is_empty() && !optional_auth && !["he-net", "cloudflare"].contains(&d.provider.as_str()) {
        e.push(format!("{} is required.", p.user.unwrap_or("Username")));
    }
    if d.password.is_empty() && !optional_auth {
        e.push(format!("{} is required.", p.pass));
    }
    match p.kind {
        crate::ddns::Kind::Route53 => {
            let z = d.secret.trim().trim_start_matches("/hostedzone/");
            if z.is_empty() || !z.chars().all(|c| c.is_ascii_alphanumeric()) {
                e.push("the hosted zone ID must be letters and digits (Z0123456789ABC).".into());
            }
        }
        crate::ddns::Kind::Rfc2136 => {
            if crate::ddns::server_addr(&d.secret).is_none() {
                e.push("the server must be a hostname or IP address, optionally with :port.".into());
            }
            if !crate::ddns::TSIG_ALGORITHMS.contains(&d.algorithm.as_str()) {
                e.push(format!("unsupported key algorithm '{}'.", d.algorithm));
            }
            if !d.password.is_empty() && crate::ddns::tsig_secret(&d.password).is_none() {
                e.push("the key secret must be base64 (the secret line of the key file).".into());
            }
            if !(1..=86400).contains(&d.ttl) {
                e.push("the TTL must be 1 to 86400 seconds.".into());
            }
            if !d.extra.is_empty() && !is_domain(d.extra.trim_end_matches('.')) {
                e.push("invalid zone.".into());
            }
        }
        crate::ddns::Kind::Azure => {
            let r = d.secret.trim();
            if !r.starts_with("/subscriptions/") || !r.to_lowercase().contains("/dnszones/") || r.contains(['?', '#', ' ']) {
                e.push("the resource ID must look like /subscriptions/…/providers/Microsoft.Network/dnszones/<zone>.".into());
            }
        }
        _ if p.secret.is_some() && !(d.secret.starts_with("https://") || d.secret.starts_with("http://")) => {
            e.push("the update URL must start with https://.".into());
        }
        _ => {}
    }
    if let Some(label) = p.extra.filter(|l| !l.contains("(optional)")) {
        if d.extra.trim().is_empty() {
            e.push(format!("{label} is required."));
        }
    }
    if [&d.username, &d.password, &d.secret, &d.extra].iter().any(|s| s.contains('\n') || s.contains('\r')) {
        e.push("values must not contain line breaks.".into());
    }
    e
}

/// Owner for a new or replaced config file: the current file's, or else the vsfw user's.
fn config_owner(path: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::metadata(path) {
        return Some((m.uid(), m.gid()));
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    let f: Vec<&str> = passwd.lines().find(|l| l.starts_with("vsfw:"))?.split(':').collect();
    Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?))
}

/// Identifies a configuration's content; recorded when a change is confirmed.
pub fn config_hash(c: &Config) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    c.to_toml().unwrap_or_default().hash(&mut h);
    format!("{:016x}", h.finish())
}

pub fn validate(c: &Config) -> Vec<String> {
    let mut e = vec![];
    let mut macs = HashSet::new();
    for d in &c.devices {
        for m in validate_device(d) {
            e.push(format!("Device {}: {m}", d.mac));
        }
        if !macs.insert(d.mac.to_ascii_lowercase()) {
            e.push(format!("Device {} is listed twice.", d.mac));
        }
    }
    for u in &c.users {
        e.extend(validate_user_access(u));
    }
    if !c.users.is_empty() && !c.users.iter().any(User::is_admin) {
        e.push("At least one user must be an administrator.".into());
    }
    for r in c.routes.iter().filter(|r| r.enabled) {
        for m in validate_route(c, r) {
            e.push(format!("Static route {}: {m}", r.network));
        }
    }
    for s in &c.ntp.servers {
        if !is_hostname_or_ip(&s.address) {
            e.push(format!("NTP server '{}' is not a hostname or IP address.", s.address));
        }
    }
    for id in &c.ntp.serve {
        match c.iface(id) {
            Some(i) if !i.is_wan() => {}
            Some(i) => e.push(format!("NTP: time cannot be served on the WAN interface {}.", i.label())),
            None => e.push(format!("NTP: interface '{id}' does not exist.")),
        }
    }
    let mut names = HashSet::new();
    for u in &c.users {
        if !valid_user_name(&u.name) {
            e.push(format!("User name '{}' is not valid: 1-32 letters, digits, '.', '_', '-' or '@'.", u.name));
        }
        if !names.insert(u.name.as_str()) {
            e.push(format!("User '{}' exists twice.", u.name));
        }
        if !u.totp_secret.is_empty() && crate::totp::unbase32(&u.totp_secret).is_none_or(|k| k.len() < 10) {
            e.push(format!("User '{}': the two-factor secret is not valid base32 of at least 80 bits.", u.name));
        }
        for k in &u.ssh_keys {
            if let Err(m) = check_ssh_key(k) {
                e.push(format!("User '{}': SSH key: {m}.", u.name));
            }
        }
    }
    if !(5..=1440).contains(&c.management.session_minutes) {
        e.push("Session timeout must be in the range 5-1440 minutes.".into());
    }
    for (fam, id) in [("IPv4", &c.default_wan4), ("IPv6", &c.default_wan6)] {
        if !id.is_empty() && c.iface(id).is_none_or(|i| !i.is_wan()) {
            e.push(format!("Default {fam} gateway: '{id}' is not a WAN interface."));
        }
    }
    for d in &c.dhcp6 {
        for m in validate_ra(d) {
            e.push(format!("Router advertisements on {}: {m}", d.interface));
        }
    }
    for m in validate_remote_syslog(&c.logging.remote) {
        e.push(format!("Remote syslog: {m}"));
    }
    let rs = &c.logging.remote;
    if rs.enabled && !rs.source.is_empty() && c.iface(&rs.source).is_none_or(|i| !i.enabled) {
        e.push(format!("Remote syslog: the source interface '{}' does not exist or is disabled.", rs.source));
    }
    let gm = &c.gateway_monitor;
    if gm.latency_high == 0 || gm.latency_high >= gm.latency_down {
        e.push("Gateway monitoring: the degraded latency must be above 0 and below the down latency.".into());
    }
    if gm.loss_high == 0 || gm.loss_high >= gm.loss_down || gm.loss_down > 100 {
        e.push("Gateway monitoring: the degraded loss must be above 0 and below the down loss, which is at most 100.".into());
    }
    if c.wans().next().is_none() {
        e.push("At least one enabled WAN interface is needed.".into());
    }
    let mut ids = HashSet::new();
    let mut devs = HashSet::new();
    for i in &c.interfaces {
        if !ids.insert(i.id.as_str()) {
            e.push(format!("Interface id '{}' is used twice.", i.id));
        }
        if i.enabled {
            if !devs.insert(i.device.as_str()) {
                e.push(format!("Network device '{}' is assigned to two interfaces.", i.device));
            }
            e.extend(validate_interface(c, i));
        }
    }
    let mut names = HashSet::new();
    for a in &c.aliases {
        if !names.insert(a.name.as_str()) {
            e.push(format!("Alias '{}' is defined twice.", a.name));
        }
        e.extend(validate_alias(c, a));
        if let Err(m) = c.expand_alias(&a.name) {
            e.push(format!("Alias {}: {m}.", a.name));
        }
    }
    let mut snames = std::collections::HashSet::new();
    for s in &c.schedules {
        if !snames.insert(s.name.as_str()) {
            e.push(format!("Schedule '{}' is defined twice.", s.name));
        }
        e.extend(validate_schedule(s).into_iter().map(|m| format!("Schedule {}: {m}", s.name)));
    }
    for (n, r) in c.rules.iter().enumerate() {
        for m in validate_rule(c, r) {
            e.push(format!("Firewall rule {} ({}): {m}", n + 1, r.description));
        }
    }
    if !["automatic", "hybrid", "manual"].contains(&c.nat.outbound_mode.as_str()) {
        e.push(format!("Unknown outbound NAT mode '{}'.", c.nat.outbound_mode));
    }
    for (n, o) in c.nat.one_to_one.iter().enumerate() {
        for m in validate_one_to_one(c, o) {
            e.push(format!("1:1 NAT {} ({}): {m}", n + 1, o.description));
        }
    }
    for (n, o) in c.nat.outbound.iter().enumerate() {
        for m in validate_outbound_nat(c, o) {
            e.push(format!("Outbound NAT {} ({}): {m}", n + 1, o.description));
        }
    }
    for (n, p) in c.nat.port_forwards.iter().enumerate() {
        for m in validate_port_forward(c, p) {
            e.push(format!("Port forward {} ({}): {m}", n + 1, p.description));
        }
    }
    let mut seen = HashSet::new();
    for d in &c.dhcp4 {
        if !seen.insert(d.interface.as_str()) {
            e.push(format!("Two DHCP servers on interface '{}'.", d.interface));
        }
        e.extend(validate_dhcp4(c, d));
    }
    let mut seen = HashSet::new();
    for d in &c.dhcp6 {
        if !seen.insert(d.interface.as_str()) {
            e.push(format!("Two DHCPv6 servers on interface '{}'.", d.interface));
        }
        if c.iface(&d.interface).is_none() {
            e.push(format!("DHCPv6 server: interface '{}' does not exist.", d.interface));
        }
        for s in &d.static_maps {
            if !is_duid(&s.duid) {
                e.push(format!("DHCPv6 mapping '{}': bad DUID '{}'.", s.hostname, s.duid));
            }
        }
    }
    if c.upnp.enabled {
        if !c.iface(&c.upnp.ext_interface).map(|i| i.is_wan()).unwrap_or(false) {
            e.push("UPnP: the external interface must be a WAN interface.".into());
        }
        if c.upnp.interfaces.is_empty() {
            e.push("UPnP: choose at least one internal interface.".into());
        }
        for id in &c.upnp.interfaces {
            if !c.iface(id).map(|i| !i.is_wan()).unwrap_or(false) {
                e.push(format!("UPnP: '{id}' is not a LAN interface."));
            }
        }
    }
    e.extend(validate_updates(&c.updates));
    e.extend(validate_geoip(&c.geoip));
    e.extend(validate_dns_upstream(&c.dns));
    e.extend(validate_notifications(&c.notifications));
    e.extend(validate_certificate(c));
    for q in &c.sqm {
        e.extend(validate_sqm(c, q));
    }
    for b in &c.bridges {
        e.extend(validate_bridge(c, b));
    }
    e.extend(validate_wifi(c));
    for (n, r) in c.qos.rules.iter().enumerate().filter(|(_, r)| r.enabled) {
        e.extend(validate_qos_rule(c, r).into_iter().map(|m| format!("Priority rule {}: {m}", n + 1)));
    }
    for (n, l) in c.qos.limits.iter().enumerate().filter(|(_, l)| l.enabled) {
        e.extend(validate_bandwidth_limit(c, l).into_iter().map(|m| format!("Bandwidth limit {}: {m}", n + 1)));
    }
    for o in &c.dns.domain_overrides {
        e.extend(validate_domain_override(o).into_iter().map(|m| format!("DNS domain override {}: {m}", o.domain)));
    }
    for d in c.ddns.iter().filter(|d| d.enabled) {
        let name = crate::ddns::fqdn(&d.host, &d.domain);
        if c.iface(&d.interface).is_none() {
            e.push(format!("Dynamic DNS {name}: interface '{}' does not exist.", d.interface));
        }
        if !d.source.is_empty() && c.iface(&d.source).is_none_or(|i| !i.enabled) {
            e.push(format!("Dynamic DNS {name}: source interface '{}' does not exist or is disabled.", d.source));
        }
        e.extend(validate_ddns(d).into_iter().map(|m| format!("Dynamic DNS {name}: {m}")));
    }
    for a in &c.management.wan_allow_from {
        if !is_ip_or_net(a) {
            e.push(format!("Management access: '{a}' is not an address or network."));
        }
    }
    for d in &c.system.dns_servers {
        if let Some(m) = dns_server_error(c, d) {
            e.push(format!("DNS server {m}"));
        }
    }
    e.extend(validate_tailscale(c));
    e.extend(validate_backup(&c.backup));
    // Upstream servers come from the list, or from the ISP when a WAN uses DHCP.
    let isp = c.system.isp_dns && c.active().any(|i| i.is_wan() && (i.ipv4 == "dhcp" || i.ipv6 == "dhcp6"));
    if c.dns.enabled && c.system.dns_servers.is_empty() && !isp {
        e.push("DNS forwarder is on but no upstream DNS servers are set (System > General), and none are learned from the ISP.".into());
    }
    e
}

#[cfg(test)]
mod tests {
    #[test]
    fn tailscale_settings() {
        use super::*;
        let mut c = crate::confgen::tests::sample();
        let lan = c.lans().find(|i| i.net4().is_some()).unwrap().clone();
        let wan = c.wans().next().unwrap().id.clone();
        c.tailscale.advertise_routes = vec![lan.id.clone(), "10.99.0.0/16".into(), lan.id.clone()];
        assert!(validate_tailscale(&c).is_empty());
        assert_eq!(c.tailscale_routes(), vec![lan.net4().unwrap(), "10.99.0.0/16".to_string()]);
        c.tailscale.advertise_routes = vec![wan, "nonsense".into()];
        assert_eq!(validate_tailscale(&c).len(), 2);
        // The tailnet is a rules interface only while Tailscale is on; its rules stay valid either way.
        assert!(c.iface(TAILSCALE_ID).is_none());
        c.rules.push(default_tailnet_rule());
        c.tailscale.advertise_routes.clear();
        assert!(validate(&c).iter().all(|e| !e.contains("tailscale")), "{:?}", validate(&c));
        c.tailscale.enabled = true;
        assert_eq!(c.iface(TAILSCALE_ID).unwrap().device, TAILSCALE_DEV);
        assert!(c.rule_ifaces().iter().any(|i| i.id == TAILSCALE_ID));
    }

    #[test]
    fn upstream_dns_server_entries() {
        let c = Config { interfaces: vec![Interface { id: "lan".into(), device: "ens18".into(), ..Interface::default() }], ..Config::default() };
        for ok in ["9.9.9.9", "2620:fe::fe", "fe80::1%lan", "FE80::1%lan"] {
            assert_eq!(dns_server_error(&c, ok), None, "{ok}");
        }
        for bad in ["dns.example", "fe80::1", "fe80::1%opt9", "9.9.9.9%lan", "2620:fe::fe%lan", "%lan"] {
            assert!(dns_server_error(&c, bad).is_some(), "{bad}");
        }
        assert_eq!(dns_server_system(&c, "fe80::1%lan"), "fe80::1%ens18");
        assert_eq!(dns_server_system(&c, "9.9.9.9"), "9.9.9.9");
        assert!(is_link_local6("febf::1") && !is_link_local6("fec0::1") && !is_link_local6("10.0.0.1"));
    }

    #[test]
    fn secondaries_validation() {
        let mut d = Dns { secondaries: vec!["192.168.50.51".into(), "fd00::53".into()], ..Default::default() };
        assert!(validate_dns_upstream(&d).is_empty());
        d.secondaries.push("dns2.example".into());
        assert!(validate_dns_upstream(&d).iter().any(|e| e.contains("'dns2.example' is not an IP address")));
        d.secondaries.pop();
        d.zone_refresh = 5;
        assert!(validate_dns_upstream(&d).iter().any(|e| e.contains("between 30 and 86400")));
        d.zone_refresh = 60;
        d.enabled = false;
        assert!(validate_dns_upstream(&d).iter().any(|e| e.contains("need the DNS forwarder on")));
    }

    use super::*;

    #[test]
    fn default_config_is_valid() {
        let mut c = Config::default();
        c.system.dns_servers = vec!["9.9.9.9".into()];
        assert_eq!(validate(&c), Vec::<String>::new());
    }

    #[test]
    fn addr_specs() {
        assert_eq!(parse_addr("lan-net"), Some(Addr::Net("lan")));
        assert_eq!(parse_addr("opt2-address"), Some(Addr::IfAddr("opt2")));
        assert_eq!(parse_addr("Web_Servers"), Some(Addr::Alias("Web_Servers")));
        assert_eq!(parse_addr("10.0.0.0/8"), Some(Addr::V4("10.0.0.0/8")));
        assert_eq!(parse_addr("bad spec!"), None);
        assert!(validate(&Config::default()).is_empty(), "{:?}", validate(&Config::default()));
        let c = Config::default();
        assert!(check_addr(&c, "opt9-net").is_some());
        assert!(check_addr(&c, "Nope").is_some());
        assert!(check_addr(&c, "lan-net").is_none());
    }

    #[test]
    fn nested_aliases_and_cycles() {
        let mut c = Config::default();
        c.aliases = vec![
            Alias { name: "A".into(), entries: vec!["10.0.0.1".into(), "B".into()], ..Default::default() },
            Alias { name: "B".into(), entries: vec!["10.0.0.2".into()], ..Default::default() },
        ];
        assert_eq!(c.expand_alias("A").unwrap(), vec!["10.0.0.1", "10.0.0.2"]);
        c.aliases[1].entries.push("A".into());
        assert!(c.expand_alias("A").is_err());
    }

    #[test]
    fn rename_alias_updates_users() {
        let mut c = Config::default();
        c.aliases = vec![Alias { name: "Old".into(), entries: vec!["10.0.0.1".into()], ..Default::default() }];
        c.rules[0].destination = "Old".into();
        c.rename_alias("Old", "New");
        assert_eq!(c.rules[0].destination, "New");
        assert_eq!(c.aliases[0].name, "New");
    }

    #[test]
    fn dhcp_range_must_fit_subnet() {
        let mut c = Config::default();
        c.dhcp4[0].range_end = "10.9.9.9".into();
        assert!(validate_dhcp4(&c, &c.dhcp4[0]).iter().any(|m| m.contains("is not in")));
    }

    #[test]
    fn ports() {
        assert!(is_port_spec(""));
        assert!(is_port_spec("80"));
        assert!(is_port_spec("1000-2000"));
        assert!(!is_port_spec("2000-1000"));
        assert!(!is_port_spec("0"));
        assert!(!is_port_spec("http"));
    }
}
