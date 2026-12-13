//! The vsfw configuration model. This is the single source of truth: the web UI
//! edits it, the importer produces it, and the generators turn it into system
//! config files. It is stored as TOML (default /etc/vsfw/config.toml, mode 0600).
//!
//! Addresses in rules use a small text syntax so they are easy to edit:
//!   any | lan-net | wan-net | lan-address | wan-address | self | <ip> | <ip/prefix>
//! Ports: "" (any), "80", or "1000-2000".

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Config {
    pub system: System,
    pub management: Management,
    pub interfaces: Interfaces,
    pub firewall: Firewall,
    pub nat: Nat,
    pub dhcp4: Dhcp4,
    pub dhcp6: Dhcp6,
    pub dns: Dns,
    pub upnp: Upnp,
    pub users: Vec<User>,
    pub ddns: Vec<Ddns>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct System {
    pub hostname: String,
    pub domain: String,
    pub timezone: String,
    /// Upstream DNS servers used by the DNS forwarder.
    pub dns_servers: Vec<String>,
}

impl Default for System {
    fn default() -> Self {
        System {
            hostname: "firewall".into(),
            domain: "home.arpa".into(),
            timezone: "UTC".into(),
            dns_servers: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct User {
    pub name: String,
    pub bcrypt_hash: String,
    pub description: String,
}

/// How the firewall itself can be managed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Management {
    pub ssh: bool,
    pub webui_port: u16,
    /// Networks allowed to reach SSH and the web UI from the WAN side.
    /// Checked before "block private networks", so a lab WAN can still manage it.
    pub wan_allow_from: Vec<String>,
}

impl Default for Management {
    fn default() -> Self {
        Management { ssh: true, webui_port: 443, wan_allow_from: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Interfaces {
    pub wan: Wan,
    pub lan: Lan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Wan {
    pub ifname: String,
    pub description: String,
    /// "dhcp" or a static "a.b.c.d/nn".
    pub ipv4: String,
    pub gateway4: String,
    pub dhcp_hostname: String,
    /// DHCP servers whose offers are ignored (e.g. a modem handing out 10.0.0.x).
    pub dhcp_reject_from: Vec<String>,
    /// "dhcp6" or "none".
    pub ipv6: String,
    /// Delegated prefix length to request from the ISP (0 = don't request one).
    pub pd_length: u8,
    /// Ask the ISP only for a delegated prefix, no address on the WAN itself.
    pub ipv6_prefix_only: bool,
    pub block_private: bool,
    pub block_bogons: bool,
    /// 0 = leave the default.
    pub mtu: u32,
}

impl Default for Wan {
    fn default() -> Self {
        Wan {
            ifname: "eth0".into(),
            description: "WAN".into(),
            ipv4: "dhcp".into(),
            gateway4: String::new(),
            dhcp_hostname: String::new(),
            dhcp_reject_from: vec![],
            ipv6: "dhcp6".into(),
            pd_length: 64,
            ipv6_prefix_only: false,
            block_private: true,
            block_bogons: true,
            mtu: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Lan {
    pub ifname: String,
    pub description: String,
    /// "a.b.c.d/nn"
    pub address: String,
    /// Take an IPv6 prefix from the WAN's delegated prefix ("Track Interface").
    pub ipv6_track_wan: bool,
    pub ipv6_prefix_id: u32,
}

impl Default for Lan {
    fn default() -> Self {
        Lan {
            ifname: "eth1".into(),
            description: "LAN".into(),
            address: "192.168.1.1/24".into(),
            ipv6_track_wan: true,
            ipv6_prefix_id: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Firewall {
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Rule {
    pub enabled: bool,
    /// pass | block | reject
    pub action: String,
    /// wan | lan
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
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Nat {
    /// automatic | disabled
    pub outbound: String,
    pub port_forwards: Vec<PortForward>,
}

impl Default for Nat {
    fn default() -> Self {
        Nat { outbound: "automatic".into(), port_forwards: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PortForward {
    pub enabled: bool,
    pub interface: String,
    /// tcp | udp | tcp/udp
    pub protocol: String,
    /// "any" or an address/network.
    pub source: String,
    pub dest_port: String,
    pub target: String,
    pub target_port: String,
    pub description: String,
    /// Add a matching pass rule automatically (pfSense's "associated filter rule").
    pub filter_rule: bool,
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
            filter_rule: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dhcp4 {
    pub enabled: bool,
    pub range_start: String,
    pub range_end: String,
    pub lease_secs: u32,
    pub domain: String,
    pub domain_search: Vec<String>,
    pub dns_servers: Vec<String>,
    /// Network boot (PXE): TFTP server and boot file per client architecture.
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
            enabled: true,
            range_start: "192.168.1.100".into(),
            range_end: "192.168.1.199".into(),
            lease_secs: 7200,
            domain: String::new(),
            domain_search: vec![],
            dns_servers: vec![],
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
    pub enabled: bool,
    /// assisted | managed | stateless | slaac | disabled
    pub ra_mode: String,
    /// Host parts appended to the LAN prefix, e.g. "::1000".
    pub range_start: String,
    pub range_end: String,
    pub lease_secs: u32,
    pub dns_servers: Vec<String>,
    pub static_maps: Vec<StaticMap6>,
}

impl Default for Dhcp6 {
    fn default() -> Self {
        Dhcp6 {
            enabled: false,
            ra_mode: "slaac".into(),
            range_start: "::1000".into(),
            range_end: "::2000".into(),
            lease_secs: 7200,
            dns_servers: vec![],
            static_maps: vec![],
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
        }
    }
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
    pub provider: String,
    pub host: String,
    pub domain: String,
    pub password: String,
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
            password: String::new(),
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
}

impl Default for Upnp {
    fn default() -> Self {
        Upnp { enabled: false, upnp: true, natpmp: true, secure_mode: true }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let s = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&s).with_context(|| format!("parsing {}", path.display()))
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
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// The LAN network in CIDR form, e.g. 192.168.50.0/24.
    pub fn lan_net4(&self) -> Option<String> {
        let (ip, len) = parse_cidr4(&self.interfaces.lan.address)?;
        Some(format!("{}/{}", network4(ip, len), len))
    }

    pub fn lan_ip4(&self) -> Option<Ipv4Addr> {
        parse_cidr4(&self.interfaces.lan.address).map(|(ip, _)| ip)
    }

    /// The WAN network if the WAN is static.
    pub fn wan_net4(&self) -> Option<String> {
        let (ip, len) = parse_cidr4(&self.interfaces.wan.ipv4)?;
        Some(format!("{}/{}", network4(ip, len), len))
    }

    pub fn wan_ip4(&self) -> Option<Ipv4Addr> {
        parse_cidr4(&self.interfaces.wan.ipv4).map(|(ip, _)| ip)
    }

    pub fn iface_name(&self, logical: &str) -> &str {
        match logical {
            "wan" => &self.interfaces.wan.ifname,
            _ => &self.interfaces.lan.ifname,
        }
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
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub fn netmask4(len: u8) -> Ipv4Addr {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len as u32) };
    Ipv4Addr::from(mask)
}

pub fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

pub fn is_ipv6(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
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
    is_ipv4(s) || is_ipv6(s) || is_cidr4(s) || is_cidr6(s)
}

pub fn is_v4_spec(s: &str) -> bool {
    is_ipv4(s) || is_cidr4(s)
}

pub fn is_v6_spec(s: &str) -> bool {
    is_ipv6(s) || is_cidr6(s)
}

/// "" | "80" | "1000-2000"
pub fn is_port_spec(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let ok = |p: &str| p.parse::<u16>().map(|n| n > 0).unwrap_or(false);
    match s.split_once('-') {
        Some((a, b)) => {
            ok(a) && ok(b) && a.parse::<u16>().unwrap() <= b.parse::<u16>().unwrap()
        }
        None => ok(s),
    }
}

pub fn port_range(s: &str) -> Option<(u16, u16)> {
    if s.is_empty() || !is_port_spec(s) {
        return None;
    }
    match s.split_once('-') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => {
            let p = s.parse().ok()?;
            Some((p, p))
        }
    }
}

pub fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn is_duid(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() >= 4
        && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub fn is_domain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(is_hostname)
}

pub const ADDR_KEYWORDS: [&str; 6] =
    ["any", "lan-net", "wan-net", "lan-address", "wan-address", "self"];

pub fn is_addr_spec(s: &str) -> bool {
    ADDR_KEYWORDS.contains(&s) || is_ip_or_net(s)
}

/// Validate one firewall rule; returns human-readable problems.
pub fn validate_rule(r: &Rule) -> Vec<String> {
    let mut e = vec![];
    if !["pass", "block", "reject"].contains(&r.action.as_str()) {
        e.push(format!("Unknown action '{}'.", r.action));
    }
    if !["wan", "lan"].contains(&r.interface.as_str()) {
        e.push(format!("Unknown interface '{}'.", r.interface));
    }
    if !["inet", "inet6", "inet46"].contains(&r.family.as_str()) {
        e.push(format!("Unknown address family '{}'.", r.family));
    }
    if !["any", "tcp", "udp", "tcp/udp", "icmp"].contains(&r.protocol.as_str()) {
        e.push(format!("Unknown protocol '{}'.", r.protocol));
    }
    if !is_addr_spec(&r.source) {
        e.push(format!("Source '{}' is not an address, network or keyword.", r.source));
    }
    if !is_addr_spec(&r.destination) {
        e.push(format!("Destination '{}' is not an address, network or keyword.", r.destination));
    }
    let has_ports = !r.source_port.is_empty() || !r.destination_port.is_empty();
    if has_ports && !["tcp", "udp", "tcp/udp"].contains(&r.protocol.as_str()) {
        e.push("Ports can only be set for TCP or UDP.".into());
    }
    if !is_port_spec(&r.source_port) {
        e.push(format!("Source port '{}' is not a port or range.", r.source_port));
    }
    if !is_port_spec(&r.destination_port) {
        e.push(format!("Destination port '{}' is not a port or range.", r.destination_port));
    }
    e
}

pub fn validate_port_forward(p: &PortForward) -> Vec<String> {
    let mut e = vec![];
    if !["tcp", "udp", "tcp/udp"].contains(&p.protocol.as_str()) {
        e.push("Protocol must be TCP, UDP or TCP/UDP.".into());
    }
    if p.interface != "wan" {
        e.push("Port forwards are only supported on WAN.".into());
    }
    if !(p.source == "any" || is_v4_spec(&p.source)) {
        e.push("Source must be 'any' or an IPv4 address/network.".into());
    }
    if p.dest_port.is_empty() || !is_port_spec(&p.dest_port) {
        e.push("Destination port must be a port or range.".into());
    }
    if !is_ipv4(&p.target) {
        e.push("Redirect target must be an IPv4 address.".into());
    }
    if !is_port_spec(&p.target_port) {
        e.push("Redirect port must be a port or range.".into());
    }
    if let Some((c, d)) = port_range(&p.target_port) {
        if c != d && p.target_port != p.dest_port {
            e.push("Redirect port must be a single port, or the same range as the destination port.".into());
        }
    }
    e
}

/// Whole-config checks the generators rely on.
pub fn validate(c: &Config) -> Vec<String> {
    let mut e = vec![];
    let w = &c.interfaces.wan;
    let l = &c.interfaces.lan;
    if w.ifname.is_empty() || l.ifname.is_empty() {
        e.push("WAN and LAN interface names must be set.".into());
    }
    if w.ifname == l.ifname {
        e.push("WAN and LAN must be different interfaces.".into());
    }
    if w.ipv4 != "dhcp" && !is_cidr4(&w.ipv4) {
        e.push(format!("WAN IPv4 '{}' must be 'dhcp' or a.b.c.d/nn.", w.ipv4));
    }
    if !is_cidr4(&l.address) {
        e.push(format!("LAN address '{}' must be a.b.c.d/nn.", l.address));
    }
    for (i, r) in c.firewall.rules.iter().enumerate() {
        for m in validate_rule(r) {
            e.push(format!("Firewall rule {} ({}): {}", i + 1, r.description, m));
        }
    }
    for (i, p) in c.nat.port_forwards.iter().enumerate() {
        for m in validate_port_forward(p) {
            e.push(format!("Port forward {} ({}): {}", i + 1, p.description, m));
        }
    }
    if c.dhcp4.enabled {
        if !is_ipv4(&c.dhcp4.range_start) || !is_ipv4(&c.dhcp4.range_end) {
            e.push("DHCP range start and end must be IPv4 addresses.".into());
        }
        for s in &c.dhcp4.static_maps {
            if !is_mac(&s.mac) {
                e.push(format!("DHCP static mapping '{}': bad MAC '{}'.", s.hostname, s.mac));
            }
            if !is_ipv4(&s.ip) {
                e.push(format!("DHCP static mapping '{}': bad IP '{}'.", s.hostname, s.ip));
            }
        }
    }
    if c.dns.enabled && c.system.dns_servers.is_empty() {
        e.push("DNS forwarder is on but no upstream DNS servers are set (System > General).".into());
    }
    e
}
