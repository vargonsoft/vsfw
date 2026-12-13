//! Import a pfSense config.xml into an vsfw Config.
//!
//! The importer never fails silently: everything it can't carry over, or
//! deliberately drops, becomes a Note in the report shown to the user.

use crate::model::*;
use anyhow::{Result, bail};
use base64::Engine;
use roxmltree::{Document, Node};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Level {
    /// Imported, with something worth knowing.
    Info,
    /// Needs your attention: changed or only partly imported.
    Warn,
    /// Not imported.
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct Note {
    pub level: Level,
    pub area: String,
    pub msg: String,
}

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    pub wan_ifname: Option<String>,
    pub lan_ifname: Option<String>,
}

struct Notes(Vec<Note>);

impl Notes {
    fn add(&mut self, level: Level, area: &str, msg: impl Into<String>) {
        self.0.push(Note { level, area: area.into(), msg: msg.into() });
    }
    fn info(&mut self, area: &str, msg: impl Into<String>) {
        self.add(Level::Info, area, msg)
    }
    fn warn(&mut self, area: &str, msg: impl Into<String>) {
        self.add(Level::Warn, area, msg)
    }
    fn skip(&mut self, area: &str, msg: impl Into<String>) {
        self.add(Level::Skip, area, msg)
    }
}

// ---------- XML helpers ----------

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| c.is_element() && c.has_tag_name(name))
}

fn kids<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Vec<Node<'a, 'i>> {
    n.children().filter(|c| c.is_element() && c.has_tag_name(name)).collect()
}

fn path<'a, 'i>(n: Node<'a, 'i>, p: &str) -> Option<Node<'a, 'i>> {
    let mut cur = n;
    for part in p.split('/') {
        cur = child(cur, part)?;
    }
    Some(cur)
}

fn text(n: Node, p: &str) -> String {
    path(n, p).map(|x| node_text(x)).unwrap_or_default()
}

/// All text (including CDATA) directly inside an element, trimmed.
fn node_text(n: Node) -> String {
    n.children()
        .filter(|c| c.is_text())
        .filter_map(|c| c.text())
        .collect::<String>()
        .trim()
        .to_string()
}

fn has(n: Node, p: &str) -> bool {
    path(n, p).is_some()
}

fn texts(n: Node, name: &str) -> Vec<String> {
    kids(n, name).into_iter().map(node_text).filter(|s| !s.is_empty()).collect()
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// pfSense base64-encodes some fields (custom options, some passwords).
fn b64(s: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(s.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

/// Decode if the value is base64 of printable text; otherwise return it as-is.
/// A raw Namecheap key (hex) also parses as base64, but decodes to binary,
/// so this tells the two apart.
fn maybe_b64(s: &str) -> String {
    match b64(s) {
        Some(d) if !d.is_empty() && d.chars().all(|c| c.is_ascii_graphic()) => d,
        _ => s.to_string(),
    }
}

// ---------- import ----------

pub fn import(xml: &str, opts: &ImportOptions) -> Result<(Config, Vec<Note>)> {
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() },
    )?;
    let root = doc.root_element();
    if !root.has_tag_name("pfsense") {
        bail!("This isn't a pfSense configuration (the top element is <{}>).", root.tag_name().name());
    }
    let mut n = Notes(vec![]);
    let mut c = Config::default();

    n.info("General", format!("pfSense configuration version {}.", text(root, "version")));

    import_system(root, &mut c, &mut n);
    import_interfaces(root, &mut c, &mut n, opts);
    let assoc = import_filter(root, &mut c, &mut n);
    import_nat(root, &mut c, &mut n, &assoc);
    import_dhcp4(root, &mut c, &mut n);
    import_dhcp6(root, &mut c, &mut n);
    import_dns(root, &mut c, &mut n);
    import_ddns(root, &mut c, &mut n);
    import_packages(root, &mut c, &mut n);
    import_unsupported(root, &mut n);

    Ok((c, n.0))
}

fn import_system(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(sys) = child(root, "system") else { return };
    c.system.hostname = text(sys, "hostname");
    c.system.domain = text(sys, "domain");
    let tz = text(sys, "timezone");
    if !tz.is_empty() {
        c.system.timezone = tz;
    }
    for d in texts(sys, "dnsserver") {
        if d.to_ascii_lowercase().starts_with("fe80:") {
            n.skip(
                "System",
                format!("Upstream DNS server {d} is a link-local address with no interface; not imported."),
            );
        } else {
            c.system.dns_servers.push(d);
        }
    }
    c.management.ssh = has(sys, "ssh/enable");
    c.management.webui_port = text(sys, "webgui/port").parse().unwrap_or(443);

    for u in kids(sys, "user") {
        let name = text(u, "name");
        if has(u, "disabled") {
            n.skip("Users", format!("User '{name}' is disabled; not imported."));
            continue;
        }
        let hash = text(u, "bcrypt-hash");
        if hash.is_empty() {
            n.skip(
                "Users",
                format!("User '{name}' has no bcrypt password hash (older hash type); set a password with `vsfw passwd`."),
            );
            continue;
        }
        c.users.push(User { name: name.clone(), bcrypt_hash: hash, description: text(u, "descr") });
        n.info("Users", format!("User '{name}' imported; log in with the same password as on pfSense."));
    }
    if !kids(sys, "group").is_empty() {
        n.info("Users", "Groups and privileges aren't used: every user is a full administrator.");
    }
    if has(sys, "disablechecksumoffloading")
        || has(sys, "disablesegmentationoffloading")
        || has(sys, "disablelargereceiveoffloading")
    {
        n.skip("System", "FreeBSD NIC offload settings don't apply to Linux; not imported.");
    }
    if child(root, "cert").is_some() {
        n.skip("System", "Certificates aren't imported; the web UI makes its own self-signed certificate.");
    }
    if child(root, "sshdata").is_some() {
        n.warn("System", "SSH host keys aren't imported yet, so SSH clients will see a new host key.");
    }
    for t in kids(sys, "sysctl").into_iter().chain(path(root, "sysctl").map(|s| kids(s, "item")).unwrap_or_default()) {
        let name = text(t, "tunable");
        if !name.is_empty() {
            n.skip("System", format!("FreeBSD tunable '{name}' doesn't apply to Linux; not imported."));
        }
    }
}

fn import_interfaces(root: Node, c: &mut Config, n: &mut Notes, opts: &ImportOptions) {
    let Some(ifs) = child(root, "interfaces") else { return };
    for i in ifs.children().filter(|x| x.is_element()) {
        let tag = i.tag_name().name();
        if tag != "wan" && tag != "lan" {
            n.skip("Interfaces", format!("Interface '{}' ({}) isn't supported yet; only WAN and LAN are.", tag, text(i, "descr")));
        }
    }

    if let Some(w) = child(ifs, "wan") {
        let pf_if = text(w, "if");
        let wan = &mut c.interfaces.wan;
        wan.description = or(text(w, "descr"), "WAN");
        wan.ifname = match &opts.wan_ifname {
            Some(x) => x.clone(),
            None => {
                n.warn("Interfaces", format!("WAN was '{pf_if}' on pfSense. Linux names it differently; pick the WAN interface before applying."));
                pf_if.clone()
            }
        };
        let ip = text(w, "ipaddr");
        match ip.as_str() {
            "dhcp" => wan.ipv4 = "dhcp".into(),
            "" => {}
            x if is_ipv4(x) => {
                wan.ipv4 = format!("{}/{}", x, text(w, "subnet"));
                let gwname = text(w, "gateway");
                wan.gateway4 = gateway_addr(root, &gwname).unwrap_or_default();
            }
            other => n.skip("Interfaces", format!("WAN type '{other}' (e.g. PPPoE) isn't supported yet.")),
        }
        wan.dhcp_hostname = text(w, "dhcphostname");
        wan.dhcp_reject_from = split_list(&text(w, "dhcprejectfrom"));
        if !wan.dhcp_reject_from.is_empty() {
            n.info("Interfaces", format!("WAN ignores DHCP offers from {}.", wan.dhcp_reject_from.join(", ")));
        }
        let mods = text(w, "adv_dhcp_option_modifiers");
        if !mods.is_empty() {
            n.skip(
                "Interfaces",
                format!("Advanced DHCP client tweak '{mods}' is for FreeBSD's dhclient; systemd-networkd doesn't need it."),
            );
        }
        match text(w, "ipaddrv6").as_str() {
            "dhcp6" => {
                wan.ipv6 = "dhcp6".into();
                let len = text(w, "dhcp6-ia-pd-len");
                wan.pd_length = match len.as_str() {
                    "none" => 0,
                    s => 64u8.saturating_sub(s.parse().unwrap_or(0)),
                };
                if has(w, "dhcp6prefixonly") {
                    wan.ipv6_prefix_only = true;
                    n.info("Interfaces", "WAN requests only a delegated prefix, no WAN address.");
                }
            }
            "" | "none" => wan.ipv6 = "none".into(),
            other => {
                wan.ipv6 = "none".into();
                n.skip("Interfaces", format!("WAN IPv6 type '{other}' isn't supported yet; IPv6 on WAN is off."));
            }
        }
        wan.block_private = has(w, "blockpriv");
        wan.block_bogons = has(w, "blockbogons");
        wan.mtu = text(w, "mtu").parse().unwrap_or(0);
        if !text(w, "spoofmac").is_empty() {
            n.skip("Interfaces", "WAN MAC address spoofing isn't imported.");
        }
    }

    if let Some(l) = child(ifs, "lan") {
        let pf_if = text(l, "if");
        let lan = &mut c.interfaces.lan;
        lan.description = or(text(l, "descr"), "LAN");
        lan.ifname = match &opts.lan_ifname {
            Some(x) => x.clone(),
            None => {
                n.warn("Interfaces", format!("LAN was '{pf_if}' on pfSense. Pick the LAN interface before applying."));
                pf_if.clone()
            }
        };
        let ip = text(l, "ipaddr");
        if is_ipv4(&ip) {
            lan.address = format!("{}/{}", ip, text(l, "subnet"));
        } else {
            n.warn("Interfaces", format!("LAN IPv4 type '{ip}' isn't supported; set a static LAN address."));
        }
        match text(l, "ipaddrv6").as_str() {
            "track6" => {
                lan.ipv6_track_wan = true;
                lan.ipv6_prefix_id = text(l, "track6-prefix-id").parse().unwrap_or(0);
            }
            "" | "none" => lan.ipv6_track_wan = false,
            other => {
                lan.ipv6_track_wan = false;
                n.skip("Interfaces", format!("LAN IPv6 type '{other}' isn't supported yet."));
            }
        }
    }
}

fn gateway_addr(root: Node, name: &str) -> Option<String> {
    let gws = child(root, "gateways")?;
    kids(gws, "gateway_item")
        .into_iter()
        .find(|g| text(*g, "name") == name)
        .map(|g| text(g, "gateway"))
        .filter(|g| is_ipv4(g))
}

/// Convert a pfSense <source>/<destination> into (address spec, port).
fn conv_endpoint(e: Option<Node>) -> Result<(String, String), String> {
    let Some(e) = e else { return Ok(("any".into(), String::new())) };
    if has(e, "not") {
        return Err("uses a negated ('not') address".into());
    }
    let port = text(e, "port").replace(':', "-");
    if !port.is_empty() && !is_port_spec(&port) {
        return Err(format!("uses port alias '{port}'"));
    }
    if has(e, "any") {
        return Ok(("any".into(), port));
    }
    let net = text(e, "network");
    if !net.is_empty() {
        let spec = match net.as_str() {
            "lan" => "lan-net",
            "wan" => "wan-net",
            "lanip" => "lan-address",
            "wanip" => "wan-address",
            "(self)" => "self",
            other => return Err(format!("uses network '{other}', which isn't supported")),
        };
        return Ok((spec.into(), port));
    }
    let addr = text(e, "address");
    if is_ip_or_net(&addr) {
        return Ok((addr, port));
    }
    if !addr.is_empty() {
        return Err(format!("uses alias '{addr}'"));
    }
    Ok(("any".into(), port))
}

/// Returns the ids of filter rules that belong to port forwards.
fn import_filter(root: Node, c: &mut Config, n: &mut Notes) -> HashSet<String> {
    let mut assoc = HashSet::new();
    let Some(f) = child(root, "filter") else { return assoc };
    for r in kids(f, "rule") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let aid = text(r, "associated-rule-id");
        if !aid.is_empty() {
            assoc.insert(aid);
            continue; // recreated from the port forward's "filter_rule" flag
        }
        if has(r, "floating") {
            n.skip("Firewall", format!("Floating rule {label} isn't supported yet."));
            continue;
        }
        let iface = text(r, "interface");
        if iface != "wan" && iface != "lan" {
            n.skip("Firewall", format!("Rule {label} is on interface '{iface}', which isn't imported."));
            continue;
        }
        let action = text(r, "type");
        if !["pass", "block", "reject"].contains(&action.as_str()) {
            n.skip("Firewall", format!("Rule {label} has action '{action}', which isn't supported."));
            continue;
        }
        let family = match text(r, "ipprotocol").as_str() {
            "" | "inet" => "inet",
            "inet6" => "inet6",
            "inet46" => "inet46",
            other => {
                n.skip("Firewall", format!("Rule {label} has address family '{other}'."));
                continue;
            }
        };
        let proto_raw = text(r, "protocol");
        let proto = match proto_raw.as_str() {
            "" => "any",
            p @ ("tcp" | "udp" | "tcp/udp" | "icmp") => p,
            "ipv6-icmp" => "icmp",
            other => {
                n.skip("Firewall", format!("Rule {label} uses protocol '{other}', which isn't supported yet."));
                continue;
            }
        };
        if proto == "icmp" && !text(r, "icmptype").is_empty() {
            n.warn("Firewall", format!("Rule {label}: ICMP type filter dropped; it now matches all ICMP."));
        }
        let src = conv_endpoint(child(r, "source"));
        let dst = conv_endpoint(child(r, "destination"));
        let ((s, sp), (d, dp)) = match (src, dst) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                n.skip("Firewall", format!("Rule {label} {e}; not imported."));
                continue;
            }
        };
        for (k, what) in [("gateway", "policy routing gateway"), ("sched", "schedule"), ("tag", "tag"), ("statetype", "state type")] {
            let v = text(r, k);
            if !v.is_empty() && !(k == "statetype" && v == "keep state") {
                n.warn("Firewall", format!("Rule {label}: {what} '{v}' ignored."));
            }
        }
        c.firewall.rules.push(Rule {
            enabled: !has(r, "disabled"),
            action,
            interface: iface,
            family: family.into(),
            protocol: proto.into(),
            source: s,
            source_port: sp,
            destination: d,
            destination_port: dp,
            log: has(r, "log"),
            description: descr,
        });
    }
    n.info("Firewall", format!("{} firewall rules imported.", c.firewall.rules.len()));
    assoc
}

fn import_nat(root: Node, c: &mut Config, n: &mut Notes, assoc: &HashSet<String>) {
    let Some(nat) = child(root, "nat") else { return };
    match text(nat, "outbound/mode").as_str() {
        "" | "automatic" => c.nat.outbound = "automatic".into(),
        "disabled" => c.nat.outbound = "disabled".into(),
        m => {
            c.nat.outbound = "automatic".into();
            let count = path(nat, "outbound").map(|o| kids(o, "rule").len()).unwrap_or(0);
            n.warn("NAT", format!("Outbound NAT mode '{m}' became automatic; {count} manual outbound rules weren't imported."));
        }
    }
    for r in kids(nat, "rule") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let iface = text(r, "interface");
        if iface != "wan" {
            n.skip("NAT", format!("Port forward {label} on '{iface}' isn't supported; only WAN."));
            continue;
        }
        let proto = text(r, "protocol");
        if !["tcp", "udp", "tcp/udp"].contains(&proto.as_str()) {
            n.skip("NAT", format!("Port forward {label} uses protocol '{proto}', which isn't supported."));
            continue;
        }
        let dst = child(r, "destination");
        let dnet = dst.map(|d| text(d, "network")).unwrap_or_default();
        if dnet != "wanip" && !dst.map(|d| has(d, "any")).unwrap_or(false) {
            n.warn("NAT", format!("Port forward {label}: destination '{dnet}' treated as the WAN address."));
        }
        let dest_port = dst.map(|d| text(d, "port").replace(':', "-")).unwrap_or_default();
        let src = match conv_endpoint(child(r, "source")) {
            Ok((s, _)) if s == "any" || is_v4_spec(&s) => s,
            Ok((s, _)) => {
                n.skip("NAT", format!("Port forward {label}: source '{s}' isn't supported."));
                continue;
            }
            Err(e) => {
                n.skip("NAT", format!("Port forward {label} {e}; not imported."));
                continue;
            }
        };
        let target = text(r, "target");
        let local = text(r, "local-port");
        let target_port = match (port_range(&dest_port), local.parse::<u16>()) {
            (Some((a, b)), Ok(lp)) if a != b => format!("{}-{}", lp, lp + (b - a)),
            (_, Ok(lp)) => lp.to_string(),
            _ => dest_port.clone(),
        };
        let aid = text(r, "associated-rule-id");
        let filter_rule = aid == "pass" || assoc.contains(&aid);
        if has(r, "natreflection") && text(r, "natreflection") != "disable" {
            n.warn("NAT", format!("Port forward {label}: NAT reflection isn't supported yet."));
        }
        c.nat.port_forwards.push(PortForward {
            enabled: !has(r, "disabled"),
            interface: "wan".into(),
            protocol: proto,
            source: src,
            dest_port,
            target,
            target_port,
            description: descr,
            filter_rule,
        });
    }
    let on = c.nat.port_forwards.iter().filter(|p| p.enabled).count();
    n.info("NAT", format!("{} port forwards imported ({} enabled).", c.nat.port_forwards.len(), on));
}

fn import_dhcp4(root: Node, c: &mut Config, n: &mut Notes) {
    if let Some(all) = child(root, "dhcpd") {
        for i in all.children().filter(|x| x.is_element()) {
            let t = i.tag_name().name();
            if t != "lan" && t != "dhcpddata" {
                n.skip("DHCP", format!("DHCP server on '{t}' isn't imported; only LAN."));
            }
        }
    }
    let Some(d) = path(root, "dhcpd/lan") else {
        c.dhcp4.enabled = false;
        return;
    };
    let h = &mut c.dhcp4;
    h.enabled = has(d, "enable");
    h.range_start = text(d, "range/from");
    h.range_end = text(d, "range/to");
    h.lease_secs = text(d, "defaultleasetime").parse().unwrap_or(7200);
    h.domain = text(d, "domain");
    h.domain_search = split_list(&text(d, "domainsearchlist"));
    h.dns_servers = texts(d, "dnsserver");
    h.pxe_server = text(d, "nextserver");
    h.pxe_bios = text(d, "filename");
    h.pxe_uefi32 = text(d, "filename32");
    h.pxe_uefi64 = text(d, "filename64");
    h.pxe_arm64 = text(d, "filename64arm");
    if !h.pxe_server.is_empty() {
        n.info("DHCP", format!("Network boot (PXE) settings imported: server {}.", h.pxe_server));
    }
    if !text(d, "gateway").is_empty() {
        n.warn("DHCP", "A custom DHCP gateway isn't supported; clients get the LAN address as gateway.");
    }
    if !text(d, "filename32arm").is_empty() || has(d, "uefihttpboot") && !text(d, "uefihttpboot").is_empty() {
        n.skip("DHCP", "32-bit ARM and UEFI HTTP boot files aren't imported.");
    }
    for (k, what) in [("failover_peerip", "DHCP failover"), ("mac_allow", "MAC allow list"), ("mac_deny", "MAC deny list"), ("ddnsdomain", "DHCP dynamic DNS updates"), ("ldap", "LDAP option"), ("tftp", "TFTP server option")] {
        if !text(d, k).is_empty() {
            n.skip("DHCP", format!("{what} isn't supported; not imported."));
        }
    }
    if path(d, "numberoptions").map(|x| !kids(x, "item").is_empty()).unwrap_or(false) {
        n.skip("DHCP", "Custom numbered DHCP options aren't imported yet.");
    }
    for s in kids(d, "staticmap") {
        h.static_maps.push(StaticMap4 {
            mac: text(s, "mac").to_ascii_lowercase(),
            ip: text(s, "ipaddr"),
            hostname: text(s, "hostname"),
            description: text(s, "descr"),
            dns_servers: texts(s, "dnsserver"),
            lease_secs: text(s, "defaultleasetime").parse().unwrap_or(0),
        });
    }
    let custom = h.static_maps.iter().filter(|s| !s.dns_servers.is_empty() || s.lease_secs > 0).count();
    n.info("DHCP", format!("{} static mappings imported ({} with their own DNS servers or lease time).", h.static_maps.len(), custom));
    let no_ip = h.static_maps.iter().filter(|s| s.ip.is_empty()).count();
    if no_ip > 0 {
        n.warn("DHCP", format!("{no_ip} static mappings have no fixed IP; they'll get a pool address."));
    }
}

fn import_dhcp6(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(d) = path(root, "dhcpdv6/lan") else {
        c.dhcp6.enabled = false;
        return;
    };
    let h = &mut c.dhcp6;
    h.enabled = has(d, "enable");
    h.ra_mode = match text(d, "ramode").as_str() {
        "assist" => "assisted",
        "managed" => "managed",
        "stateless" => "stateless",
        "unmanaged" | "" => "slaac",
        "disabled" => "disabled",
        other => {
            n.warn("DHCPv6", format!("Router advertisement mode '{other}' became 'slaac'."));
            "slaac"
        }
    }
    .into();
    h.range_start = text(d, "range/from");
    h.range_end = text(d, "range/to");
    h.lease_secs = text(d, "defaultleasetime").parse().unwrap_or(7200);
    h.dns_servers = texts(d, "dnsserver");
    for s in kids(d, "staticmap") {
        h.static_maps.push(StaticMap6 {
            duid: text(s, "duid").to_ascii_lowercase(),
            ip: text(s, "ipaddrv6"),
            hostname: text(s, "hostname"),
            description: text(s, "descr"),
        });
    }
    if !text(d, "prefixrange/from").is_empty() {
        n.skip("DHCPv6", "Prefix delegation to downstream routers isn't supported yet.");
    }
    n.info(
        "DHCPv6",
        format!("DHCPv6 {}, router advertisements '{}', {} static mappings imported.",
            if h.enabled { "on" } else { "off" }, h.ra_mode, h.static_maps.len()),
    );
}

fn import_dns(root: Node, c: &mut Config, n: &mut Notes) {
    let unbound_on = path(root, "unbound").map(|u| has(u, "enable")).unwrap_or(false);
    let Some(d) = child(root, "dnsmasq") else {
        if unbound_on {
            n.warn("DNS", "pfSense used the DNS Resolver (Unbound), which isn't supported; the DNS forwarder (dnsmasq) is used instead.");
        }
        c.dns.enabled = unbound_on;
        return;
    };
    let dns = &mut c.dns;
    dns.enabled = has(d, "enable") || unbound_on;
    if unbound_on {
        n.warn("DNS", "pfSense used the DNS Resolver (Unbound), which isn't supported; the DNS forwarder (dnsmasq) is used instead.");
    } else if !dns.enabled {
        n.info("DNS", "DNS forwarder is off.");
    }
    dns.bogus_priv = has(d, "no_private_reverse");
    dns.register_dhcp = has(d, "regdhcp") || has(d, "regdhcpstatic");
    dns.rebind_protection = !has(root, "system/webgui/nodnsrebindcheck");

    for h in kids(d, "hosts") {
        let ip = text(h, "ip");
        let domain = text(h, "domain");
        dns.host_overrides.push(HostOverride {
            host: text(h, "host"),
            domain: domain.clone(),
            ip: ip.clone(),
            description: text(h, "descr"),
        });
        if let Some(al) = child(h, "aliases") {
            for a in kids(al, "item") {
                dns.host_overrides.push(HostOverride {
                    host: text(a, "host"),
                    domain: or(text(a, "domain"), &domain),
                    ip: ip.clone(),
                    description: text(a, "description"),
                });
            }
        }
    }
    for o in kids(d, "domainoverrides") {
        let dom = text(o, "domain");
        let ip = text(o, "ip");
        dns.custom_options.push(format!("server=/{dom}/{ip}"));
        n.info("DNS", format!("Domain override {dom} → {ip} kept as a custom option."));
    }

    let custom = b64(&text(d, "custom_options")).unwrap_or_default();
    let local_self = format!("local=/{}/", c.system.domain);
    for line in custom.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("rebind-domain-ok=") {
            for dom in rest.split('/').filter(|s| !s.is_empty()) {
                dns.rebind_ok_domains.push(dom.to_string());
            }
        } else if line == local_self {
            // always generated
        } else {
            dns.custom_options.push(line.to_string());
            n.info("DNS", format!("Custom dnsmasq option kept: {line}"));
        }
    }
    if !dns.rebind_ok_domains.is_empty() {
        n.info("DNS", format!("Rebind protection exceptions: {}.", dns.rebind_ok_domains.join(", ")));
    }
    let port = text(d, "port");
    if !port.is_empty() && port != "53" {
        n.warn("DNS", format!("DNS port {port} ignored; the forwarder listens on 53."));
    }
    n.info("DNS", format!("{} host overrides imported. The forwarder listens on LAN and localhost.", dns.host_overrides.len()));
}

fn import_ddns(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(d) = child(root, "dyndnses") else { return };
    for e in kids(d, "dyndns") {
        let provider = text(e, "type");
        let host = text(e, "host");
        let domain = text(e, "domainname");
        if provider != "namecheap" {
            n.warn("Dynamic DNS", format!("{host}.{domain} uses '{provider}', which isn't supported yet; imported but disabled."));
        }
        let iface = text(e, "interface");
        if iface != "wan" && !iface.is_empty() {
            n.warn("Dynamic DNS", format!("{host}.{domain} used interface '{iface}'; it now uses WAN."));
        }
        c.ddns.push(Ddns {
            enabled: has(e, "enable") && provider == "namecheap",
            provider,
            host,
            domain,
            password: maybe_b64(&text(e, "password")),
            ip_source: "interface".into(),
            description: text(e, "descr"),
        });
    }
    if !c.ddns.is_empty() {
        n.info("Dynamic DNS", format!("{} dynamic DNS entries imported (passwords included).", c.ddns.len()));
    }
}

fn import_packages(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(p) = child(root, "installedpackages") else { return };
    let installed: Vec<String> = kids(p, "package").into_iter().map(|x| text(x, "name")).collect();
    for name in &installed {
        match name.to_ascii_lowercase().as_str() {
            "cron" | "shellcmd" => {}
            "bandwidthd" => n.skip("Packages", "bandwidthd isn't ported (the project is dead). vnStat or ntopng can replace it."),
            "iperf" => n.skip("Packages", "iperf: install the iperf3 package if you need it."),
            "pfblockerng" | "pfblockerng-devel" => n.skip("Packages", "pfBlockerNG isn't supported."),
            other => n.skip("Packages", format!("Package '{other}' isn't supported.")),
        }
    }
    if child(p, "pfblockerng").is_some() && !installed.iter().any(|x| x.to_ascii_lowercase().starts_with("pfblockerng")) {
        n.skip("Packages", "Leftover pfBlockerNG settings found, but the package isn't installed; ignored.");
    }
    if let Some(s) = child(p, "shellcmdsettings") {
        for cmd in kids(s, "config") {
            n.warn("Packages", format!("Custom startup command not imported: `{}`", text(cmd, "cmd")));
        }
    }
    if let Some(u) = path(p, "miniupnpd/config") {
        let on = |k: &str| text(u, k) == "on";
        c.upnp.enabled = on("enable");
        c.upnp.upnp = on("enable_upnp");
        c.upnp.natpmp = on("enable_natpmp");
        c.upnp.secure_mode = true;
        if c.upnp.enabled {
            n.info("UPnP", "UPnP & NAT-PMP imported: on, WAN outside, LAN inside, clients may only map ports to themselves.");
        }
        if (1..=8).any(|i| !text(u, &format!("permuser{i}")).is_empty()) {
            n.warn("UPnP", "Custom UPnP permission rules weren't imported.");
        }
    }

    // Cron: pfSense ships a standard set; anything else was added by hand.
    let standard = [
        "newsyslog", "rc.periodic", "adjkerntz", "rc.update_bogons.sh", "rc.dyndns.update",
        "expiretable", "rc.update_urltables", "rc.update_pkg_metadata",
    ];
    if let Some(cron) = child(root, "cron") {
        for item in kids(cron, "item") {
            let cmd = text(item, "command");
            if standard.iter().any(|s| cmd.contains(s)) {
                continue;
            }
            let when = ["minute", "hour", "mday", "month", "wday"]
                .iter()
                .map(|k| text(item, k))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if cmd.contains("acbupload") {
                n.skip("Cron", "Netgate AutoConfigBackup upload is pfSense-only; dropped.");
            } else if cmd.contains("qemu-guest-agent") {
                n.skip("Cron", "qemu-guest-agent start job dropped: on Debian it runs as a normal service.");
            } else {
                n.warn("Cron", format!("Custom scheduled job not imported: `{cmd}` ({when})."));
            }
        }
    }
}

fn import_unsupported(root: Node, n: &mut Notes) {
    let count = |p: &str, item: &str| path(root, p).map(|x| kids(x, item).len()).unwrap_or(0);
    let checks = [
        ("staticroutes", "route", "static routes"),
        ("vlans", "vlan", "VLANs"),
        ("virtualip", "vip", "virtual IPs"),
        ("aliases", "alias", "aliases"),
        ("openvpn", "openvpn-server", "OpenVPN servers"),
        ("openvpn", "openvpn-client", "OpenVPN clients"),
        ("ipsec", "phase1", "IPsec tunnels"),
        ("shaper", "queue", "traffic shaper queues"),
        ("captiveportal", "zone", "captive portal zones"),
        ("ppps", "ppp", "PPP links"),
    ];
    for (p, item, what) in checks {
        let k = count(p, item);
        if k > 0 {
            n.skip("Not supported", format!("{k} {what} found; not imported."));
        }
    }
    if path(root, "snmpd").map(|s| has(s, "enable")).unwrap_or(false) {
        n.skip("Not supported", "SNMP is on in pfSense but isn't supported.");
    }
}

fn or(s: String, d: &str) -> String {
    if s.is_empty() { d.to_string() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/pfsense-sample.xml");

    fn run() -> (Config, Vec<Note>) {
        import(SAMPLE, &ImportOptions { wan_ifname: Some("ens18".into()), lan_ifname: Some("ens19".into()) }).unwrap()
    }

    #[test]
    fn interfaces() {
        let (c, _) = run();
        assert_eq!(c.interfaces.wan.ifname, "ens18");
        assert_eq!(c.interfaces.wan.ipv4, "dhcp");
        assert_eq!(c.interfaces.wan.dhcp_reject_from, vec!["10.0.0.1"]);
        assert_eq!(c.interfaces.wan.pd_length, 64);
        assert!(c.interfaces.wan.block_private && c.interfaces.wan.block_bogons);
        assert_eq!(c.interfaces.lan.address, "10.20.30.1/24");
        assert!(c.interfaces.lan.ipv6_track_wan);
    }

    #[test]
    fn rules_and_forwards() {
        let (c, _) = run();
        // The two associated port-forward rules are folded into the forwards.
        assert_eq!(c.firewall.rules.len(), 2);
        assert_eq!(c.firewall.rules[0].source, "lan-net");
        assert_eq!(c.firewall.rules[1].family, "inet6");
        assert_eq!(c.nat.port_forwards.len(), 2);
        let web = &c.nat.port_forwards[0];
        assert!(web.enabled && web.filter_rule);
        assert_eq!((web.dest_port.as_str(), web.target.as_str(), web.target_port.as_str()), ("443", "10.20.30.40", "443"));
        assert!(!c.nat.port_forwards[1].enabled);
    }

    #[test]
    fn dhcp_and_dns() {
        let (c, _) = run();
        assert_eq!(c.dhcp4.static_maps.len(), 2);
        assert_eq!(c.dhcp4.static_maps[1].dns_servers, vec!["1.1.1.1"]);
        assert_eq!(c.dhcp4.pxe_uefi64, "boot.efi");
        assert_eq!(c.dhcp6.ra_mode, "assisted");
        assert_eq!(c.dhcp6.static_maps[0].ip, "::53");
        assert_eq!(c.dns.rebind_ok_domains, vec!["plex.direct"]);
        assert!(c.dns.custom_options.is_empty(), "{:?}", c.dns.custom_options);
        assert_eq!(c.system.dns_servers, vec!["9.9.9.9"]);
    }

    #[test]
    fn ddns_password_decoding() {
        let (c, _) = run();
        assert_eq!(c.ddns[0].password, "0123456789abcdef0123456789abcdef");
        assert_eq!(c.ddns[1].password, "plain-secret");
        assert!(c.ddns[0].enabled);
    }

    #[test]
    fn notes_flag_custom_jobs() {
        let (_, notes) = run();
        assert!(notes.iter().any(|n| n.msg.contains("/sbin/reboot")));
        assert!(notes.iter().any(|n| n.msg.contains("bandwidthd")));
    }

    #[test]
    fn rejects_non_pfsense() {
        assert!(import("<opnsense/>", &ImportOptions::default()).is_err());
    }

    #[test]
    fn round_trips_through_toml() {
        let (c, _) = run();
        let t = c.to_toml().unwrap();
        let back: Config = toml::from_str(&t).unwrap();
        assert_eq!(c, back);
    }
}
