//! Import a pfSense config.xml into an vsfw Config.
//!
//! The importer never fails silently: everything it can't carry over, or
//! deliberately drops, becomes a Note in the report shown to the user.

use crate::model::*;
use anyhow::{Result, bail};
use base64::Engine;
use roxmltree::{Document, Node};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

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
    /// pfSense network card → Linux device, e.g. ("vtnet0", "ens19").
    /// VLANs follow their parent card.
    pub nic_map: Vec<(String, String)>,
}

impl ImportOptions {
    fn device(&self, pf: &str) -> Option<&str> {
        self.nic_map.iter().find(|(a, _)| a == pf).map(|(_, b)| b.as_str())
    }
}

/// A network card the pfSense config uses, so the user can say which Linux
/// device takes its place.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PfNic {
    pub name: String,
    /// Interfaces on it, e.g. "WAN", "GUEST (VLAN 10)".
    pub used_by: Vec<String>,
    /// Their pfSense ids, e.g. "wan", "opt1".
    pub ids: Vec<String>,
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

/// pfSense Status > System Logs > Settings > Remote Logging.
fn import_remote_syslog(sl: Node, c: &mut Config, n: &mut Notes) {
    let servers: Vec<String> = ["remoteserver", "remoteserver2", "remoteserver3"].iter().map(|k| text(sl, k)).filter(|s| !s.is_empty()).collect();
    if servers.is_empty() {
        return;
    }
    let has_sip = c.iface(&text(sl, "sourceip")).is_some();
    let r = &mut c.logging.remote;
    r.servers = servers;
    r.format = if text(sl, "format") == "rfc5424" { "rfc5424" } else { "rfc3164" }.into();
    r.protocol = "udp".into();
    let mut src: Vec<&str> = vec![];
    if has(sl, "logall") {
        src.push("system");
    } else {
        // pfSense's categories and the closest vsfw logs.
        for (k, id) in [("filter", "firewall"), ("dhcp", "dhcp"), ("resolver", "dhcp"), ("auth", "auth"), ("portalauth", "auth"), ("dpinger", "network"), ("routing", "network"), ("ppp", "network"), ("system", "services")] {
            if has(sl, k) && !src.contains(&id) {
                src.push(id);
            }
        }
        for (k, what) in [("vpn", "VPN"), ("hostapd", "wireless"), ("ntpd", "NTP")] {
            if has(sl, k) {
                n.skip("Logging", format!("Remote syslog: {what} events have no log of their own here; choose System to send every entry."));
            }
        }
        if has(sl, "system") {
            n.info("Logging", "Remote syslog: pfSense's System events are sent as the Services log (starts, stops and failures of the firewall's services).");
        }
    }
    r.sources = src.iter().map(|s| s.to_string()).collect();
    r.enabled = has(sl, "enable") && !r.sources.is_empty();
    if has(sl, "enable") && r.sources.is_empty() {
        n.warn("Logging", "Remote syslog is enabled in pfSense with no log chosen; imported disabled.");
    }
    let sip = text(sl, "sourceip");
    if !sip.is_empty() {
        if has_sip {
            r.source = sip;
        } else {
            n.skip("Logging", format!("Remote syslog: the source address '{sip}' is not an interface here; the address of the interface toward the server is used."));
        }
    }
    let bad = crate::model::validate_remote_syslog(r);
    if !bad.is_empty() {
        n.warn("Logging", format!("Remote syslog imported disabled: {}", bad.join(" ")));
        r.enabled = false;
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
        bail!("This is not a pfSense configuration (the top element is <{}>).", root.tag_name().name());
    }
    let mut n = Notes(vec![]);
    let mut c = Config::default();
    // Start empty: everything below comes from the pfSense config.
    c.interfaces.clear();
    c.rules.clear();
    c.dhcp4.clear();
    c.dhcp6.clear();
    c.dns.enabled = false;

    n.info("General", format!("pfSense configuration version {}.", text(root, "version")));

    import_system(root, &mut c, &mut n);
    import_interfaces(root, &mut c, &mut n, opts);
    import_link_local_dns(root, &mut c, &mut n);
    // After the interfaces: the source address names one.
    if let Some(sl) = root.children().find(|x| x.has_tag_name("syslog")) {
        import_remote_syslog(sl, &mut c, &mut n);
    }
    import_aliases(root, &mut c, &mut n);
    import_gateways(root, &mut c, &mut n);
    import_ntp(root, &mut c, &mut n);
    let assoc = import_filter(root, &mut c, &mut n);
    import_nat(root, &mut c, &mut n, &assoc);
    import_dhcp4(root, &mut c, &mut n);
    import_dhcp6(root, &mut c, &mut n);
    import_dns(root, &mut c, &mut n);
    import_ddns(root, &mut c, &mut n);
    import_rfc2136(root, &mut c, &mut n);
    let shaped = |tag: &str| child(root, tag).is_some_and(|x| x.children().any(|k| k.is_element()));
    if shaped("shaper") || shaped("dnshaper") {
        n.info("Traffic shaper", "pfSense's traffic shaper and limiters are not imported; vsfw uses CAKE on the WAN (Firewall > Traffic Shaper), set by the line's speeds.");
    }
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
    // Link-local servers are added after the interfaces (import_link_local_dns).
    c.system.dns_servers.extend(texts(sys, "dnsserver").into_iter().filter(|d| !crate::model::is_link_local6(d)));
    if let Some(sl) = root.children().find(|n| n.has_tag_name("syslog")) {
        c.logging.default_deny = !has(sl, "nologdefaultblock");
        c.logging.protect = !(has(sl, "nologbogons") && has(sl, "nologprivatenets"));
    }
    // pfSense: "Allow DNS server list to be overridden by DHCP/PPP on WAN".
    c.system.isp_dns = has(sys, "dnsallowoverride");
    c.management.ssh = has(sys, "ssh/enable");
    c.management.webui_port = text(sys, "webgui/port").parse().unwrap_or(443);
    match text(sys, "webgui/session_timeout").parse::<u32>() {
        // pfSense: 0 means sessions never end; the longest here is a day.
        Ok(0) => {
            c.management.session_minutes = 1440;
            n.info("System", "Web interface sessions that never end are not supported; the session timeout is set to 1440 minutes.");
        }
        Ok(m) => c.management.session_minutes = m.clamp(5, 1440),
        Err(_) => {}
    }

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
        let mut ssh_keys = vec![];
        let keys = text(u, "authorizedkeys");
        if !keys.is_empty() {
            use base64::Engine;
            let raw = base64::engine::general_purpose::STANDARD.decode(keys.split_whitespace().collect::<String>()).unwrap_or_default();
            for line in String::from_utf8_lossy(&raw).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                match crate::model::check_ssh_key(line) {
                    Ok(()) => ssh_keys.push(line.to_string()),
                    Err(m) => n.skip("Users", format!("User '{name}': an SSH key was not imported: {m}.")),
                }
            }
        }
        if !ssh_keys.is_empty() {
            n.info("Users", format!("User '{name}': {} SSH key(s) imported; they log in as root over SSH.", ssh_keys.len()));
        }
        c.users.push(User { name: name.clone(), bcrypt_hash: hash, description: text(u, "descr"), ssh_keys, ..Default::default() });
        n.info("Users", format!("User '{name}' imported; log in with the same password as on pfSense."));
    }
    if !kids(sys, "group").is_empty() {
        n.info("Users", "Groups and privileges are not imported. All users have full administrative access.");
    }
    if has(sys, "disablechecksumoffloading")
        || has(sys, "disablesegmentationoffloading")
        || has(sys, "disablelargereceiveoffloading")
    {
        n.skip("System", "FreeBSD NIC offload settings do not apply to Linux; not imported.");
    }
    if child(root, "cert").is_some() {
        n.skip("System", "Certificates are not imported. The web interface uses a self-signed certificate; upload one or request one by ACME in System > Certificate.");
    }
    if child(root, "sshdata").is_some() {
        n.warn("System", "SSH host keys are not imported. SSH clients will report a changed host key.");
    }
    for t in kids(sys, "sysctl").into_iter().chain(path(root, "sysctl").map(|s| kids(s, "item")).unwrap_or_default()) {
        let name = text(t, "tunable");
        if !name.is_empty() {
            n.skip("System", format!("FreeBSD tunable '{name}' does not apply to Linux; not imported."));
        }
    }
}

/// Kinds of pfSense interfaces that aren't a network card or VLAN.
const VIRTUAL_PREFIXES: [&str; 13] =
    ["ppp", "pppoe", "pptp", "l2tp", "ovpn", "ipsec", "gif", "gre", "lagg", "bridge", "wg", "tun", "enc"];

fn is_virtual(pf_if: &str) -> bool {
    VIRTUAL_PREFIXES.iter().any(|p| pf_if.starts_with(p))
}

/// (parent card, tag) if this pfSense interface name is a VLAN.
fn vlan_of(root: Node, pf_if: &str) -> Option<(String, u16)> {
    if let Some(v) = path(root, "vlans").and_then(|vs| kids(vs, "vlan").into_iter().find(|v| text(*v, "vlanif") == pf_if)) {
        return Some((text(v, "if"), text(v, "tag").parse().ok()?));
    }
    let (parent, tag) = pf_if.rsplit_once('.')?;
    Some((parent.to_string(), tag.parse().ok()?))
}

/// The network cards a pfSense config uses, with the interfaces on each.
pub fn nics(xml: &str) -> Result<Vec<PfNic>> {
    let doc = Document::parse_with_options(xml, roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() })?;
    let root = doc.root_element();
    if !root.has_tag_name("pfsense") {
        bail!("This is not a pfSense configuration.");
    }
    let mut out: Vec<PfNic> = vec![];
    let Some(ifs) = child(root, "interfaces") else { return Ok(out) };
    for i in ifs.children().filter(|x| x.is_element()) {
        let pf_if = text(i, "if");
        if pf_if.is_empty() || is_virtual(&pf_if) {
            continue;
        }
        let id = i.tag_name().name();
        let mut label = or(text(i, "descr"), &id.to_uppercase());
        let card = match vlan_of(root, &pf_if) {
            Some((parent, tag)) => {
                label = format!("{label} (VLAN {tag})");
                parent
            }
            None => pf_if,
        };
        match out.iter_mut().find(|x| x.name == card) {
            Some(x) => {
                x.used_by.push(label);
                x.ids.push(id.to_string());
            }
            None => out.push(PfNic { name: card, used_by: vec![label], ids: vec![id.to_string()] }),
        }
    }
    Ok(out)
}

fn import_interfaces(root: Node, c: &mut Config, n: &mut Notes, opts: &ImportOptions) {
    let Some(ifs) = child(root, "interfaces") else { return };
    let mut unmapped: Vec<String> = vec![];
    for x in ifs.children().filter(|x| x.is_element()) {
        let id = x.tag_name().name().to_string();
        let pf_if = text(x, "if");
        let label = or(text(x, "descr"), &id.to_uppercase());
        if !is_iface_id(&id) {
            n.skip("Interfaces", format!("Interface '{id}' ({label}) has a name vsfw cannot use; not imported."));
            continue;
        }
        if is_virtual(&pf_if) {
            let what = if pf_if.starts_with("ovpn") {
                "OpenVPN".to_string()
            } else if pf_if.starts_with("ppp") || pf_if.starts_with("pptp") || pf_if.starts_with("l2tp") {
                "PPPoE/PPP".to_string()
            } else {
                format!("'{pf_if}'")
            };
            n.skip("Interfaces", format!("{label} ({id}) is a {what} interface, which is not supported yet; not imported."));
            continue;
        }
        let ipaddr = text(x, "ipaddr");
        if matches!(ipaddr.as_str(), "pppoe" | "pptp" | "l2tp" | "ppp") {
            n.skip("Interfaces", format!("{label} ({id}) uses {ipaddr}, which is not supported yet; not imported."));
            continue;
        }

        let mut i = Interface { id: id.clone(), description: label.clone(), enabled: has(x, "enable"), ..Interface::default() };
        let gateway = text(x, "gateway");
        i.role = if id == "wan" || ipaddr == "dhcp" || !gateway.is_empty() { "wan" } else { "lan" }.into();

        // Device: map the pfSense card to a Linux device; VLANs ride on their parent.
        let map = |card: &str, unmapped: &mut Vec<String>| match opts.device(card) {
            Some(d) => d.to_string(),
            None => {
                if !unmapped.iter().any(|u| u == card) {
                    unmapped.push(card.to_string());
                }
                card.to_string()
            }
        };
        match vlan_of(root, &pf_if) {
            Some((parent, tag)) => {
                let pdev = map(&parent, &mut unmapped);
                i.vlan_parent = pdev.clone();
                i.vlan_tag = tag;
                let name = format!("{pdev}.{tag}");
                i.device = if name.len() <= 15 { name } else { format!("vlan{tag}") };
            }
            None => i.device = map(&pf_if, &mut unmapped),
        }

        match ipaddr.as_str() {
            "dhcp" => i.ipv4 = "dhcp".into(),
            "" | "none" => i.ipv4 = "none".into(),
            a if is_ipv4(a) => {
                i.ipv4 = format!("{a}/{}", text(x, "subnet"));
                if !gateway.is_empty() {
                    match gateway_addr(root, &gateway) {
                        Some(g) => i.gateway4 = g,
                        None => n.warn("Interfaces", format!("{label}: gateway '{gateway}' has no IPv4 address; set it on the interface page.")),
                    }
                }
            }
            other => n.warn("Interfaces", format!("{label}: IPv4 type '{other}' is not supported; IPv4 is off.")),
        }
        i.dhcp_hostname = text(x, "dhcphostname");
        i.dhcp_reject_from = split_list(&text(x, "dhcprejectfrom"));
        if !i.dhcp_reject_from.is_empty() {
            n.info("Interfaces", format!("{label} ignores DHCP offers from {}.", i.dhcp_reject_from.join(", ")));
        }
        let mods = text(x, "adv_dhcp_option_modifiers");
        if !mods.is_empty() {
            n.skip("Interfaces", format!("{label}: DHCP client tweak '{mods}' is for FreeBSD's dhclient; systemd-networkd does not need it."));
        }

        let v6 = text(x, "ipaddrv6");
        match v6.as_str() {
            "dhcp6" if i.is_wan() => {
                i.ipv6 = "dhcp6".into();
                i.pd_length = match text(x, "dhcp6-ia-pd-len").as_str() {
                    "none" => 0,
                    s => 64u8.saturating_sub(s.parse().unwrap_or(0)),
                };
                if has(x, "dhcp6prefixonly") {
                    i.ipv6_prefix_only = true;
                    n.info("Interfaces", format!("{label} requests only a delegated IPv6 prefix, no address of its own."));
                }
            }
            "track6" if !i.is_wan() => {
                i.ipv6 = "track".into();
                i.track_interface = text(x, "track6-interface");
                i.track_prefix_id = text(x, "track6-prefix-id").parse().unwrap_or(0);
            }
            "" | "none" => {}
            a if is_ipv6(a) => i.ipv6 = format!("{a}/{}", or(text(x, "subnetv6"), "64")),
            other => n.skip("Interfaces", format!("{label}: IPv6 type '{other}' is not supported yet; IPv6 is off.")),
        }
        i.block_private = has(x, "blockpriv");
        i.block_bogons = has(x, "blockbogons");
        i.mtu = text(x, "mtu").parse().unwrap_or(0);
        if !text(x, "spoofmac").is_empty() {
            n.skip("Interfaces", format!("{label}: MAC address spoofing is not imported."));
        }

        let mut desc = format!("{label} ({id}) imported as {}", if i.is_wan() { "WAN" } else { "LAN" });
        if i.is_vlan() {
            desc += &format!(", VLAN {} on {}", i.vlan_tag, i.vlan_parent);
        }
        desc += &format!(", device {}", i.device);
        if i.ipv4 != "none" {
            desc += &format!(", IPv4 {}", i.ipv4);
        }
        if !i.enabled {
            desc += ". It's disabled, as it was on pfSense";
        }
        n.info("Interfaces", desc + ".");
        c.interfaces.push(i);
    }

    // Tracking must point at an imported WAN that uses DHCPv6.
    let wans6: Vec<String> = c.interfaces.iter().filter(|w| w.is_wan() && w.ipv6 == "dhcp6").map(|w| w.id.clone()).collect();
    for i in c.interfaces.iter_mut().filter(|i| i.ipv6 == "track") {
        if !wans6.contains(&i.track_interface) {
            n.warn("Interfaces", format!("{} tracked '{}', which has no DHCPv6 here; IPv6 is off on it.", i.label(), i.track_interface));
            i.ipv6 = "none".into();
        }
    }
    for card in unmapped {
        n.warn("Interfaces", format!("Network card '{card}' is not mapped to a Linux device. Assign one on the interface pages before applying."));
    }
    let wans: Vec<String> = c.interfaces.iter().filter(|i| i.enabled && i.is_wan()).map(|i| i.label()).collect();
    if wans.len() > 1 {
        n.warn(
            "Interfaces",
            format!(
                "{} WAN interfaces ({}). {} carries the default route and the others are backups by route priority only; gateway monitoring, failover groups and load balancing are not supported yet.",
                wans.len(),
                wans.join(", "),
                wans[0]
            ),
        );
    }
    if wans.is_empty() {
        n.warn("Interfaces", "No enabled WAN interface was found.");
    }
}

fn gateway_addr(root: Node, name: &str) -> Option<String> {
    let gws = child(root, "gateways")?;
    kids(gws, "gateway_item").into_iter().find(|g| text(*g, "name") == name).map(|g| text(g, "gateway")).filter(|g| is_ipv4(g))
}

/// Time servers (System > General Setup) and the NTP server (Services > NTP).
fn import_ntp(root: Node, c: &mut Config, n: &mut Notes) {
    let ntpd = child(root, "ntpd");
    let pools: Vec<String> = ntpd.map(|x| split_list(&text(x, "ispool"))).unwrap_or_default();
    let names: Vec<String> = path(root, "system").map(|s| text(s, "timeservers")).unwrap_or_default().split_whitespace().map(String::from).collect();
    if !names.is_empty() {
        c.ntp.servers = names
            .into_iter()
            .map(|a| NtpServer { pool: pools.contains(&a) || a.contains("pool.ntp.org"), address: a, enabled: true, nts: false })
            .collect();
    }
    // pfSense's ntpd serves every interface unless limited or disabled.
    let off = ntpd.map(|x| text(x, "enable") == "disabled").unwrap_or(false);
    if !off {
        let only = ntpd.map(|x| split_list(&text(x, "interface"))).unwrap_or_default();
        c.ntp.serve = c.interfaces.iter().filter(|i| i.enabled && !i.is_wan() && (only.is_empty() || only.contains(&i.id))).map(|i| i.id.clone()).collect();
        if !c.ntp.serve.is_empty() {
            n.info("NTP", format!("The firewall serves time on {}, as pfSense does.", c.ntp.serve.join(", ")));
        }
    }
}

/// Gateway monitoring settings and static routes.
fn import_gateways(root: Node, c: &mut Config, n: &mut Notes) {
    let items: Vec<Node> = child(root, "gateways").map(|g| kids(g, "gateway_item")).unwrap_or_default();
    // Monitoring: per interface and family in pfSense, per interface here.
    let mut seen: HashMap<String, (bool, bool)> = HashMap::new(); // id -> (any item, any monitored)
    for g in &items {
        let id = text(*g, "interface");
        let Some(i) = c.interfaces.iter_mut().find(|i| i.id == id && i.is_wan()) else { continue };
        let v6 = text(*g, "ipprotocol") == "inet6";
        let mon = text(*g, "monitor");
        if !mon.is_empty() {
            if v6 && is_ipv6(&mon) {
                i.monitor_ip6 = mon;
            } else if !v6 && is_ipv4(&mon) {
                i.monitor_ip4 = mon;
            }
        }
        let gw = text(*g, "gateway");
        if v6 && is_ipv6(&gw) && is_cidr6(&i.ipv6) {
            i.gateway6 = gw;
        }
        let e = seen.entry(id).or_default();
        e.0 = true;
        e.1 |= !has(*g, "monitor_disable");
    }
    for (id, (_, monitored)) in &seen {
        if let Some(i) = c.interfaces.iter_mut().find(|i| &i.id == id) {
            i.monitor = *monitored;
            if !monitored {
                n.info("Gateways", format!("Gateway monitoring is disabled on {}, as in pfSense.", i.label()));
            }
        }
    }

    // System > Routing > Gateways: Default gateway IPv4 / IPv6 (a gateway name, a group, or automatic).
    if let Some(gws) = child(root, "gateways") {
        for (tag, fam) in [("defaultgw4", 4), ("defaultgw6", 6)] {
            let name = text(gws, tag);
            if name.is_empty() || name == "-" {
                continue;
            }
            match items.iter().find(|g| text(**g, "name") == name).map(|g| text(*g, "interface")) {
                Some(id) if c.iface(&id).is_some_and(|i| i.is_wan()) => {
                    if fam == 4 { c.default_wan4 = id } else { c.default_wan6 = id }
                }
                _ => n.skip("Gateways", format!("Default IPv{fam} gateway '{name}' is a gateway group or not a WAN gateway; the first WAN is the default.")),
            }
        }
    }

    let Some(sr) = child(root, "staticroutes") else { return };
    for r in kids(sr, "route") {
        let network = text(r, "network");
        let gwname = text(r, "gateway");
        let descr = text(r, "descr");
        let Some(g) = items.iter().find(|g| text(**g, "name") == gwname) else {
            n.skip("Static routes", format!("Route to {network}: gateway '{gwname}' is not defined; not imported."));
            continue;
        };
        let mut addr = text(*g, "gateway");
        if addr == "dynamic" {
            // WAN_DHCP / WAN_DHCP6: the gateway the WAN learns automatically.
            addr = "dhcp".into();
        }
        let route = StaticRoute {
            enabled: !has(r, "disabled"),
            network: network.clone(),
            gateway: addr,
            interface: text(*g, "interface"),
            description: descr,
        };
        let errs = validate_route(c, &route);
        if errs.is_empty() {
            c.routes.push(route);
        } else {
            n.skip("Static routes", format!("Route to {network}: {}; not imported.", errs.join(" ")));
        }
    }
    if !c.routes.is_empty() {
        n.info("Static routes", format!("{} static route(s) imported.", c.routes.len()));
    }
}

fn import_aliases(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(al) = child(root, "aliases") else { return };
    for x in kids(al, "alias") {
        let name = text(x, "name");
        let ty = text(x, "type");
        let kind = match ty.as_str() {
            "host" | "network" | "port" => ty.clone(),
            "urltable" | "url" => {
                if !is_alias_name(&name) {
                    n.skip("Aliases", format!("Alias '{name}' has a name vsfw cannot use; not imported."));
                    continue;
                }
                // urltable: one <url>, refreshed every <updatefreq> days; url: <aliasurl> entries.
                let mut urls: Vec<String> = texts(x, "aliasurl");
                if urls.is_empty() {
                    urls = vec![text(x, "url")];
                }
                urls.retain(|u| !u.is_empty());
                let days: u32 = text(x, "updatefreq").parse().unwrap_or(1);
                let a = Alias { name: name.clone(), kind: "url".into(), entries: urls, description: text(x, "descr"), refresh_hours: (days.max(1) * 24).min(720) };
                let bad = validate_alias(c, &a);
                if bad.is_empty() {
                    n.info("Aliases", format!("Alias {name}: a URL table, downloaded every {} hours.", a.refresh_hours));
                    c.aliases.push(a);
                } else {
                    n.skip("Aliases", format!("Alias {name}: {}", bad.join(" ")));
                }
                continue;
            }
            t if t.starts_with("url") => {
                n.skip("Aliases", format!("Alias {name} downloads a port list, which is not supported; not imported."));
                continue;
            }
            other => {
                n.skip("Aliases", format!("Alias {name} has type '{other}', which is not supported; not imported."));
                continue;
            }
        };
        if !is_alias_name(&name) {
            n.skip("Aliases", format!("Alias '{name}' has a name vsfw cannot use; not imported."));
            continue;
        }
        let mut entries = vec![];
        for e in text(x, "address").split_whitespace() {
            let e = if kind == "port" { e.replace(':', "-") } else { e.to_string() };
            let ok = if kind == "port" { is_port_spec(&e) && !e.is_empty() } else { is_ip_or_net(&e) };
            // Names of other aliases are checked once they're all read.
            if ok || is_alias_name(&e) {
                entries.push(e);
            } else {
                n.warn("Aliases", format!("Alias {name}: entry '{e}' (a hostname or address range) is not supported yet; left out."));
            }
        }
        c.aliases.push(Alias { name, kind, entries, description: text(x, "descr"), ..Alias::default() });
    }
    // Drop references to aliases that don't exist or are the wrong kind, then
    // aliases left empty, until nothing changes.
    loop {
        let snapshot = c.clone();
        let mut changed = false;
        for a in c.aliases.iter_mut().filter(|a| !a.is_dynamic()) {
            let before = a.entries.len();
            let kind = a.kind.clone();
            let name = a.name.clone();
            a.entries.retain(|e| {
                let plain = if kind == "port" { is_port_spec(e) } else { is_ip_or_net(e) };
                if plain {
                    return true;
                }
                let keep = snapshot.alias(e).is_some_and(|o| (o.kind == "port") == (kind == "port") && !o.is_dynamic());
                if !keep {
                    n.warn("Aliases", format!("Alias {name}: entry '{e}' is not an address or an imported alias; left out."));
                }
                keep
            });
            changed |= a.entries.len() != before;
        }
        let before = c.aliases.len();
        c.aliases.retain(|a| {
            if a.entries.is_empty() {
                n.skip("Aliases", format!("Alias {} has nothing left that vsfw supports; not imported.", a.name));
            }
            !a.entries.is_empty()
        });
        changed |= c.aliases.len() != before;
        if !changed {
            break;
        }
    }
    for a in c.aliases.clone() {
        if let Err(e) = c.expand_alias(&a.name) {
            n.skip("Aliases", format!("Alias {} {e}; not imported.", a.name));
            c.aliases.retain(|x| x.name != a.name);
        }
    }
    if !c.aliases.is_empty() {
        n.info("Aliases", format!("{} aliases imported.", c.aliases.len()));
    }
}

/// Convert a pfSense <source>/<destination> into (address spec, port spec).
fn conv_endpoint(e: Option<Node>, c: &Config) -> Result<(String, String), String> {
    let Some(e) = e else { return Ok(("any".into(), String::new())) };
    if has(e, "not") {
        return Err("uses a negated ('not') address".into());
    }
    let port = conv_port(&text(e, "port"), c)?;
    if has(e, "any") {
        return Ok(("any".into(), port));
    }
    let net = text(e, "network");
    if !net.is_empty() {
        if net == "(self)" {
            return Ok(("self".into(), port));
        }
        if c.iface(&net).is_some() {
            return Ok((format!("{net}-net"), port));
        }
        if let Some(id) = net.strip_suffix("ip").filter(|id| c.iface(id).is_some()) {
            return Ok((format!("{id}-address"), port));
        }
        return Err(format!("uses the network of '{net}', which is not imported"));
    }
    let addr = text(e, "address");
    if addr.is_empty() {
        return Ok(("any".into(), port));
    }
    if is_ip_or_net(&addr) {
        return Ok((addr, port));
    }
    match c.alias(&addr) {
        Some(a) if a.kind != "port" => Ok((addr, port)),
        _ => Err(format!("uses alias '{addr}', which was not imported")),
    }
}

fn conv_port(raw: &str, c: &Config) -> Result<String, String> {
    let p = raw.replace(':', "-");
    if is_port_spec(&p) {
        return Ok(p);
    }
    match c.alias(raw) {
        Some(a) if a.kind == "port" => Ok(raw.to_string()),
        _ => Err(format!("uses port alias '{raw}', which was not imported")),
    }
}

/// Returns the ids of filter rules that belong to port forwards.
/// pfSense schedule names may hold '-'; here they are identifiers.
fn schedule_name(s: &str) -> String {
    let mut o: String = s.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).take(32).collect();
    if !o.starts_with(|c: char| c.is_ascii_alphabetic()) {
        o = format!("s_{o}").chars().take(32).collect();
    }
    o
}

fn import_schedules(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(all) = child(root, "schedules") else { return };
    for s in kids(all, "schedule") {
        let name = schedule_name(&text(s, "name"));
        let mut sc = Schedule { name: name.clone(), description: text(s, "descr"), ranges: vec![] };
        for t in kids(s, "timerange") {
            let pos = text(t, "position");
            if pos.is_empty() {
                n.skip("Firewall", format!("Schedule {name}: a range on calendar dates ({}) is not supported; only weekly ranges are imported.", text(t, "rangedescr")));
                continue;
            }
            let days: Vec<u8> = pos.split(',').filter_map(|d| d.trim().parse().ok()).filter(|d| (1..=7).contains(d)).collect();
            let hm = |x: &str| -> String {
                let (h, m) = x.split_once(':').unwrap_or((x, "00"));
                if h == "23" && m == "59" { "24:00".into() } else { format!("{:0>2}:{:0>2}", h, m) }
            };
            let hour = text(t, "hour");
            let Some((a, b)) = hour.split_once('-') else { continue };
            sc.ranges.push(TimeRange { days, start: hm(a.trim()), end: hm(b.trim()) });
        }
        let bad = validate_schedule(&sc);
        if bad.is_empty() {
            n.info("Firewall", format!("Schedule {name} imported: {}.", sc.ranges.iter().map(TimeRange::text).collect::<Vec<_>>().join("; ")));
            c.schedules.push(sc);
        } else {
            n.skip("Firewall", format!("Schedule {name} not imported: {}", bad.join(" ")));
        }
    }
}

/// pfSense separator colors.
fn separator_color(s: &str) -> &'static str {
    match s {
        "bg-info" => "blue",
        "bg-success" => "green",
        "bg-warning" => "yellow",
        "bg-danger" => "red",
        _ => "gray",
    }
}

fn import_filter(root: Node, c: &mut Config, n: &mut Notes) -> HashSet<String> {
    let mut assoc = HashSet::new();
    import_schedules(root, c, n);
    let Some(f) = child(root, "filter") else { return assoc };
    // For separators: per interface, how many rules were imported before each pfSense rule.
    let mut before: HashMap<String, Vec<usize>> = HashMap::new();
    for r in kids(f, "rule") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let floating = has(r, "floating");
        let key = if floating { FLOATING.to_string() } else { text(r, "interface") };
        let count = c.rules.iter().filter(|x| x.interface == key).count();
        before.entry(key).or_default().push(count);
        let aid = text(r, "associated-rule-id");
        if !aid.is_empty() {
            assoc.insert(aid);
            continue; // recreated from the port forward
        }
        let mut ifaces = vec![];
        let mut direction = "in".to_string();
        let iface = if floating {
            if text(r, "quick").is_empty() {
                n.skip("Firewall", format!("Floating rule {label} is not 'quick' (it would apply only when no later rule matches); not imported."));
                continue;
            }
            let listed: Vec<String> = text(r, "interface").split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
            ifaces = listed.iter().filter(|i| c.iface(i).is_some()).cloned().collect();
            if !listed.is_empty() && ifaces.is_empty() {
                n.skip("Firewall", format!("Floating rule {label} is on interfaces that are not imported."));
                continue;
            }
            if ifaces.len() < listed.len() {
                n.warn("Firewall", format!("Floating rule {label}: interfaces that are not imported were dropped from it."));
            }
            direction = match text(r, "direction").as_str() {
                "out" => "out",
                "any" => "any",
                _ => "in",
            }
            .into();
            FLOATING.to_string()
        } else {
            let iface = text(r, "interface");
            if c.iface(&iface).is_none() {
                n.skip("Firewall", format!("Rule {label} is on interface '{iface}', which is not imported."));
                continue;
            }
            iface
        };
        let action = text(r, "type");
        if !["pass", "block", "reject"].contains(&action.as_str()) {
            n.skip("Firewall", format!("Rule {label} has action '{action}', which is not supported."));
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
                n.skip("Firewall", format!("Rule {label} uses protocol '{other}', which is not supported yet."));
                continue;
            }
        };
        if proto == "icmp" && !text(r, "icmptype").is_empty() {
            n.warn("Firewall", format!("Rule {label}: ICMP type filter dropped; it now matches all ICMP."));
        }
        let src = conv_endpoint(child(r, "source"), c);
        let dst = conv_endpoint(child(r, "destination"), c);
        let ((s, sp), (d, dp)) = match (src, dst) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                n.skip("Firewall", format!("Rule {label} {e}; not imported."));
                continue;
            }
        };
        for (k, what) in [("gateway", "policy routing gateway"), ("tag", "tag"), ("statetype", "state type"), ("max-src-nodes", "source address limit")] {
            let v = text(r, k);
            if !v.is_empty() && !(k == "statetype" && v == "keep state") {
                n.warn("Firewall", format!("Rule {label}: {what} '{v}' ignored."));
            }
        }
        let sched = text(r, "sched");
        let schedule = if sched.is_empty() {
            String::new()
        } else if c.schedules.iter().any(|s| s.name == schedule_name(&sched)) {
            schedule_name(&sched)
        } else {
            n.warn("Firewall", format!("Rule {label}: schedule '{sched}' was not imported; the rule applies at all times."));
            String::new()
        };
        let num = |k: &str| text(r, k).parse::<u32>().unwrap_or(0);
        // pfSense limits states per source; here, connections per source.
        let max_src_conn = [num("max-src-conn"), num("max-src-states")].into_iter().filter(|x| *x > 0).min().unwrap_or(0);
        let max_src_rate = match (num("max-src-conn-rate"), num("max-src-conn-rates")) {
            (a, b) if a > 0 && b > 0 => format!("{a}/{b}"),
            _ => String::new(),
        };
        let limited = max_src_conn > 0 || num("max") > 0 || !max_src_rate.is_empty();
        if limited && action != "pass" {
            n.warn("Firewall", format!("Rule {label}: connection limits on a {action} rule ignored."));
        }
        c.rules.push(Rule {
            schedule,
            max_src_conn: if action == "pass" { max_src_conn } else { 0 },
            max_src_rate: if action == "pass" { max_src_rate } else { String::new() },
            max_states: if action == "pass" { num("max") } else { 0 },
            interfaces: ifaces,
            direction,
            color: String::new(),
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
    n.info("Firewall", format!("{} firewall rules imported.", c.rules.len()));
    import_separators(f, c, n, &before);
    assoc
}

/// pfSense separators: <separator><lan><sep0><row>fr2</row><text>..</text><color>bg-info</color>.
fn import_separators(f: Node, c: &mut Config, n: &mut Notes, before: &HashMap<String, Vec<usize>>) {
    let Some(seps) = child(f, "separator") else { return };
    let mut add: Vec<(usize, Rule)> = vec![];
    for group in seps.children().filter(|x| x.is_element()) {
        let key = match group.tag_name().name() {
            "floatingrules" => FLOATING.to_string(),
            k => k.to_string(),
        };
        if key != FLOATING && c.iface(&key).is_none() {
            continue;
        }
        for s in group.children().filter(|x| x.is_element()) {
            let txt = text(s, "text");
            if txt.is_empty() {
                continue;
            }
            // "frN": before pfSense's N-th rule of the interface.
            let pf: usize = text(s, "row").trim_start_matches("fr").parse().unwrap_or(0);
            let ours = before.get(&key).and_then(|v| v.get(pf).copied()).unwrap_or_else(|| c.rules.iter().filter(|x| x.interface == key).count());
            // The position in the whole list: before the interface's ours-th rule, else after its last.
            let of_iface: Vec<usize> = (0..c.rules.len()).filter(|&j| c.rules[j].interface == key).collect();
            let pos = of_iface.get(ours).copied().unwrap_or_else(|| of_iface.last().map(|l| l + 1).unwrap_or(c.rules.len()));
            add.push((pos, Rule { action: "separator".into(), interface: key.clone(), description: txt, color: separator_color(&text(s, "color")).into(), ..Rule::default() }));
        }
    }
    let count = add.len();
    add.sort_by_key(|(pos, _)| *pos);
    // From the back, so earlier positions stay valid; stable for equal positions.
    for (pos, r) in add.into_iter().rev() {
        c.rules.insert(pos, r);
    }
    if count > 0 {
        n.info("Firewall", format!("{count} rule separators imported."));
    }
}

fn import_nat(root: Node, c: &mut Config, n: &mut Notes, assoc: &HashSet<String>) {
    let sys_reflection = path(root, "system").map(|s| !has(s, "disablenatreflection") || has(s, "enablenatreflectionpurenat")).unwrap_or(false);
    let Some(nat) = child(root, "nat") else { return };
    match text(nat, "outbound/mode").as_str() {
        "" | "automatic" => {}
        "disabled" => {
            for w in c.interfaces.iter_mut().filter(|i| i.is_wan()) {
                w.outbound_nat = false;
            }
        }
        "hybrid" => c.nat.outbound_mode = "hybrid".into(),
        "advanced" => c.nat.outbound_mode = "manual".into(),
        m => n.warn("NAT", format!("Outbound NAT mode '{m}' became automatic.")),
    }
    if c.nat.outbound_mode != "automatic" {
        import_outbound(nat, c, n);
    }
    import_one_to_one(nat, c, n);
    for r in kids(nat, "rule") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let iface = text(r, "interface");
        match c.iface(&iface) {
            Some(i) if i.is_wan() => {}
            Some(i) => {
                n.skip("NAT", format!("Port forward {label} is on {}, a LAN interface; only WAN port forwards are supported.", i.label()));
                continue;
            }
            None => {
                n.skip("NAT", format!("Port forward {label} is on '{iface}', which is not imported."));
                continue;
            }
        }
        let proto = text(r, "protocol");
        if !["tcp", "udp", "tcp/udp"].contains(&proto.as_str()) {
            n.skip("NAT", format!("Port forward {label} uses protocol '{proto}', which is not supported."));
            continue;
        }
        let dst = child(r, "destination");
        let dnet = dst.map(|d| text(d, "network")).unwrap_or_default();
        if dnet != format!("{iface}ip") && !dst.map(|d| has(d, "any")).unwrap_or(false) {
            n.warn("NAT", format!("Port forward {label}: destination '{dnet}' treated as the interface address."));
        }
        let dest_port = dst.map(|d| text(d, "port").replace(':', "-")).unwrap_or_default();
        let src = match conv_endpoint(child(r, "source"), c) {
            Ok((s, _)) if s == "any" || is_v4_spec(&s) || c.alias(&s).is_some() => s,
            Ok((s, _)) => {
                n.skip("NAT", format!("Port forward {label}: source '{s}' is not supported."));
                continue;
            }
            Err(e) => {
                n.skip("NAT", format!("Port forward {label} {e}; not imported."));
                continue;
            }
        };
        let target = text(r, "target");
        if !is_ipv4(&target) {
            n.skip("NAT", format!("Port forward {label}: redirect target '{target}' is not an IPv4 address (aliases are not supported there yet)."));
            continue;
        }
        let local = text(r, "local-port");
        let target_port = match (port_range(&dest_port), local.parse::<u16>()) {
            (Some((a, b)), Ok(lp)) if a != b => format!("{}-{}", lp, lp + (b - a)),
            (_, Ok(lp)) => lp.to_string(),
            _ => dest_port.clone(),
        };
        let aid = text(r, "associated-rule-id");
        if !(aid == "pass" || assoc.contains(&aid)) {
            n.warn("NAT", format!("Port forward {label} has no associated rule in pfSense. vsfw always permits forwarded traffic from the allowed sources; restrict the sources if required."));
        }
        // Per forward "enable"/"purenat"/"disable", else the system-wide setting (pfSense's default is off).
        let reflection = match text(r, "natreflection").as_str() {
            "disable" => false,
            "" => sys_reflection,
            _ => true,
        };
        c.nat.port_forwards.push(PortForward {
            enabled: !has(r, "disabled"),
            interface: iface,
            protocol: proto,
            source: src,
            dest_port,
            target,
            target_port,
            description: descr,
            reflection,
        });
    }
    let on = c.nat.port_forwards.iter().filter(|p| p.enabled).count();
    n.info("NAT", format!("{} port forwards imported ({} enabled).", c.nat.port_forwards.len(), on));
}

/// Outbound NAT endpoints: a CIDR in <network>, else as rules.
fn conv_nat_endpoint(e: Option<Node>, c: &Config) -> Result<String, String> {
    if let Some(e) = e {
        let net = text(e, "network");
        if is_v4_spec(&net) {
            return if has(e, "not") { Err("uses a negated ('not') address".into()) } else { Ok(net) };
        }
    }
    conv_endpoint(e, c).map(|(a, _)| a)
}

fn import_outbound(nat: Node, c: &mut Config, n: &mut Notes) {
    let Some(ob) = child(nat, "outbound") else { return };
    for r in kids(ob, "rule") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let iface = text(r, "interface");
        if c.iface(&iface).is_none_or(|i| !i.is_wan()) {
            n.skip("NAT", format!("Outbound NAT rule {label} is on '{iface}', which is not an imported WAN."));
            continue;
        }
        let (src, dst) = match (conv_nat_endpoint(child(r, "source"), c), conv_nat_endpoint(child(r, "destination"), c)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                n.skip("NAT", format!("Outbound NAT rule {label} {e}; not imported."));
                continue;
            }
        };
        let protocol = match text(r, "protocol").as_str() {
            "" | "any" => "any".to_string(),
            p @ ("tcp" | "udp" | "tcp/udp") => p.to_string(),
            other => {
                n.skip("NAT", format!("Outbound NAT rule {label} uses protocol '{other}'; not imported."));
                continue;
            }
        };
        let port = match conv_port(&text(r, "dstport"), c) {
            Ok(p) => p,
            Err(e) => {
                n.skip("NAT", format!("Outbound NAT rule {label} {e}; not imported."));
                continue;
            }
        };
        if !text(r, "sourceport").is_empty() {
            n.warn("NAT", format!("Outbound NAT rule {label}: the source port match was dropped."));
        }
        let target = text(r, "target");
        let translation = if has(r, "nonat") {
            "none".to_string()
        } else if target.is_empty() {
            "interface".into()
        } else if is_ipv4(&target) {
            target
        } else if target == "other-subnet" && is_ipv4(&text(r, "targetip")) && matches!(text(r, "targetip_subnet").as_str(), "" | "32") {
            text(r, "targetip")
        } else {
            n.skip("NAT", format!("Outbound NAT rule {label}: translation '{target}' is not supported (a single address or the interface address only)."));
            continue;
        };
        if has(r, "staticnatport") {
            n.info("NAT", format!("Outbound NAT rule {label}: static port; source ports are kept whenever possible here anyway."));
        }
        let o = OutboundNat {
            enabled: !has(r, "disabled"),
            interface: iface,
            source: src,
            destination: dst,
            protocol,
            destination_port: port,
            translation,
            description: descr,
        };
        let bad = validate_outbound_nat(c, &o);
        if bad.is_empty() {
            c.nat.outbound.push(o);
        } else {
            n.skip("NAT", format!("Outbound NAT rule {label}: {}", bad.join(" ")));
        }
    }
    n.info("NAT", format!("Outbound NAT: {} mode, {} rules imported.", c.nat.outbound_mode, c.nat.outbound.len()));
}

fn import_one_to_one(nat: Node, c: &mut Config, n: &mut Notes) {
    for r in kids(nat, "onetoone") {
        let descr = text(r, "descr");
        let label = if descr.is_empty() { "(no description)".to_string() } else { format!("'{descr}'") };
        let internal = path(r, "source").map(|s| text(s, "address")).unwrap_or_default();
        // pfSense: the internal address carries the size; the external one is the base address.
        let mut external = text(r, "external");
        if let Some((_, bits)) = internal.split_once('/')
            && !external.contains('/')
        {
            external = format!("{external}/{bits}");
        }
        let destination = match conv_endpoint(child(r, "destination"), c) {
            Ok((d, _)) => d,
            Err(e) => {
                n.skip("NAT", format!("1:1 mapping {label} {e}; not imported."));
                continue;
            }
        };
        let o = OneToOne { enabled: !has(r, "disabled"), interface: text(r, "interface"), external, internal, destination, description: descr };
        let bad = validate_one_to_one(c, &o);
        if bad.is_empty() {
            c.nat.one_to_one.push(o);
        } else {
            n.skip("NAT", format!("1:1 mapping {label}: {}", bad.join(" ")));
        }
    }
    if !c.nat.one_to_one.is_empty() {
        n.info("NAT", format!("{} 1:1 mappings imported. Firewall rules on the WAN must allow traffic to the internal addresses.", c.nat.one_to_one.len()));
    }
}

fn import_dhcp4(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(all) = child(root, "dhcpd") else { return };
    for d in all.children().filter(|x| x.is_element()) {
        let id = d.tag_name().name().to_string();
        let enabled = has(d, "enable");
        let Some(iface) = c.iface(&id) else {
            if enabled {
                n.skip("DHCP", format!("DHCP server on '{id}' is not imported: that interface was not imported."));
            }
            continue;
        };
        let name = iface.label();
        if iface.is_wan() {
            if enabled {
                n.skip("DHCP", format!("DHCP server on {name} is not imported: it is a WAN interface here."));
            }
            continue;
        }
        let mut h = Dhcp4 { interface: id.clone(), enabled, ..Dhcp4::default() };
        h.range_start = text(d, "range/from");
        h.range_end = text(d, "range/to");
        h.lease_secs = text(d, "defaultleasetime").parse().unwrap_or(7200);
        h.domain = text(d, "domain");
        h.domain_search = split_list(&text(d, "domainsearchlist"));
        h.dns_servers = texts(d, "dnsserver");
        // pfSense keeps the PXE fields when network boot is off; <netboot> is the switch.
        h.pxe_enabled = has(d, "netboot");
        h.pxe_server = text(d, "nextserver");
        h.pxe_bios = text(d, "filename");
        h.pxe_uefi32 = text(d, "filename32");
        h.pxe_uefi64 = text(d, "filename64");
        h.pxe_arm64 = text(d, "filename64arm");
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
        if !enabled && h.static_maps.is_empty() {
            continue; // pfSense keeps settings for servers that were never used
        }
        if !h.pxe_server.is_empty() {
            let state = if h.pxe_enabled { "on" } else { "off, as on pfSense" };
            n.info("DHCP", format!("{name}: network boot (PXE) settings imported ({state}), server {}.", h.pxe_server));
        }
        if !text(d, "gateway").is_empty() {
            n.warn("DHCP", format!("{name}: a custom DHCP gateway is not supported; clients get the interface address as gateway."));
        }
        if !text(d, "filename32arm").is_empty() || !text(d, "uefihttpboot").is_empty() {
            n.skip("DHCP", format!("{name}: 32-bit ARM and UEFI HTTP boot files are not imported."));
        }
        for (k, what) in [
            ("failover_peerip", "DHCP failover"),
            ("mac_allow", "MAC allow list"),
            ("mac_deny", "MAC deny list"),
            ("ddnsdomain", "DHCP dynamic DNS updates"),
            ("ldap", "LDAP option"),
            ("tftp", "TFTP server option"),
        ] {
            if !text(d, k).is_empty() {
                n.skip("DHCP", format!("{name}: {what} is not supported; not imported."));
            }
        }
        if path(d, "numberoptions").map(|x| !kids(x, "item").is_empty()).unwrap_or(false) {
            n.skip("DHCP", format!("{name}: custom numbered DHCP options are not imported yet."));
        }
        let custom = h.static_maps.iter().filter(|s| !s.dns_servers.is_empty() || s.lease_secs > 0).count();
        n.info(
            "DHCP",
            format!(
                "{name}: DHCP server {}, {} static mappings ({} with their own DNS servers or lease time).",
                if enabled { "on" } else { "off" },
                h.static_maps.len(),
                custom
            ),
        );
        let no_ip = h.static_maps.iter().filter(|s| s.ip.is_empty()).count();
        if no_ip > 0 {
            n.warn("DHCP", format!("{name}: {no_ip} static mappings have no fixed IP; they'll get a pool address."));
        }
        c.dhcp4.push(h);
    }
}

/// pfSense keeps link-local upstream DNS servers without an interface. The interface is the
/// one whose DHCPv6 server hands out the same address, or the only LAN interface.
fn import_link_local_dns(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(sys) = child(root, "system") else { return };
    let lans: Vec<String> = c.interfaces.iter().filter(|i| !i.is_wan()).map(|i| i.id.clone()).collect();
    for d in texts(sys, "dnsserver").into_iter().filter(|d| crate::model::is_link_local6(d)) {
        let by_dhcp6 = child(root, "dhcpdv6")
            .into_iter()
            .flat_map(|all| all.children().filter(|x| x.is_element()))
            .filter(|x| texts(*x, "dnsserver").iter().any(|s| s.eq_ignore_ascii_case(&d)))
            .map(|x| x.tag_name().name().to_string())
            .find(|id| lans.contains(id));
        match by_dhcp6.or_else(|| (lans.len() == 1).then(|| lans[0].clone())) {
            Some(id) => {
                n.info("System", format!("Upstream DNS server {d} is link-local; imported as {d}%{id} (reached on {id})."));
                c.system.dns_servers.push(format!("{d}%{id}"));
            }
            None => n.skip("System", format!("Upstream DNS server {d} is a link-local address with no interface; not imported.")),
        }
    }
}

fn import_dhcp6(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(all) = child(root, "dhcpdv6") else { return };
    for d in all.children().filter(|x| x.is_element()) {
        let id = d.tag_name().name().to_string();
        let Some(iface) = c.iface(&id).filter(|i| !i.is_wan()) else {
            if has(d, "enable") {
                n.skip("DHCPv6", format!("DHCPv6 server on '{id}' is not imported: that LAN interface was not imported."));
            }
            continue;
        };
        let name = iface.label();
        let mut h = Dhcp6 { interface: id.clone(), enabled: has(d, "enable"), ..Dhcp6::default() };
        h.ra_mode = match text(d, "ramode").as_str() {
            "assist" => "assisted",
            "managed" => "managed",
            "stateless" => "stateless",
            "unmanaged" | "" => "slaac",
            "disabled" => "disabled",
            other => {
                n.warn("DHCPv6", format!("{name}: router advertisement mode '{other}' became SLAAC."));
                "slaac"
            }
        }
        .into();
        h.range_start = text(d, "range/from");
        h.range_end = text(d, "range/to");
        h.lease_secs = text(d, "defaultleasetime").parse().unwrap_or(7200);
        h.dns_servers = texts(d, "dnsserver");
        // Services > Router Advertisements.
        if let p @ ("low" | "high" | "medium") = text(d, "rapriority").as_str() {
            h.ra_priority = p.into();
        }
        if let Ok(v) = text(d, "ramaxrtradvinterval").parse::<u32>() {
            h.ra_interval = v.clamp(4, 1800);
        }
        if let Ok(v) = text(d, "raadvdefaultlifetime").parse::<u32>() {
            h.ra_lifetime = Some(v);
        }
        if !text(d, "raminrtradvinterval").is_empty() {
            n.info("DHCPv6", format!("{name}: the minimum advertisement interval is not set separately; it is a third of the maximum."));
        }
        if h.dns_servers.is_empty() {
            h.dns_servers = texts(d, "radnsserver");
        }
        let bad = crate::model::validate_ra(&h);
        if !bad.is_empty() {
            n.warn("DHCPv6", format!("{name}: router advertisement timing not imported: {}", bad.join(" ")));
            (h.ra_interval, h.ra_lifetime) = (0, None);
        }
        for s in kids(d, "staticmap") {
            h.static_maps.push(StaticMap6 {
                duid: text(s, "duid").to_ascii_lowercase(),
                ip: text(s, "ipaddrv6"),
                hostname: text(s, "hostname"),
                description: text(s, "descr"),
            });
        }
        if !text(d, "prefixrange/from").is_empty() {
            n.skip("DHCPv6", format!("{name}: prefix delegation to downstream routers is not supported yet."));
        }
        n.info(
            "DHCPv6",
            format!(
                "{name}: DHCPv6 {}, router advertisements {}, {} static mappings.",
                if h.enabled { "on" } else { "off" },
                h.ra_mode,
                h.static_maps.len()
            ),
        );
        c.dhcp6.push(h);
    }
}

/// Domain overrides of the DNS Forwarder and of the DNS Resolver (Unbound); the same
/// domain in both is taken once.
fn import_domain_overrides(root: Node, dns: &mut Dns, n: &mut Notes) {
    for sec in ["dnsmasq", "unbound"] {
        for o in path(root, sec).map(|s| kids(s, "domainoverrides")).unwrap_or_default() {
            let dom = text(o, "domain").trim_end_matches('.').to_string();
            let ip = text(o, "ip");
            if dns.domain_overrides.iter().any(|x| x.domain == dom) {
                continue;
            }
            // pfSense: "#" = the upstream servers, "!" = answer locally only.
            let server = match ip.as_str() {
                "#" | "!" => {
                    n.warn("DNS", format!("Domain override {dom} uses '{ip}' (no server); not imported."));
                    continue;
                }
                _ => ip.replace('@', "#"),
            };
            let o2 = DomainOverride { domain: dom.clone(), server, description: text(o, "descr") };
            if let Some(m) = validate_domain_override(&o2).first() {
                n.warn("DNS", format!("Domain override {dom}: {m} Not imported."));
                continue;
            }
            if sec == "unbound" && has(o, "forward_tls_upstream") {
                n.info("DNS", format!("Domain override {dom} used DNS over TLS in pfSense; imported as plain DNS."));
            }
            dns.domain_overrides.push(o2);
        }
    }
    if !dns.domain_overrides.is_empty() {
        n.info("DNS", format!("{} domain override(s) imported.", dns.domain_overrides.len()));
    }
}

/// pfSense's DNS Resolver: forwarding (optionally over TLS) or resolving. vsfw keeps
/// dnsmasq in front either way and gives it the matching upstream.
fn import_unbound_mode(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(u) = child(root, "unbound") else { return };
    c.dns.dnssec = has(u, "dnssec");
    if !has(u, "forwarding") {
        c.dns.upstream = "resolver".into();
        n.info("DNS", "pfSense's DNS Resolver resolved names itself; vsfw does the same with unbound behind the DNS forwarder. It needs the unbound and dns-root-data packages.");
        return;
    }
    if !has(u, "forward_tls_upstream") {
        n.info("DNS", "pfSense's DNS Resolver forwarded to the system DNS servers; the DNS forwarder does the same.");
        return;
    }
    let sys = child(root, "system");
    let servers: Vec<String> = sys.map(|s| texts(s, "dnsserver")).unwrap_or_default();
    for (i, a) in servers.iter().enumerate() {
        let name = sys.map(|s| text(s, &format!("dns{}host", i + 1))).unwrap_or_default();
        let srv = DotServer { address: a.clone(), name: name.trim_end_matches('.').to_lowercase() };
        let mut probe = c.dns.clone();
        probe.tls_servers = vec![srv.clone()];
        probe.upstream = "tls".into();
        probe.enabled = true;
        if validate_dns_upstream(&probe).is_empty() {
            c.dns.tls_servers.push(srv);
        } else {
            n.warn("DNS", format!("DNS over TLS server '{a}' ({name}) is not valid; left out."));
        }
    }
    if c.dns.tls_servers.is_empty() {
        n.warn("DNS", "pfSense forwarded over TLS, but no usable server was found; plain DNS is used.");
    } else {
        c.dns.upstream = "tls".into();
        n.info("DNS", format!("DNS over TLS to {}.", c.dns.tls_servers.iter().map(|s| format!("{} ({})", s.address, s.name)).collect::<Vec<_>>().join(", ")));
    }
}

fn import_dns(root: Node, c: &mut Config, n: &mut Notes) {
    let unbound_on = path(root, "unbound").map(|u| has(u, "enable")).unwrap_or(false);
    if unbound_on {
        import_unbound_mode(root, c, n);
    }
    let Some(d) = child(root, "dnsmasq") else {
        c.dns.enabled = unbound_on;
        import_domain_overrides(root, &mut c.dns, n);
        return;
    };
    let dns = &mut c.dns;
    dns.enabled = has(d, "enable") || unbound_on;
    if !dns.enabled {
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
    import_domain_overrides(root, dns, n);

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
    if !text(d, "interface").is_empty() {
        n.info("DNS", "pfSense limited the forwarder to some interfaces; vsfw's listens on every LAN interface and localhost.");
    }
    n.info("DNS", format!("{} host overrides imported. The forwarder listens on every LAN interface and localhost.", dns.host_overrides.len()));
}

/// pfSense Dynamic DNS type → (vsfw provider id, IPv6 record).
fn pf_ddns_type(t: &str) -> Option<(&'static str, bool)> {
    let v6 = t.ends_with("-v6") || t.ends_with("v6") && t != "dynv6";
    let base = t.trim_end_matches("-v6");
    let base = if base.ends_with("v6") && base != "dynv6" { &base[..base.len() - 2] } else { base };
    let id = match base {
        "namecheap" => "namecheap",
        "cloudflare" => "cloudflare",
        "duckdns" => "duckdns",
        "noip" | "noip-free" | "noip-free-v6" => "noip",
        "dyndns" | "dyndns-static" | "dyndns-custom" => "dyndns",
        "dynu" => "dynu",
        "he-net" => "he-net",
        "dynv6" => "dynv6",
        "desec" => "desec",
        "freedns" => "freedns",
        "freedns2" => "freedns2",
        "digitalocean" => "digitalocean",
        "gandi-livedns" => "gandi",
        "godaddy" => "godaddy",
        "porkbun" => "porkbun",
        "linode" => "linode",
        "ovh-dynhost" => "ovh",
        "strato" => "strato",
        "selfhost" => "selfhost",
        "dnsomatic" => "dnsomatic",
        "spdyn" => "spdyn",
        "all-inkl" => "all-inkl",
        "easydns" => "easydns",
        "custom" => "custom",
        "route53" => "route53",
        "azure" => "azure",
        "dnsimple" => "dnsimple",
        "cloudns" => "cloudns",
        "name.com" | "namecom" => "namecom",
        "mythicbeasts" => "mythic",
        "dnsexit" => "dnsexit",
        "dnsmadeeasy" => "dnsmadeeasy",
        "zoneedit" => "zoneedit",
        "glesys" => "glesys",
        "loopia" => "loopia",
        "opendns" => "opendns",
        "eurodns" => "eurodns",
        "citynetwork" => "citynetwork",
        "he-net-tunnelbroker" => "he-tunnel",
        _ => return None,
    };
    Some((id, v6))
}

/// Services > Dynamic DNS > RFC 2136 (dnsupdates/dnsupdate): one entry per record type.
fn import_rfc2136(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(d) = child(root, "dnsupdates") else { return };
    let mut count = 0;
    for e in kids(d, "dnsupdate") {
        let host = text(e, "host");
        let on = |f: &str| has(e, f) && text(e, f) != "false";
        let mut iface = text(e, "interface");
        if !c.iface(&iface).is_some_and(|i| i.is_wan()) {
            let first = c.wans().next().map(|w| w.id.clone()).unwrap_or_else(|| "wan".into());
            n.warn("Dynamic DNS", format!("RFC 2136 {host} used interface '{iface}', which is not a WAN here; it now uses '{first}'."));
            iface = first;
        }
        let private_wan = c.iface(&iface).and_then(|i| parse_cidr4(&i.ipv4)).is_some_and(|(ip, _)| ip.is_private());
        // pfSense: an empty algorithm means hmac-md5; an empty record type means both.
        let algorithm = match text(e, "keyalgorithm").as_str() {
            "" => "hmac-md5".to_string(),
            a => a.to_string(),
        };
        let supported = crate::ddns::TSIG_ALGORITHMS.contains(&algorithm.as_str());
        if !supported {
            n.warn("Dynamic DNS", format!("RFC 2136 {host} uses {algorithm}, which vsfw does not support; imported but disabled. Use HMAC-SHA256 or another algorithm on the server."));
        }
        let types: &[&str] = match text(e, "recordtype").as_str() {
            "A" => &["A"],
            "AAAA" => &["AAAA"],
            _ => &["A", "AAAA"],
        };
        for rtype in types {
            let d = Ddns {
                enabled: on("enable") && supported,
                provider: "rfc2136".into(),
                host: host.clone(),
                domain: String::new(),
                username: text(e, "keyname"),
                password: text(e, "keydata"),
                secret: text(e, "server"),
                extra: text(e, "zone"),
                record: rtype.to_string(),
                algorithm: algorithm.clone(),
                ttl: text(e, "ttl").parse().unwrap_or(60),
                // pfSense: the interface the update is sent from ("none" = automatic).
                source: Some(text(e, "updatesource")).filter(|s| c.iface(s).is_some()).unwrap_or_default(),
                interface: iface.clone(),
                ip_source: if on("usepublicip") && private_wan { "web".into() } else { "interface".into() },
                description: text(e, "descr"),
            };
            if d.enabled {
                for m in validate_ddns(&d) {
                    n.warn("Dynamic DNS", format!("RFC 2136 {host} {rtype}: {m}"));
                }
            }
            c.ddns.push(d);
            count += 1;
        }
    }
    if count > 0 {
        n.info("Dynamic DNS", format!("{count} RFC 2136 record(s) imported from pfSense's RFC 2136 page (keys included)."));
    }
}

fn import_ddns(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(d) = child(root, "dyndnses") else { return };
    for e in kids(d, "dyndns") {
        let pf_type = text(e, "type");
        let host = text(e, "host");
        let domain = text(e, "domainname");
        let name = crate::ddns::fqdn(&host, &domain);
        let mapped = pf_ddns_type(&pf_type);
        if mapped.is_none() {
            n.warn("Dynamic DNS", format!("{name} uses '{pf_type}', which vsfw does not support; imported but disabled. The Custom URL service may cover it."));
        }
        let (provider, v6) = mapped.map(|(p, v6)| (p.to_string(), v6)).unwrap_or((pf_type.clone(), false));
        let mut iface = text(e, "interface");
        if !c.iface(&iface).is_some_and(|i| i.is_wan()) {
            let first = c.wans().next().map(|w| w.id.clone()).unwrap_or_else(|| "wan".into());
            n.warn("Dynamic DNS", format!("{host}.{domain} used interface '{iface}', which is not a WAN here; it now uses '{first}'."));
            iface = first;
        }
        // pfSense publishes the external address when the interface's own is private.
        let private_wan = c.iface(&iface).and_then(|i| parse_cidr4(&i.ipv4)).is_some_and(|(ip, _)| ip.is_private());
        // pfSense keeps the zone ID (Route 53, Azure) in zoneid, and the record ID
        // (DNS Made Easy, GleSYS) in the host field.
        let secret = if matches!(provider.as_str(), "route53" | "azure") { text(e, "zoneid") } else { text(e, "updateurl") };
        let extra = match provider.as_str() {
            "custom" => text(e, "resultmatch"),
            "dnsmadeeasy" | "glesys" => text(e, "host"),
            _ => String::new(),
        };
        let d = Ddns {
            enabled: has(e, "enable") && mapped.is_some(),
            provider,
            host,
            domain,
            username: text(e, "username"),
            password: maybe_b64(&text(e, "password")),
            secret,
            extra,
            record: if v6 { "AAAA".into() } else { "A".into() },
            interface: iface,
            ip_source: if private_wan { "web".into() } else { "interface".into() },
            description: text(e, "descr"),
            ..Ddns::default()
        };
        if d.enabled {
            for m in validate_ddns(&d) {
                n.warn("Dynamic DNS", format!("{name}: {m}"));
            }
        }
        c.ddns.push(d);
    }
    if !c.ddns.is_empty() {
        n.info("Dynamic DNS", format!("{} dynamic DNS entries imported (passwords included).", c.ddns.len()));
        n.warn(
            "Dynamic DNS",
            "The Dynamic DNS service is disabled after import to prevent conflicting updates while pfSense remains active. Enable it in Services › Dynamic DNS when vsfw takes over.",
        );
    }
}

fn import_packages(root: Node, c: &mut Config, n: &mut Notes) {
    let Some(p) = child(root, "installedpackages") else { return };
    let installed: Vec<String> = kids(p, "package").into_iter().map(|x| text(x, "name")).collect();
    for name in &installed {
        match name.to_ascii_lowercase().as_str() {
            "cron" | "shellcmd" => {}
            "bandwidthd" => n.skip("Packages", "bandwidthd is not supported (the project is unmaintained). vnStat or ntopng are alternatives."),
            "iperf" => n.skip("Packages", "iperf is not included. Install the iperf3 package if required."),
            "pfblockerng" | "pfblockerng-devel" => n.skip("Packages", "pfBlockerNG is not supported."),
            other => n.skip("Packages", format!("Package '{other}' is not supported.")),
        }
    }
    if child(p, "pfblockerng").is_some() && !installed.iter().any(|x| x.to_ascii_lowercase().starts_with("pfblockerng")) {
        n.skip("Packages", "Leftover pfBlockerNG settings found, but the package is not installed; ignored.");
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
        if on("enable_stun") && crate::model::is_hostname_or_ip(text(u, "stun_host").trim()) {
            c.upnp.wan_address = "stun".into();
            c.upnp.stun_host = text(u, "stun_host").trim().to_string();
            if let Ok(port) = text(u, "stun_port").trim().parse::<u16>() {
                c.upnp.stun_port = port;
            }
        }
        let ext = text(u, "ext_iface");
        let first_wan = c.wans().next().map(|w| w.id.clone());
        if c.iface(&ext).is_some_and(|i| i.is_wan()) {
            c.upnp.ext_interface = ext;
        } else if let Some(w) = first_wan {
            c.upnp.ext_interface = w;
        }
        let inside: Vec<String> = split_list(&text(u, "iface_array")).into_iter().filter(|id| c.iface(id).is_some_and(|i| !i.is_wan())).collect();
        if !inside.is_empty() {
            c.upnp.interfaces = inside;
        }
        if c.upnp.enabled {
            n.info(
                "UPnP",
                format!(
                    "UPnP & NAT-PMP imported: on, outside {}, inside {}; clients may only map ports to themselves.",
                    c.upnp.ext_interface,
                    c.upnp.interfaces.join(", ")
                ),
            );
        }
        if (1..=8).any(|i| !text(u, &format!("permuser{i}")).is_empty()) {
            n.warn("UPnP", "Custom UPnP permission rules were not imported.");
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
        ("virtualip", "vip", "virtual IPs"),
        ("gateways", "gateway_group", "gateway groups (failover/load balancing)"),
        ("bridges", "bridged", "bridges"),
        ("laggs", "lagg", "link aggregations (LAGG)"),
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
        n.skip("Not supported", "SNMP is on in pfSense but is not supported.");
    }
}

fn or(s: String, d: &str) -> String {
    if s.is_empty() { d.to_string() } else { s }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../tests/fixtures/pfsense-sample.xml");

    pub(crate) fn opts() -> ImportOptions {
        ImportOptions { nic_map: vec![("vtnet1".into(), "ens18".into()), ("vtnet0".into(), "ens19".into())] }
    }

    fn run() -> (Config, Vec<Note>) {
        import(SAMPLE, &opts()).unwrap()
    }

    #[test]
    fn interfaces() {
        let (c, notes) = run();
        let ids: Vec<_> = c.interfaces.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["wan", "lan", "opt1", "opt2"]); // opt3 is OpenVPN: skipped
        let wan = c.iface("wan").unwrap();
        assert_eq!((wan.device.as_str(), wan.role.as_str(), wan.ipv4.as_str()), ("ens18", "wan", "dhcp"));
        assert_eq!(wan.dhcp_reject_from, vec!["10.0.0.1"]);
        assert_eq!(wan.pd_length, 64);
        assert!(wan.block_private && wan.block_bogons);
        let lan = c.iface("lan").unwrap();
        assert_eq!((lan.ipv4.as_str(), lan.ipv6.as_str(), lan.track_interface.as_str()), ("10.20.30.1/24", "track", "wan"));
        let guest = c.iface("opt1").unwrap();
        assert_eq!((guest.device.as_str(), guest.vlan_parent.as_str(), guest.vlan_tag), ("ens19.10", "ens19", 10));
        assert_eq!((guest.role.as_str(), guest.track_prefix_id), ("lan", 1));
        let spare = c.iface("opt2").unwrap();
        assert!(!spare.enabled);
        // vtnet2 wasn't mapped to a Linux device.
        assert!(notes.iter().any(|n| n.msg.contains("'vtnet2' is not mapped")));
        assert!(notes.iter().any(|n| n.msg.contains("OpenVPN")));
    }

    #[test]
    fn gateways_and_static_routes() {
        let (c, notes) = run();
        let wan = c.iface("wan").unwrap();
        assert!(wan.monitor);
        assert_eq!(wan.monitor_ip4, "192.0.2.53");
        assert_eq!(c.routes.len(), 2);
        let r = &c.routes[0];
        assert_eq!((r.network.as_str(), r.gateway.as_str(), r.interface.as_str(), r.description.as_str()), ("10.50.0.0/16", "10.20.30.2", "lan", "Lab network"));
        let r = &c.routes[1];
        assert_eq!((r.network.as_str(), r.gateway.as_str(), r.interface.as_str()), ("198.51.100.0/24", "dhcp", "wan"));
        assert_eq!(c.default_wan4, "wan");
        assert!(!notes.iter().any(|n| n.msg.contains("198.51.100.0/24")));
    }

    #[test]
    fn lists_network_cards() {
        let nics = nics(SAMPLE).unwrap();
        let names: Vec<_> = nics.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["vtnet1", "vtnet0", "vtnet2"]);
        assert_eq!(nics[1].used_by, vec!["LAN", "GUEST (VLAN 10)"]);
    }

    #[test]
    fn aliases() {
        let (c, notes) = run();
        let names: Vec<_> = c.aliases.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["Web_Servers", "Web_Ports", "Trusted", "BlockList"]);
        assert_eq!(c.alias("Web_Ports").unwrap().entries, vec!["80", "443", "8000-8080"]);
        // The hostname entry is left out; the nested alias stays.
        assert_eq!(c.alias("Trusted").unwrap().entries, vec!["10.20.30.0/25", "Web_Servers"]);
        assert!(notes.iter().any(|n| n.msg.contains("nas.example.test")));
        assert!(notes.iter().any(|n| n.msg.contains("BlockList") && n.msg.contains("URL table")));
    }

    #[test]
    fn rules_and_forwards() {
        let (c, notes) = run();
        // Associated port-forward rules fold into the forwards; the
        // VPN rules are skipped.
        let d: Vec<_> = c.rules.iter().filter(|r| !r.is_separator() && !r.is_floating()).map(|r| r.description.as_str()).collect();
        assert_eq!(
            d,
            [
                "Default allow LAN to any rule",
                "Default allow LAN IPv6 to any rule",
                "Keep guests out of LAN",
                "Guest DNS",
                "Guests to internet",
                "Web from trusted",
                "Block list"
            ]
        );
        let by = |d: &str| c.rules.iter().find(|r| r.description == d).unwrap();
        assert_eq!(c.rules[0].source, "lan-net");
        let keep = by("Keep guests out of LAN");
        assert_eq!((keep.source.as_str(), keep.destination.as_str()), ("opt1-net", "lan-net"));
        assert_eq!(by("Guest DNS").destination, "opt1-address");
        let web = by("Web from trusted");
        assert_eq!((web.source.as_str(), web.destination.as_str(), web.destination_port.as_str()), ("Trusted", "Web_Servers", "Web_Ports"));

        assert_eq!(c.nat.port_forwards.len(), 2);
        let fwd = &c.nat.port_forwards[0];
        assert!(fwd.enabled);
        assert_eq!((fwd.dest_port.as_str(), fwd.target.as_str(), fwd.target_port.as_str()), ("443", "10.20.30.40", "443"));
        assert!(!c.nat.port_forwards[1].enabled);
        assert_eq!(validate(&c), Vec::<String>::new());
    }

    #[test]
    fn dhcp_and_dns() {
        let (c, _) = run();
        // opt2's server was never enabled and has no mappings: not imported.
        let ids: Vec<_> = c.dhcp4.iter().map(|d| d.interface.as_str()).collect();
        assert_eq!(ids, ["lan", "opt1"]);
        let lan = c.dhcp4_for("lan").unwrap();
        assert_eq!(lan.static_maps.len(), 2);
        assert_eq!(lan.static_maps[1].dns_servers, vec!["1.1.1.1"]);
        assert_eq!(lan.pxe_uefi64, "boot.efi");
        assert!(lan.pxe_enabled);
        assert_eq!(c.dhcp4_for("opt1").unwrap().range_start, "10.40.0.100");
        let v6 = c.dhcp6_for("lan").unwrap();
        assert_eq!((v6.ra_priority.as_str(), v6.ra_interval, v6.ra_lifetime), ("high", 200, Some(1800)));
        assert_eq!(v6.ra_mode, "assisted");
        assert_eq!(v6.static_maps[0].ip, "::53");
        assert_eq!(c.dns.rebind_ok_domains, vec!["plex.direct"]);
        assert!(c.dns.custom_options.is_empty(), "{:?}", c.dns.custom_options);
        let d: Vec<_> = c.dns.domain_overrides.iter().map(|o| (o.domain.as_str(), o.server.as_str(), o.description.as_str())).collect();
        assert_eq!(d, [("corp.example.test", "10.20.30.53", "Domain controller"), ("lab.example.test", "10.50.0.2#5353", "")]);
        assert_eq!(c.system.dns_servers, vec!["9.9.9.9"]);
        assert_eq!(c.upnp.interfaces, vec!["lan", "opt1"]);
    }

    #[test]
    fn ddns_password_decoding() {
        let (c, _) = run();
        assert_eq!(c.ddns[0].password, "0123456789abcdef0123456789abcdef");
        assert_eq!(c.ddns[1].password, "plain-secret");
        assert!(c.ddns[0].enabled);
        assert!(!c.ddns_enabled, "imports leave Dynamic DNS off overall");
        assert_eq!((c.ddns[2].provider.as_str(), c.ddns[2].record.as_str(), c.ddns[2].enabled), ("cloudflare", "AAAA", true));
        assert_eq!((c.ddns[3].provider.as_str(), c.ddns[3].enabled), ("googledomains", false), "unsupported types stay disabled");
        assert_eq!(pf_ddns_type("easydnsv6"), Some(("easydns", true)));
        // RFC 2136: "both" becomes an A and an AAAA entry; an empty algorithm is hmac-md5.
        let r: Vec<_> = c.ddns.iter().filter(|d| d.provider == "rfc2136").collect();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].record.as_str(), r[1].record.as_str()), ("A", "AAAA"));
        assert_eq!((r[0].algorithm.as_str(), r[0].ttl, r[0].secret.as_str(), r[0].extra.as_str()), ("hmac-md5", 120, "192.0.2.53", "dyn.example.test"));
        assert!(r[0].enabled && validate_ddns(r[0]).is_empty(), "{:?}", validate_ddns(r[0]));
        assert_eq!(r[0].source, "lan");
        assert_eq!(pf_ddns_type("dynv6"), Some(("dynv6", false)));
        assert_eq!(pf_ddns_type("dynv6-v6"), Some(("dynv6", true)));
    }

    #[test]
    fn link_local_dns_servers() {
        // Not handed out by a DHCPv6 server and more than one LAN: no interface to give it.
        let (c, notes) = run();
        assert!(!c.system.dns_servers.iter().any(|d| d.starts_with("fe80")));
        assert!(notes.iter().any(|n| n.msg.contains("fe80::1:2:3:4 is a link-local address with no interface")));
        // The LAN's DHCPv6 server hands it out: imported on that interface.
        let xml = SAMPLE.replace("<dnsserver>fe80::53</dnsserver>", "<dnsserver>fe80::53</dnsserver><dnsserver>FE80::1:2:3:4</dnsserver>");
        let (c, _) = import(&xml, &opts()).unwrap();
        assert_eq!(c.system.dns_servers, vec!["9.9.9.9", "fe80::1:2:3:4%lan"]);
        assert!(crate::model::validate(&c).iter().all(|e| !e.contains("DNS server")), "{:?}", crate::model::validate(&c));
        // The resolver gets the device, not the interface id.
        let lan = c.iface("lan").unwrap().device.clone();
        let p: crate::dnswatch::Policy = serde_json::from_str(&crate::confgen::misc::dns_policy(&c)).unwrap();
        assert_eq!(p.manual, vec!["9.9.9.9".to_string(), format!("fe80::1:2:3:4%{lan}")]);
    }

    #[test]
    fn dns_upstream() {
        let (c, _) = run();
        assert_eq!(c.dns.upstream, "plain");
        let tls = SAMPLE
            .replace("<unbound><dnssec></dnssec></unbound>", "<unbound><enable/><forwarding/><forward_tls_upstream/></unbound>")
            .replace("<dnsserver>9.9.9.9</dnsserver>", "<dnsserver>9.9.9.9</dnsserver><dns1host>dns.quad9.net</dns1host>");
        let (c, _) = import(&tls, &opts()).unwrap();
        assert_eq!(c.dns.upstream, "tls");
        assert_eq!(c.dns.tls_servers[0], DotServer { address: "9.9.9.9".into(), name: "dns.quad9.net".into() });
        assert!(!c.dns.dnssec);
        let d = crate::confgen::dnsmasq::generate(&c);
        assert!(d.contains("no-resolv\nserver=127.0.0.1#5335\n") && !d.contains("resolv-file"));
        let res = SAMPLE.replace("<unbound><dnssec></dnssec></unbound>", "<unbound><enable/><dnssec/></unbound>");
        let (c, _) = import(&res, &opts()).unwrap();
        assert_eq!((c.dns.upstream.as_str(), c.dns.dnssec), ("resolver", true));
        assert!(crate::confgen::dnsmasq::generate(&c).contains("proxy-dnssec"));
        let u = crate::confgen::misc::unbound_conf(&c);
        assert!(u.contains("interface: 127.0.0.1@5335") && u.contains("trust-anchor-file: \"/usr/share/dns/root.key\""));
        let mut off = c.clone();
        off.dns.enabled = false;
        assert!(!validate_dns_upstream(&off.dns).is_empty());
    }

    #[test]
    fn url_alias() {
        let (c, _) = run();
        let a = c.alias("BlockList").unwrap();
        assert_eq!((a.kind.as_str(), a.entries.clone(), a.refresh_hours), ("url", vec!["https://example.test/list.txt".to_string()], 48));
        let s = crate::confgen::nft::generate(&c);
        assert!(s.contains("set a_BlockList_4 { type ipv4_addr; flags interval; auto-merge; }"));
        assert!(s.contains("meta nfproto ipv4 ip saddr @a_BlockList_4 counter drop comment \"Block list\""), "{s}");
        // Both families when the rule asks: the list is not known in advance.
        let mut both = c.clone();
        both.rules.iter_mut().find(|r| r.description == "Block list").unwrap().family = "inet46".into();
        assert!(crate::confgen::nft::generate(&both).contains("meta nfproto ipv6 ip6 saddr @a_BlockList_6 counter drop comment \"Block list\""));
        let mut g = c.clone();
        g.aliases.push(Alias { name: "Geo".into(), kind: "geoip".into(), entries: vec!["DE".into()], ..Alias::default() });
        let mut nested = g.clone();
        nested.aliases.push(Alias { name: "N".into(), kind: "network".into(), entries: vec!["Geo".into()], ..Alias::default() });
        assert!(validate_alias(&nested, nested.alias("N").unwrap()).iter().any(|e| e.contains("cannot be nested")));
        assert_eq!(g.geoip.urls("DE")[0], "https://www.ipdeny.com/ipblocks/data/aggregated/de-aggregated.zone");
    }

    #[test]
    fn nat_extras() {
        let (c, notes) = run();
        assert_eq!(c.nat.outbound_mode, "hybrid");
        let d: Vec<(&str, &str, &str)> = c.nat.outbound.iter().map(|o| (o.source.as_str(), o.destination.as_str(), o.translation.as_str())).collect();
        assert_eq!(d, [("10.40.0.0/24", "any", "203.0.113.50"), ("lan-net", "10.99.0.0/16", "none")]);
        assert!(notes.iter().any(|n| n.msg.contains("'Pool'") && n.msg.contains("not supported")));
        let o: Vec<(&str, &str)> = c.nat.one_to_one.iter().map(|o| (o.external.as_str(), o.internal.as_str())).collect();
        assert_eq!(o, [("198.51.100.10", "10.20.30.50"), ("198.51.100.16/28", "10.20.30.16/28")]);
        let s = crate::confgen::nft::generate(&c);
        assert!(s.contains("iifname \"ens18\" ip daddr 198.51.100.10 dnat ip to 10.20.30.50 comment \"1:1 Mail server\""), "{s}");
        assert!(s.contains("ip daddr 198.51.100.16/28 dnat ip prefix to ip daddr map { 198.51.100.16/28 : 10.20.30.16/28 }"));
        assert!(s.contains("oifname \"ens18\" ip saddr 10.20.30.16/28 snat ip prefix to ip saddr map { 10.20.30.16/28 : 198.51.100.16/28 }"));
        assert!(s.contains("oifname \"ens18\" meta nfproto ipv4 ip saddr 10.40.0.0/24 counter snat ip to 203.0.113.50 comment \"Guests out a second address\""));
        assert!(s.contains("ip daddr 10.99.0.0/16 counter accept comment \"No NAT to partner\""));
        // Hybrid: automatic NAT follows the manual rules.
        let (m, a) = (s.find("No NAT to partner").unwrap(), s.find("masquerade comment \"Outbound NAT\"").unwrap());
        assert!(m < a);
        let mut man = c.clone();
        man.nat.outbound_mode = "manual".into();
        assert!(!crate::confgen::nft::generate(&man).contains("masquerade comment \"Outbound NAT\""));
    }

    #[test]
    fn filter_extras() {
        let (c, notes) = run();
        let sc = &c.schedules[0];
        assert_eq!(sc.name, "Work_hours");
        assert_eq!(sc.ranges.iter().map(TimeRange::text).collect::<Vec<_>>(), ["Mon-Fri 08:00-17:00", "Sat 10:00-24:00"]);
        assert!(notes.iter().any(|n| n.msg.contains("calendar dates")));
        let g = c.rules.iter().find(|r| r.description == "Guests to internet").unwrap();
        assert_eq!((g.schedule.as_str(), g.max_src_conn, g.max_src_rate.as_str()), ("Work_hours", 50, "20/10"));
        let f = c.rules.iter().find(|r| r.description == "No outbound SMTP").unwrap();
        assert!(f.is_floating());
        assert_eq!((f.interfaces.clone(), f.direction.as_str()), (vec!["wan".to_string()], "out"));
        assert!(!c.rules.iter().any(|r| r.description == "Not quick"));
        let opt1: Vec<&str> = c.rules.iter().filter(|r| r.interface == "opt1").map(|r| r.description.as_str()).collect();
        assert_eq!(opt1, ["Guest rules", "Keep guests out of LAN", "Guest DNS", "Internet", "Guests to internet"]);
        let fl: Vec<&str> = c.rules.iter().filter(|r| r.is_floating()).map(|r| r.description.as_str()).collect();
        assert_eq!(fl, ["Mail", "No outbound SMTP"]);
        assert!(crate::model::validate(&c).is_empty(), "{:?}", crate::model::validate(&c));
    }

    #[test]
    fn remote_syslog() {
        let (c, notes) = run();
        let r = &c.logging.remote;
        assert!(r.enabled);
        assert_eq!(r.servers, ["192.0.2.50", "logs.example.net:5140"]);
        assert_eq!((r.protocol.as_str(), r.format.as_str()), ("udp", "rfc5424"));
        assert_eq!(r.sources, ["firewall", "dhcp"]);
        assert_eq!(r.source, "lan");
        assert!(notes.iter().any(|n| n.msg.contains("VPN events")));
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
