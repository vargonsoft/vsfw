//! nftables ruleset:
//! - default deny inbound on every interface; rules are per interface, first match wins
//! - an interface's rules apply both to traffic to the firewall and through it
//! - "block private networks" / "block bogons" are checked first where enabled
//! - the main LAN gets an anti-lockout rule for SSH and the web UI
//! - automatic outbound NAT (masquerade) for every LAN network out of every WAN
//! - aliases become nftables sets
//!
//! Everything lives in one table, `inet vsfw`, which is replaced atomically on
//! each load, so other tables on the host are left alone.

use super::{HEADER, q};
use crate::model::*;
use std::fmt::Write;

const BOGONS_V4: &str = "0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 192.0.0.0/24, 192.0.2.0/24, \
198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3";
const BOGONS_V6: &str = "::ffff:0:0/96, 100::/64, 2001:db8::/32, 3ffe::/16, fec0::/10";
const PRIVATE_V4: &str = "10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16";
const PRIVATE_V6: &str = "fc00::/7";

#[derive(Clone, Copy, PartialEq)]
enum Fam {
    V4,
    V6,
}

impl Fam {
    fn nfproto(self) -> &'static str {
        match self {
            Fam::V4 => "meta nfproto ipv4",
            Fam::V6 => "meta nfproto ipv6",
        }
    }
    fn ip(self) -> &'static str {
        match self {
            Fam::V4 => "ip",
            Fam::V6 => "ip6",
        }
    }
    fn suffix(self) -> &'static str {
        match self {
            Fam::V4 => "4",
            Fam::V6 => "6",
        }
    }
}

#[derive(Clone, Copy)]
enum Dir {
    Src,
    Dst,
}

/// nftables set names for an alias.
fn alias_set(name: &str, fam: Fam) -> String {
    format!("a_{name}_{}", fam.suffix())
}
fn port_set(name: &str) -> String {
    format!("a_{name}_p")
}

/// Expanded alias entries for one family.
fn alias_entries(c: &Config, name: &str, fam: Fam) -> Vec<String> {
    c.expand_alias(name)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| match fam {
            Fam::V4 => is_v4_spec(e),
            Fam::V6 => is_v6_spec(e),
        })
        .collect()
}

/// Match expression for an address spec, or Err if it can't apply to this family.
fn addr_match(spec: &str, dir: Dir, fam: Fam, c: &Config) -> Result<Option<String>, ()> {
    let (sd, io, fib) = match dir {
        Dir::Src => ("saddr", "iifname", "fib saddr type local"),
        Dir::Dst => ("daddr", "oifname", "fib daddr type local"),
    };
    let ip = fam.ip();
    Ok(match parse_addr(spec).ok_or(())? {
        Addr::Any => None,
        Addr::SelfAddr => Some(fib.into()),
        Addr::Net(id) => {
            let i = c.iface(id).ok_or(())?;
            match fam {
                Fam::V4 if i.net4().is_some() => Some(format!("ip {sd} {}", i.net4().unwrap())),
                Fam::V6 if is_cidr6(&i.ipv6) => Some(format!("ip6 {sd} {}", i.ipv6)),
                // Dynamic addresses (DHCP, a tracked prefix) can change, so match by interface.
                _ => Some(format!("{io} \"{}\"", q(&i.device))),
            }
        }
        Addr::IfAddr(id) => {
            let i = c.iface(id).ok_or(())?;
            match (fam, i.ip4(), i.ipv6.split_once('/')) {
                (Fam::V4, Some(a), _) => Some(format!("ip {sd} {a}")),
                (Fam::V6, _, Some((a, _))) if is_ipv6(a) => Some(format!("ip6 {sd} {a}")),
                _ => Some(fib.into()),
            }
        }
        Addr::V4(s) => {
            if fam != Fam::V4 {
                return Err(());
            }
            Some(format!("ip {sd} {s}"))
        }
        Addr::V6(s) => {
            if fam != Fam::V6 {
                return Err(());
            }
            Some(format!("ip6 {sd} {s}"))
        }
        Addr::Alias(name) => {
            // Downloaded lists can hold either family.
            if !c.alias(name).is_some_and(Alias::is_dynamic) && alias_entries(c, name, fam).is_empty() {
                return Err(());
            }
            Some(format!("{ip} {sd} @{}", alias_set(name, fam)))
        }
    })
}

fn port_match(spec: &str, dir: &str, c: &Config) -> Option<String> {
    if spec.is_empty() {
        None
    } else if c.alias(spec).is_some() {
        Some(format!("th {dir} @{}", port_set(spec)))
    } else {
        Some(format!("th {dir} {spec}"))
    }
}

fn proto_match(proto: &str, fam: Fam) -> Option<&'static str> {
    match (proto, fam) {
        ("tcp", _) => Some("meta l4proto tcp"),
        ("udp", _) => Some("meta l4proto udp"),
        ("tcp/udp", _) => Some("meta l4proto { tcp, udp }"),
        ("icmp", Fam::V4) => Some("meta l4proto icmp"),
        ("icmp", Fam::V6) => Some("meta l4proto ipv6-icmp"),
        _ => None,
    }
}

fn verdict(action: &str) -> &'static str {
    match action {
        "pass" => "accept",
        "reject" => "reject",
        _ => "drop",
    }
}

/// What one rule adds to the ruleset.
#[derive(Default)]
struct Parts {
    /// Lines in the rule's chain.
    lines: Vec<String>,
    /// Set declarations (connection limits).
    sets: Vec<String>,
    /// A scheduled rule's own chain: its name and the lines it holds while active.
    sched: Option<(String, Vec<String>)>,
}

/// One firewall rule becomes one nft rule per address family. `prefix` is an
/// extra match (floating rules: the interfaces), `sfx` keeps names apart.
fn rule_parts(r: &Rule, idx: usize, c: &Config, prefix: &str, sfx: &str) -> Parts {
    let label = if r.description.is_empty() { format!("rule {}", idx + 1) } else { r.description.clone() };
    let mut p = Parts::default();
    if r.is_separator() {
        return p;
    }
    if !r.enabled {
        p.lines.push(format!("# disabled: {}", q(&label)));
        return p;
    }
    let fams: &[Fam] = match r.family.as_str() {
        "inet6" => &[Fam::V6],
        "inet46" => &[Fam::V4, Fam::V6],
        _ => &[Fam::V4],
    };
    let mut tail = vec!["counter".to_string()];
    if r.log {
        tail.push(format!("log prefix \"vsfw rule {}: \"", idx + 1));
    }
    tail.push(verdict(&r.action).into());
    tail.push(format!("comment \"{}\"", q(&label)));
    let tail = tail.join(" ");
    let chain = format!("sched_{}{sfx}", idx + 1);
    let mut inner = vec![];
    for &fam in fams {
        let (Ok(s), Ok(d)) = (addr_match(&r.source, Dir::Src, fam, c), addr_match(&r.destination, Dir::Dst, fam, c)) else {
            continue; // no address of this family to match
        };
        let mut m = vec![fam.nfproto().to_string()];
        if !prefix.is_empty() {
            m.push(prefix.to_string());
        }
        m.extend(s);
        m.extend(d);
        m.extend(proto_match(&r.protocol, fam).map(String::from));
        m.extend(port_match(&r.source_port, "sport", c));
        m.extend(port_match(&r.destination_port, "dport", c));
        let m = m.join(" ");
        // Connection limits: drop new connections over a limit before the rule allows them.
        let (ip, typ) = (fam.ip(), if fam == Fam::V4 { "ipv4_addr" } else { "ipv6_addr" });
        let mut limits = vec![];
        if r.max_src_conn > 0 {
            let set = format!("lim_{}{sfx}_{}", idx + 1, fam.suffix());
            p.sets.push(format!("set {set} {{ type {typ}; size 65535; flags dynamic; }}"));
            limits.push(format!(
                "{} ct state new add @{set} {{ {ip} saddr ct count over {} }} counter drop comment \"{}: connections per source\"",
                fam.nfproto(),
                r.max_src_conn,
                q(&label)
            ));
        }
        if let Some((n, secs)) = parse_rate(&r.max_src_rate) {
            let set = format!("rate_{}{sfx}_{}", idx + 1, fam.suffix());
            p.sets.push(format!("set {set} {{ type {typ}; size 65535; flags dynamic,timeout; timeout 1h; }}"));
            // N per S seconds: a bucket of N refilled at N/S per second.
            let per_hour = (u64::from(n) * 3600).div_ceil(u64::from(secs)).max(1);
            limits.push(format!(
                "{} ct state new update @{set} {{ {ip} saddr limit rate over {per_hour}/hour burst {n} packets }} counter drop comment \"{}: new connections per source\"",
                fam.nfproto(),
                q(&label)
            ));
        }
        if r.max_states > 0 {
            limits.push(format!("ct state new ct count over {} counter drop comment \"{}: connections in total\"", r.max_states, q(&label)));
        }
        if r.schedule.is_empty() {
            for l in &limits {
                p.lines.push(format!("{m} {l}"));
            }
            p.lines.push(format!("{m} {tail}"));
        } else {
            p.lines.push(format!("{m} jump {chain} comment \"{} (schedule {})\"", q(&label), r.schedule));
            inner.extend(limits);
        }
    }
    if p.lines.is_empty() {
        p.lines.push(format!("# skipped (no addresses of this family): {}", q(&label)));
    } else if !r.schedule.is_empty() {
        inner.push(tail);
        p.sched = Some((chain, inner));
    }
    p
}

/// Device match for a floating rule's interfaces ("" = every interface).
fn floating_devs(c: &Config, r: &Rule, io: &str) -> Option<String> {
    if r.interfaces.is_empty() {
        return Some(String::new());
    }
    let devs: Vec<String> = r.interfaces.iter().filter_map(|id| c.iface(id).filter(|i| i.enabled)).map(|i| i.device.clone()).collect();
    (!devs.is_empty()).then(|| format!("{io} {}", dev_set(&devs)))
}

/// Every rule's parts, by chain: (chain, parts).
fn all_parts(c: &Config) -> Vec<(String, Parts)> {
    let mut out = vec![];
    for (n, r) in c.rules.iter().enumerate() {
        if r.is_floating() {
            for (dir, io, chain) in [("in", "iifname", "float_in"), ("out", "oifname", "float_out")] {
                if r.direction != dir && r.direction != "any" {
                    continue;
                }
                let sfx = if dir == "out" { "_out" } else { "" };
                let parts = match floating_devs(c, r, io) {
                    Some(pre) => rule_parts(r, n, c, &pre, sfx),
                    None => Parts { lines: vec![format!("# no enabled interface: {}", q(&r.description))], ..Default::default() },
                };
                out.push((chain.to_string(), parts));
            }
        } else if c.iface(&r.interface).is_some_and(|i| i.enabled) {
            out.push((format!("rules_{}", r.interface), rule_parts(r, n, c, "", "")));
        }
    }
    out
}

fn has_floating(c: &Config) -> bool {
    c.rules.iter().any(|r| r.is_floating() && !r.is_separator())
}

/// The scheduled rules' chains and what each holds while its schedule is active.
pub fn schedule_chains(c: &Config) -> Vec<crate::schedules::Chain> {
    let mut out = vec![];
    for (n, r) in c.rules.iter().enumerate() {
        if r.schedule.is_empty() {
            continue;
        }
        for p in all_parts_of(c, n, r) {
            if let Some((chain, lines)) = p.sched {
                out.push(crate::schedules::Chain { chain, schedule: r.schedule.clone(), lines });
            }
        }
    }
    out
}

fn all_parts_of(c: &Config, n: usize, r: &Rule) -> Vec<Parts> {
    if r.is_floating() {
        let mut v = vec![];
        for (dir, io) in [("in", "iifname"), ("out", "oifname")] {
            if r.direction == dir || r.direction == "any" {
                if let Some(pre) = floating_devs(c, r, io) {
                    v.push(rule_parts(r, n, c, &pre, if dir == "out" { "_out" } else { "" }));
                }
            }
        }
        v
    } else if c.iface(&r.interface).is_some_and(|i| i.enabled) {
        vec![rule_parts(r, n, c, "", "")]
    } else {
        vec![]
    }
}

fn mgmt_ports(c: &Config) -> String {
    let mut p = vec![c.management.webui_port.to_string()];
    if c.management.ssh {
        p.insert(0, "22".into());
    }
    format!("{{ {} }}", p.join(", "))
}

fn set_line(name: &str, ty: &str, els: &[String]) -> String {
    if els.is_empty() {
        format!("set {name} {{ type {ty}; flags interval; }}")
    } else {
        format!("set {name} {{ type {ty}; flags interval; auto-merge; elements = {{ {} }} }}", els.join(", "))
    }
}

/// Source match for a port forward (any, an IPv4 address/network, or an alias).
fn fwd_src(p: &PortForward, c: &Config) -> String {
    if p.source == "any" {
        String::new()
    } else if c.alias(&p.source).is_some() {
        format!(" ip saddr @{}", alias_set(&p.source, Fam::V4))
    } else {
        format!(" ip saddr {}", p.source)
    }
}

fn dev_set(devs: &[String]) -> String {
    let quoted: Vec<String> = devs.iter().map(|d| format!("\"{}\"", q(d))).collect();
    if quoted.len() == 1 { quoted[0].clone() } else { format!("{{ {} }}", quoted.join(", ")) }
}

/// Connection mark of reflected port forward connections ("RF").
const REFLECT_MARK: &str = "0x5246";

pub fn wan_addr_set(id: &str) -> String {
    format!("wan_addr_{id}")
}

fn reflecting(c: &Config) -> bool {
    c.nat.port_forwards.iter().any(|p| p.enabled && p.reflection && c.iface(&p.interface).is_some_and(|i| i.enabled)) && c.lans().next().is_some()
}

/// "to 10.0.0.5" for one address; a prefix map for a network.
fn nat_to(from: &str, to: &str, field: &str) -> String {
    if is_ipv4(to) { format!("to {to}") } else { format!("prefix to ip {field} map {{ {from} : {to} }}") }
}

/// A 1:1 mapping's WAN device and remote-address match ("" for any), if it applies.
/// `dir`: Src for inbound (the remote is the source), Dst for outbound.
fn one_to_one_parts(c: &Config, o: &OneToOne, dir: Dir) -> Option<(String, String)> {
    let i = c.iface(&o.interface).filter(|i| i.enabled && o.enabled)?;
    let rem = addr_match(&o.destination, dir, Fam::V4, c).ok()?;
    Some((q(&i.device), rem.map(|m| format!(" {m}")).unwrap_or_default()))
}

/// One manual outbound NAT rule.
fn outbound_line(c: &Config, o: &OutboundNat) -> String {
    let label = q(&o.description);
    let Some(i) = c.iface(&o.interface).filter(|i| i.enabled) else { return format!("# interface off: {label}") };
    if !o.enabled {
        return format!("# disabled: {label}");
    }
    let (Ok(s), Ok(d)) = (addr_match(&o.source, Dir::Src, Fam::V4, c), addr_match(&o.destination, Dir::Dst, Fam::V4, c)) else {
        return format!("# skipped (no IPv4 addresses): {label}");
    };
    let mut m = vec![format!("oifname \"{}\" meta nfproto ipv4", q(&i.device))];
    m.extend(s);
    m.extend(d);
    m.extend(proto_match(&o.protocol, Fam::V4).map(String::from));
    m.extend(port_match(&o.destination_port, "dport", c));
    m.push("counter".into());
    m.push(match o.translation.as_str() {
        "interface" => "masquerade".into(),
        "none" => "accept".into(),
        ip => format!("snat ip to {ip}"),
    });
    m.push(format!("comment \"{label}\""));
    m.join(" ")
}

pub fn generate(c: &Config) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }

    let mut active: Vec<&Interface> = c.active().collect();
    // VPN > Tailscale: the tailnet is one more interface with rules of its own.
    if c.tailscale.enabled && !active.iter().any(|i| i.id == crate::model::TAILSCALE_ID) {
        active.push(crate::model::tailscale_iface());
    }
    let wans: Vec<&Interface> = c.wans().collect();
    let wan_devs: Vec<String> = wans.iter().map(|w| w.device.clone()).collect();
    let mgmt_lan = c.mgmt_lan().map(|i| i.id.clone());
    let mgmt4: Vec<String> = c.management.wan_allow_from.iter().filter(|a| is_v4_spec(a)).cloned().collect();
    let mgmt6: Vec<String> = c.management.wan_allow_from.iter().filter(|a| is_v6_spec(a)).cloned().collect();
    let ports = mgmt_ports(c);

    l!("#!/usr/sbin/nft -f");
    l!("# {HEADER}");
    for i in &active {
        l!("# {} ({}) = {}{}", i.label(), i.id, i.device, if i.is_wan() { ", WAN" } else { "" });
    }
    l!("");
    l!("table inet vsfw");
    l!("delete table inet vsfw");
    l!("");
    l!("table inet vsfw {{");

    // --- sets
    l!("\tset bogons_v4 {{ type ipv4_addr; flags interval; elements = {{ {BOGONS_V4} }} }}");
    l!("\tset bogons_v6 {{ type ipv6_addr; flags interval; elements = {{ {BOGONS_V6} }} }}");
    l!("\tset private_v4 {{ type ipv4_addr; flags interval; elements = {{ {PRIVATE_V4} }} }}");
    l!("\tset private_v6 {{ type ipv6_addr; flags interval; elements = {{ {PRIVATE_V6} }} }}");
    l!("\t{}", set_line("mgmt_v4", "ipv4_addr", &mgmt4));
    l!("\t{}", set_line("mgmt_v6", "ipv6_addr", &mgmt6));
    // A WAN's own IPv4 address, for NAT reflection. Static: here; DHCP: kept current by vsfw-dnswatch.
    for w in &wans {
        let addr: Vec<String> = parse_cidr4(&w.ipv4).map(|(a, _)| vec![a.to_string()]).unwrap_or_default();
        l!("\t{}", set_line(&wan_addr_set(&w.id), "ipv4_addr", &addr));
    }
    if !c.aliases.is_empty() {
        l!("");
        l!("\t# Firewall > Aliases");
    }
    for a in &c.aliases {
        if a.is_dynamic() {
            // Filled by vsfw-tables.
            l!("\tset {} {{ type ipv4_addr; flags interval; auto-merge; }}", alias_set(&a.name, Fam::V4));
            l!("\tset {} {{ type ipv6_addr; flags interval; auto-merge; }}", alias_set(&a.name, Fam::V6));
        } else if a.kind == "port" {
            l!("\t{}", set_line(&port_set(&a.name), "inet_service", &c.expand_alias(&a.name).unwrap_or_default()));
        } else {
            l!("\t{}", set_line(&alias_set(&a.name, Fam::V4), "ipv4_addr", &alias_entries(c, &a.name, Fam::V4)));
            l!("\t{}", set_line(&alias_set(&a.name, Fam::V6), "ipv6_addr", &alias_entries(c, &a.name, Fam::V6)));
        }
    }
    l!("");

    // --- user rules: floating, then per interface
    let parts = all_parts(c);
    let sets: Vec<&String> = parts.iter().flat_map(|(_, p)| &p.sets).collect();
    if !sets.is_empty() {
        l!("\t# Connection limits of rules");
        for set in sets {
            l!("\t{set}");
        }
        l!("");
    }
    let mut chains: Vec<(String, String)> = vec![];
    if has_floating(c) {
        chains.push(("float_in".into(), "Firewall > Rules > Floating (inbound)".into()));
        chains.push(("float_out".into(), "Firewall > Rules > Floating (outbound)".into()));
    }
    chains.extend(active.iter().map(|i| (format!("rules_{}", i.id), format!("Firewall > Rules > {}", i.label()))));
    for (chain, title) in &chains {
        l!("\t# {title}");
        l!("\tchain {chain} {{");
        for (_, p) in parts.iter().filter(|(ch, _)| ch == chain) {
            for line in &p.lines {
                l!("\t\t{line}");
            }
        }
        l!("\t}}");
        l!("");
    }
    let sched: Vec<&String> = parts.iter().filter_map(|(_, p)| p.sched.as_ref().map(|(ch, _)| ch)).collect();
    if !sched.is_empty() {
        l!("\t# Scheduled rules: vsfw-schedules fills these while their schedule is active.");
        for ch in sched {
            l!("\tchain {ch} {{");
            l!("\t}}");
        }
        l!("");
    }

    // --- UPnP hook chains (miniupnpd adds its mappings here)
    if c.upnp.enabled {
        l!("\t# miniupnpd manages these three chains");
        l!("\tchain upnp_forward {{");
        l!("\t}}");
        l!("\tchain upnp_prerouting {{");
        l!("\t}}");
        l!("\tchain upnp_postrouting {{");
        l!("\t}}");
        l!("");
    }

    let log_limit = c.logging.protect.then(|| format!("limit rate {}/second burst {} packets", c.logging.rate.max(1), c.logging.rate.max(1) * 2));
    for i in &active {
        let id = &i.id;
        let protect = i.block_private || i.block_bogons;
        if protect {
            l!("\tchain protect_{id} {{");
            if i.block_private {
                if let Some(lim) = &log_limit {
                    l!("\t\tip saddr @private_v4 {lim} log prefix \"vsfw private: \"");
                    l!("\t\tip6 saddr @private_v6 {lim} log prefix \"vsfw private: \"");
                }
                l!("\t\tip saddr @private_v4 counter drop comment \"Block private networks\"");
                l!("\t\tip6 saddr @private_v6 counter drop comment \"Block private networks\"");
            }
            if i.block_bogons {
                if let Some(lim) = &log_limit {
                    l!("\t\tip saddr @bogons_v4 {lim} log prefix \"vsfw bogon: \"");
                    l!("\t\tip6 saddr @bogons_v6 {lim} log prefix \"vsfw bogon: \"");
                }
                l!("\t\tip saddr @bogons_v4 counter drop comment \"Block bogon networks\"");
                l!("\t\tip6 saddr @bogons_v6 counter drop comment \"Block bogon networks\"");
            }
            l!("\t}}");
            l!("");
        }

        // Traffic to the firewall itself.
        l!("\tchain in_{id} {{");
        if i.is_wan() {
            if i.ipv4 == "dhcp" {
                l!("\t\tudp sport 67 udp dport 68 accept comment \"DHCP client\"");
            }
            if i.ipv6 == "dhcp6" {
                l!("\t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment \"DHCPv6 client\"");
            }
            let cert = &c.management.certificate;
            if cert.source == "acme" && cert.acme.challenge == "http" {
                l!("\t\ttcp dport 80 accept comment \"ACME HTTP-01 validation (answered only while a certificate is requested)\"");
            }
            if c.tailscale.enabled && c.tailscale.direct_port {
                l!("\t\tudp dport {} accept comment \"Tailscale direct connections\"", crate::model::TAILSCALE_PORT);
            }
            if !mgmt4.is_empty() {
                l!("\t\tip saddr @mgmt_v4 tcp dport {ports} accept comment \"Management access from WAN\"");
            }
            if !mgmt6.is_empty() {
                l!("\t\tip6 saddr @mgmt_v6 tcp dport {ports} accept comment \"Management access from WAN\"");
            }
        } else {
            if mgmt_lan.as_deref() == Some(id) {
                l!("\t\ttcp dport {ports} accept comment \"Anti-lockout rule\"");
            }
            if c.dhcp4_for(id).is_some_and(|d| d.enabled) {
                l!("\t\tudp dport 67 accept comment \"DHCP server\"");
            }
            if c.has_ipv6_prefix(i) && c.dhcp6_for(id).is_some_and(|d| d.enabled) {
                l!("\t\tudp dport 547 accept comment \"DHCPv6 server\"");
            }
            if c.ntp.enabled && c.ntp.serve.iter().any(|s| s == id) {
                l!("\t\tudp dport 123 accept comment \"NTP server\"");
            }
        }
        if protect {
            l!("\t\tjump protect_{id}");
        }
        l!("\t\tjump rules_{id}");
        l!("\t}}");
        l!("");

        // Traffic through the firewall.
        l!("\tchain fwd_{id} {{");
        if protect {
            l!("\t\tjump protect_{id}");
        }
        if !i.is_wan() && reflecting(c) {
            l!("\t\tct mark {REFLECT_MARK} accept comment \"NAT reflection\"");
        }
        for p in c.nat.port_forwards.iter().filter(|p| p.enabled && p.interface == *id) {
            let port = if p.target_port.is_empty() { &p.dest_port } else { &p.target_port };
            let proto = proto_match(&p.protocol, Fam::V4).unwrap_or("meta l4proto tcp");
            l!(
                "\t\tmeta nfproto ipv4{} ip daddr {} {proto} th dport {port} ct status dnat counter accept comment \"NAT {}\"",
                fwd_src(p, c),
                p.target,
                q(&p.description)
            );
        }
        if c.upnp.enabled && c.upnp.ext_interface == *id {
            l!("\t\tjump upnp_forward");
        }
        l!("\t\tjump rules_{id}");
        l!("\t}}");
        l!("");
    }

    // --- base chains
    l!("\tchain input {{");
    l!("\t\ttype filter hook input priority filter; policy drop;");
    l!("\t\tct state established,related accept");
    l!("\t\tct state invalid drop");
    l!("\t\tiifname \"lo\" accept");
    l!(
        "\t\ticmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit, packet-too-big, destination-unreachable, time-exceeded, parameter-problem }} accept comment \"IPv6 essentials\""
    );
    l!("\t\ticmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept");
    if has_floating(c) {
        l!("\t\tjump float_in");
    }
    for i in &active {
        l!("\t\tiifname \"{}\" jump in_{}", q(&i.device), i.id);
    }
    l!("\t\tcounter comment \"Default deny\"");
    if c.logging.default_deny {
        // Broadcast and multicast chatter (discovery protocols) would drown out the rest.
        l!("\t\tmeta pkttype host limit rate {}/second burst {} packets log prefix \"vsfw deny: \"", c.logging.rate.max(1), c.logging.rate.max(1) * 2);
    }
    l!("\t}}");
    l!("");
    l!("\tchain forward {{");
    l!("\t\ttype filter hook forward priority filter; policy drop;");
    l!("\t\tct state established,related accept");
    l!("\t\tct state invalid drop");
    l!("\t\ticmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded, parameter-problem }} accept comment \"IPv6 essentials\"");
    if !wan_devs.is_empty() {
        l!("\t\toifname {} tcp flags syn tcp option maxseg size set rt mtu comment \"MSS clamping\"", dev_set(&wan_devs));
    }
    if has_floating(c) {
        l!("\t\tjump float_in");
        l!("\t\tjump float_out");
    }
    for i in &active {
        l!("\t\tiifname \"{}\" jump fwd_{}", q(&i.device), i.id);
    }
    l!("\t\tcounter comment \"Default deny\"");
    if c.logging.default_deny {
        // Broadcast and multicast chatter (discovery protocols) would drown out the rest.
        l!("\t\tmeta pkttype host limit rate {}/second burst {} packets log prefix \"vsfw deny: \"", c.logging.rate.max(1), c.logging.rate.max(1) * 2);
    }
    l!("\t}}");
    l!("");
    l!("\tchain output {{");
    l!("\t\ttype filter hook output priority filter; policy accept;");
    if has_floating(c) {
        l!("\t\tct state established,related accept");
        l!("\t\tjump float_out");
    }
    l!("\t}}");
    l!("");

    // --- NAT
    let lan_devs: Vec<String> = c.lans().map(|i| i.device.clone()).collect();
    l!("\tchain prerouting {{");
    l!("\t\ttype nat hook prerouting priority dstnat; policy accept;");
    for p in &c.nat.port_forwards {
        let label = q(&p.description);
        let Some(i) = c.iface(&p.interface).filter(|i| i.enabled) else {
            l!("\t\t# interface off: {label}");
            continue;
        };
        if !p.enabled {
            l!("\t\t# disabled: {label}");
            continue;
        }
        let proto = proto_match(&p.protocol, Fam::V4).unwrap_or("meta l4proto tcp");
        // Same ports (or none given): leave them alone. One target port: send everything there.
        // Validation rejects shifted ranges.
        let to = match port_range(&p.target_port) {
            Some((a, b)) if a == b && p.target_port != p.dest_port => format!("{}:{}", p.target, a),
            _ => p.target.clone(),
        };
        l!(
            "\t\tiifname \"{}\" meta nfproto ipv4{} fib daddr type local {proto} th dport {} dnat ip to {to} comment \"{label}\"",
            q(&i.device),
            fwd_src(p, c),
            p.dest_port
        );
        if p.reflection && !lan_devs.is_empty() {
            l!(
                "\t\tiifname {} ip daddr @{} {proto} th dport {} ct mark set {REFLECT_MARK} dnat ip to {to} comment \"NAT reflection: {label}\"",
                dev_set(&lan_devs),
                wan_addr_set(&i.id),
                p.dest_port
            );
        }
    }
    for o in &c.nat.one_to_one {
        if let Some((dev, rem)) = one_to_one_parts(c, o, Dir::Src) {
            l!("\t\tiifname \"{dev}\" ip daddr {}{rem} dnat ip {} comment \"1:1 {}\"", o.external, nat_to(&o.external, &o.internal, "daddr"), q(&o.description));
        }
    }
    if c.upnp.enabled {
        if let Some(w) = c.iface(&c.upnp.ext_interface) {
            l!("\t\tiifname \"{}\" jump upnp_prerouting", q(&w.device));
        }
    }
    l!("\t}}");
    l!("");
    l!("\tchain postrouting {{");
    l!("\t\ttype nat hook postrouting priority srcnat; policy accept;");
    if c.upnp.enabled {
        if let Some(w) = c.iface(&c.upnp.ext_interface) {
            l!("\t\toifname \"{}\" jump upnp_postrouting", q(&w.device));
        }
    }
    if reflecting(c) {
        l!("\t\tct mark {REFLECT_MARK} masquerade comment \"NAT reflection: replies return through the firewall\"");
    }
    for o in &c.nat.one_to_one {
        if let Some((dev, rem)) = one_to_one_parts(c, o, Dir::Dst) {
            l!("\t\toifname \"{dev}\" ip saddr {}{rem} snat ip {} comment \"1:1 {}\"", o.internal, nat_to(&o.internal, &o.external, "saddr"), q(&o.description));
        }
    }
    let mode = c.nat.outbound_mode.as_str();
    if mode == "manual" || mode == "hybrid" {
        for o in &c.nat.outbound {
            l!("\t\t{}", outbound_line(c, o));
        }
    }
    if c.tailscale.enabled && c.tailscale.exit_node && !wan_devs.is_empty() {
        let devs = dev_set(&wan_devs);
        l!("\t\toifname {devs} ip saddr {} masquerade comment \"Tailscale exit node\"", crate::model::TAILNET_V4);
        l!("\t\toifname {devs} ip6 saddr {} masquerade comment \"Tailscale exit node\"", crate::model::TAILNET_V6);
    }
    let lan_nets: Vec<String> = c.lans().filter_map(|i| i.net4()).collect();
    let nat_devs: Vec<String> = wans.iter().filter(|w| w.outbound_nat).map(|w| w.device.clone()).collect();
    if mode == "manual" {
        l!("\t\t# automatic outbound NAT off (manual mode)");
    } else if !lan_nets.is_empty() && !nat_devs.is_empty() {
        let nets = if lan_nets.len() == 1 { lan_nets[0].clone() } else { format!("{{ {} }}", lan_nets.join(", ")) };
        l!("\t\toifname {} ip saddr {nets} masquerade comment \"Outbound NAT\"", dev_set(&nat_devs));
    } else {
        l!("\t\t# outbound NAT disabled");
    }
    l!("\t}}");
    qos(&mut o, c, &wan_devs);
    l!("}}");
    usage_table(&mut o, &wan_devs);
    o
}

/// The connection mark that carries a QoS priority to the download side: the DSCP value
/// in the top 6 bits and a "valid" bit (tc's ctinfo action restores it on the WAN's
/// incoming packets). The low 24 bits are left alone (NAT reflection's mark).
pub fn qos_ct_mark(dscp: u8) -> u32 {
    (u32::from(dscp) << 26) | 0x0100_0000
}

/// Firewall > Traffic Shaper: priorities (DSCP and connection marks on traffic leaving
/// through a WAN, first match wins) and bandwidth limits (policing in forward). Rule
/// comments start "priority N:" / "limit Nd:" (download) / "limit Nu:" (upload), N the
/// entry's position in its list, for the counters on the status page.
fn qos(o: &mut String, c: &Config, wan_devs: &[String]) {
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    if wan_devs.is_empty() {
        return;
    }
    let w = dev_set(wan_devs);
    let any = |s: &str| if s.is_empty() { "any".to_string() } else { s.to_string() };
    let rules: Vec<(usize, &QosRule)> = c.qos.rules.iter().enumerate().filter(|(_, r)| r.enabled).map(|(n, r)| (n + 1, r)).collect();
    if !rules.is_empty() {
        l!("");
        l!("\t# Firewall > Traffic Shaper > Priorities");
        l!("\tchain qos_mark {{");
        l!("\t\ttype filter hook postrouting priority mangle; policy accept;");
        l!("\t\toifname {w} jump qos_rules");
        l!("\t}}");
        l!("\tchain qos_rules {{");
        for (n, r) in &rules {
            let Some(&(_, _, dscp)) = QOS_PRIORITIES.iter().find(|p| p.0 == r.priority) else { continue };
            for fam in [Fam::V4, Fam::V6] {
                let (Ok(local), Ok(remote)) = (addr_match(&any(&r.local), Dir::Src, fam, c), addr_match(&any(&r.remote), Dir::Dst, fam, c)) else { continue };
                let mut m: Vec<String> = vec![fam.nfproto().into()];
                m.extend(proto_match(&r.protocol, fam).map(String::from));
                m.extend(local);
                m.extend(remote);
                let set = format!("{} dscp set {dscp} ct mark set ct mark and 0x00ffffff or {:#010x} counter return comment \"priority {n}: {}\"", fam.ip(), qos_ct_mark(dscp), q(&r.description));
                // The port: the remote service's (connections from the LAN), or a forwarded service's on the LAN host.
                let ports: Vec<Option<String>> = if r.port.is_empty() { vec![None] } else { vec![port_match(&r.port, "dport", c), port_match(&r.port, "sport", c)] };
                for p in ports {
                    let mut m = m.clone();
                    m.extend(p);
                    l!("\t\t{} {set}", m.join(" "));
                }
            }
        }
        // Everything else: Normal, whatever the LAN device marked.
        l!("\t\tmeta nfproto ipv4 ip dscp set 0 ct mark set ct mark and 0x00ffffff or {:#010x}", qos_ct_mark(0));
        l!("\t\tmeta nfproto ipv6 ip6 dscp set 0 ct mark set ct mark and 0x00ffffff or {:#010x}", qos_ct_mark(0));
        l!("\t}}");
    }
    let limits: Vec<(usize, &BandwidthLimit)> = c.qos.limits.iter().enumerate().filter(|(_, l)| l.enabled).map(|(n, l)| (n + 1, l)).collect();
    if limits.is_empty() {
        return;
    }
    l!("");
    l!("\t# Firewall > Traffic Shaper > Limits");
    let rate = |kbit: u32| u64::from(kbit) * 125;
    // A burst of 0.2 s at the rate (at least 32 kB), so TCP reaches the limit.
    let burst = |kbit: u32| (rate(kbit) / 5).max(32_000);
    let mut lines = vec![];
    for (n, lim) in &limits {
        for (d, kbit, io, dir, key) in [("d", lim.download_kbit, "iifname", Dir::Dst, "daddr"), ("u", lim.upload_kbit, "oifname", Dir::Src, "saddr")] {
            if kbit == 0 {
                continue;
            }
            let obj = format!("qlim{n}_{d}");
            if !lim.per_host {
                l!("\tlimit {obj} {{ rate over {} bytes/second burst {} bytes }}", rate(kbit), burst(kbit));
            }
            for fam in [Fam::V4, Fam::V6] {
                let Ok(m) = addr_match(&any(&lim.target), dir, fam, c) else { continue };
                let m = m.map(|m| format!(" {m}")).unwrap_or_default();
                let what = if lim.per_host {
                    let set = format!("{obj}{}", fam.suffix());
                    let ty = if fam == Fam::V4 { "ipv4_addr" } else { "ipv6_addr" };
                    l!("\tset {set} {{ type {ty}; size 65535; flags dynamic,timeout; timeout 1m; }}");
                    format!("update @{set} {{ {} {key} limit rate over {} bytes/second burst {} bytes }}", fam.ip(), rate(kbit), burst(kbit))
                } else {
                    format!("limit name \"{obj}\"")
                };
                lines.push(format!("{io} {w} {}{m} {what} counter drop comment \"limit {n}{d}: {}\"", fam.nfproto(), q(&lim.description)));
            }
        }
    }
    l!("\tchain qos_limit {{");
    l!("\t\ttype filter hook forward priority -5; policy accept;");
    for line in lines {
        l!("\t\t{line}");
    }
    l!("\t}}");
}

/// Status > Client Usage: bytes per client address to and from the internet (src/usage.rs).
/// A table of its own that an apply does not delete, so the counters survive it: the
/// sets are declared the same way each time (keeping their contents), the chain is
/// emptied and filled again. The vsfw-usage service reads and zeroes the counters.
fn usage_table(o: &mut String, wan_devs: &[String]) {
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    let t = crate::usage::TABLE;
    l!("");
    l!("# Client usage counters (Status > Client Usage)");
    l!("table inet {t} {{");
    for (set, _) in crate::usage::SETS {
        let ty = if set.ends_with('4') { "ipv4_addr" } else { "ipv6_addr" };
        l!("\tset {set} {{ type {ty}; size 65535; flags dynamic,timeout; timeout 2h; counter; }}");
    }
    l!("\tchain tally {{ type filter hook forward priority -10; policy accept; }}");
    l!("}}");
    l!("flush chain inet {t} tally");
    if !wan_devs.is_empty() {
        let w = dev_set(wan_devs);
        l!("table inet {t} {{");
        l!("\tchain tally {{");
        // Forwarded traffic only: uploads before outbound NAT, downloads after it is undone.
        l!("\t\toifname {w} update @tx4 {{ ip saddr }}");
        l!("\t\toifname {w} update @tx6 {{ ip6 saddr }}");
        l!("\t\tiifname {w} update @rx4 {{ ip daddr }}");
        l!("\t\tiifname {w} update @rx6 {{ ip6 daddr }}");
        l!("\t}}");
        l!("}}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    #[test]
    fn extras() {
        let c = sample();
        let s = generate(&c);
        let n = c.rules.iter().position(|r| r.description == "Guests to internet").unwrap() + 1;
        // Scheduled: a jump to the rule's chain, which starts empty.
        assert!(s.contains(&format!("jump sched_{n} comment \"Guests to internet (schedule Work_hours)\"")), "{s}");
        assert!(s.contains(&format!("\tchain sched_{n} {{\n\t}}")));
        assert!(s.contains(&format!("set lim_{n}_4 {{ type ipv4_addr; size 65535; flags dynamic; }}")));
        let ch = schedule_chains(&c);
        assert_eq!(ch.len(), 1);
        assert_eq!(ch[0].lines.len(), 3, "{:?}", ch[0].lines);
        assert!(ch[0].lines[0].contains(&format!("add @lim_{n}_4 {{ ip saddr ct count over 50 }} counter drop")));
        assert!(ch[0].lines[1].contains("limit rate over 7200/hour burst 20 packets"));
        assert!(ch[0].lines[2].starts_with("counter accept"));
        // Floating, outbound on the WAN; separators produce nothing.
        assert!(s.contains("chain float_out {\n\t\tmeta nfproto ipv4 oifname \"ens18\" meta l4proto tcp th dport 25 counter drop comment \"No outbound SMTP\""), "{s}");
        assert!(s.contains("\t\tjump float_out\n"));
        assert!(!s.contains("Guest rules"));
    }

    #[test]
    fn ruleset_shape() {
        let s = generate(&sample());
        assert!(s.contains("chain rules_lan"));
        assert!(s.contains("chain rules_opt1"));
        assert!(!s.contains("chain rules_opt2"), "disabled interface");
        assert!(s.contains("meta nfproto ipv4 ip saddr 10.20.30.0/24 counter accept comment \"Default allow LAN to any rule\""));
        // A tracked IPv6 prefix is matched by interface.
        assert!(s.contains("meta nfproto ipv6 iifname \"ens19\" counter accept"));
        assert!(s.contains("iifname \"ens19.10\" jump in_opt1"));
        assert!(s.contains("ip saddr 10.40.0.0/24 ip daddr 10.20.30.0/24 counter drop comment \"Keep guests out of LAN\""));
        assert!(s.contains("ip daddr 10.40.0.1 meta l4proto { tcp, udp } th dport 53"));
        assert!(s.contains("dnat ip to 10.20.30.40 comment \"HTTPS to web\""));
        assert!(s.contains("ip daddr 10.20.30.40 meta l4proto tcp th dport 443 ct status dnat counter accept"));
        assert!(s.contains("# disabled: SSH"));
        assert!(s.contains("oifname \"ens18\" ip saddr { 10.20.30.0/24, 10.40.0.0/24 } masquerade"));
        assert!(s.contains("chain protect_wan"));
        assert!(s.contains("chain upnp_forward"));
        // Only the main LAN gets the anti-lockout rule.
        assert_eq!(s.matches("Anti-lockout rule").count(), 1);
    }

    #[test]
    fn aliases_become_sets() {
        let s = generate(&sample());
        assert!(s.contains("set a_Web_Ports_p { type inet_service; flags interval; auto-merge; elements = { 443, 80, 8000-8080 } }"));
        assert!(s.contains("set a_Trusted_4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.20.30.0/25, 10.20.30.40, 10.20.30.41 } }"));
        assert!(s.contains("ip saddr @a_Trusted_4 ip daddr @a_Web_Servers_4 meta l4proto tcp th dport @a_Web_Ports_p counter accept"));
    }

    #[test]
    fn outbound_nat_per_wan() {
        let mut c = sample();
        assert!(generate(&c).contains("masquerade"));
        for w in c.interfaces.iter_mut().filter(|i| i.is_wan()) {
            w.outbound_nat = false;
        }
        let s = generate(&c);
        assert!(!s.contains("comment \"Outbound NAT\""));
        // Reflection still masquerades, inside the LAN only.
        assert!(s.lines().filter(|l| l.contains("masquerade")).all(|l| l.contains("ct mark 0x5246")));
    }

    #[test]
    fn family_mismatch_is_skipped() {
        let mut c = sample();
        c.rules = vec![Rule { family: "inet6".into(), source: "10.0.0.0/8".into(), ..Default::default() }];
        assert!(generate(&c).contains("# skipped (no addresses of this family)"));
    }

    #[test]
    fn mgmt_access_comes_before_private_block() {
        let mut c = sample();
        c.management.wan_allow_from = vec!["192.168.50.0/24".into()];
        let s = generate(&c);
        let a = s.find("Management access from WAN").unwrap();
        let b = s.find("chain in_wan").unwrap();
        let j = s[b..].find("jump protect_wan").unwrap() + b;
        assert!(a < j);
    }

    #[test]
    fn log_prefixes() {
        let mut c = Config::default();
        c.rules.push(Rule { interface: "lan".into(), log: true, ..Rule::default() });
        let s = generate(&c);
        assert!(s.contains("meta pkttype host limit rate 10/second burst 20 packets log prefix \"vsfw deny: \""));
        assert!(s.contains("log prefix \"vsfw private: \""));
        assert!(s.contains(&format!("log prefix \"vsfw rule {}: \"", c.rules.len())));
        c.logging.default_deny = false;
        c.logging.protect = false;
        let s = generate(&c);
        assert!(!s.contains("vsfw deny") && !s.contains("vsfw private"));
    }

    #[test]
    fn qos_priorities_and_limits() {
        let mut c = sample();
        assert!(!generate(&c).contains("qos_"), "nothing without entries");
        c.qos.rules.push(QosRule { enabled: true, priority: "highest".into(), protocol: "udp".into(), port: "3478-3481".into(), description: "Calls".into(), ..Default::default() });
        c.qos.rules.push(QosRule { enabled: false, priority: "low".into(), description: "Off".into(), ..Default::default() });
        c.qos.rules.push(QosRule { enabled: true, priority: "low".into(), local: "10.20.30.50".into(), description: "Backup server".into(), ..Default::default() });
        c.qos.limits.push(BandwidthLimit { enabled: true, target: "lan-net".into(), per_host: true, download_kbit: 20000, upload_kbit: 0, description: "Each".into() });
        c.qos.limits.push(BandwidthLimit { enabled: true, target: "10.20.30.60".into(), per_host: false, download_kbit: 0, upload_kbit: 1000, description: "Shared".into() });
        let s = generate(&c);
        let wan = c.wans().next().unwrap().device.clone();
        assert!(s.contains(&format!("chain qos_mark {{\n\t\ttype filter hook postrouting priority mangle; policy accept;\n\t\toifname {{ \"{wan}\" }} jump qos_rules")) || s.contains(&format!("oifname \"{wan}\" jump qos_rules")), "{s}");
        // Both families, the port either way round; the third entry keeps its number.
        assert!(s.contains("meta nfproto ipv4 meta l4proto udp th dport 3478-3481 ip dscp set 46 ct mark set ct mark and 0x00ffffff or 0xb9000000 counter return comment \"priority 1: Calls\""), "{s}");
        assert!(s.contains("meta nfproto ipv6 meta l4proto udp th sport 3478-3481 ip6 dscp set 46"));
        assert!(s.contains("meta nfproto ipv4 ip saddr 10.20.30.50 ip dscp set 8 ct mark set ct mark and 0x00ffffff or 0x21000000 counter return comment \"priority 3: Backup server\""));
        assert!(!s.contains("priority 2:"));
        assert!(!s.contains("meta nfproto ipv6 ip6 saddr 10.20.30.50"), "an IPv4 host has no IPv6 line");
        assert!(s.contains("meta nfproto ipv4 ip dscp set 0 ct mark set ct mark and 0x00ffffff or 0x01000000\n"));
        // Limits: per host with a dynamic set, shared with a named limit; 20 Mbit/s = 2.5 MB/s.
        assert!(s.contains("set qlim1_d4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }"), "{}", &s[s.find("Limits").unwrap_or(0)..]);
        assert!(s.contains("update @qlim1_d4 { ip daddr limit rate over 2500000 bytes/second burst 500000 bytes } counter drop comment \"limit 1d: Each\""), "{s}");
        assert!(s.contains("limit qlim2_u { rate over 125000 bytes/second burst 32000 bytes }"));
        assert!(s.contains("meta nfproto ipv4 ip saddr 10.20.30.60 limit name \"qlim2_u\" counter drop comment \"limit 2u: Shared\""));
        assert!(s.contains("type filter hook forward priority -5; policy accept;"));
        assert_eq!(qos_ct_mark(34), 0x8900_0000);
    }

    #[test]
    fn tailscale_interface() {
        let mut c = sample();
        let off = generate(&c);
        assert!(!off.contains("tailscale0") && !off.contains("41641"));
        c.tailscale.enabled = true;
        c.tailscale.exit_node = true;
        c.rules.push(Rule { interface: "tailscale".into(), action: "pass".into(), description: "Tailnet to LAN".into(), destination: "lan".into(), ..Rule::default() });
        let s = generate(&c);
        assert!(s.contains("iifname \"tailscale0\" jump in_tailscale"), "{s}");
        assert!(s.contains("iifname \"tailscale0\" jump fwd_tailscale"));
        assert!(s.contains("chain rules_tailscale {\n\t\t"), "the rule lands in the tailnet's chain");
        assert!(s.contains("udp dport 41641 accept comment \"Tailscale direct connections\""));
        assert!(s.contains("ip saddr 100.64.0.0/10 masquerade comment \"Tailscale exit node\""));
        // Nothing else from the tailnet is let in: the chains end in the default deny.
        let ch = &s[s.find("chain in_tailscale").unwrap()..];
        assert_eq!(&ch[..ch.find('}').unwrap()], "chain in_tailscale {\n\t\tjump rules_tailscale\n\t");
        // The default rule: IPv4 and IPv6, from any tailnet device to anywhere.
        c.rules.push(crate::model::default_tailnet_rule());
        let d = generate(&c);
        let l: Vec<&str> = d.lines().filter(|l| l.contains("Default allow tailnet to any rule")).map(str::trim).collect();
        let want = |v: &str| format!("meta nfproto {v} counter accept comment \"Default allow tailnet to any rule\"");
        assert_eq!(l, [want("ipv4"), want("ipv6")]);
        c.tailscale.exit_node = false;
        c.tailscale.direct_port = false;
        let s = generate(&c);
        assert!(!s.contains("Tailscale exit node") && !s.contains("41641"));
    }

    #[test]
    fn nat_reflection() {
        let mut c = Config::default();
        c.interfaces[1].ipv4 = "10.0.0.1/24".into();
        c.nat.port_forwards.push(PortForward { dest_port: "443".into(), target: "10.0.0.5".into(), ..Default::default() });
        let s = generate(&c);
        assert!(s.contains("set wan_addr_wan { type ipv4_addr;"));
        assert!(s.contains("iifname \"eth1\" ip daddr @wan_addr_wan meta l4proto tcp th dport 443 ct mark set 0x5246 dnat ip to 10.0.0.5"));
        assert!(s.contains("ct mark 0x5246 masquerade"));
        assert!(s.contains("ct mark 0x5246 accept comment \"NAT reflection\""));
        c.nat.port_forwards[0].reflection = false;
        assert!(!generate(&c).contains("0x5246"));
    }
}
