//! nftables ruleset, modelled on pfSense's behaviour:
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
            if alias_entries(c, name, fam).is_empty() {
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

/// One pfSense-style rule becomes one nft rule per address family.
fn rule_lines(r: &Rule, idx: usize, c: &Config) -> Vec<String> {
    let label = if r.description.is_empty() { format!("rule {}", idx + 1) } else { r.description.clone() };
    if !r.enabled {
        return vec![format!("# disabled: {}", q(&label))];
    }
    let fams: &[Fam] = match r.family.as_str() {
        "inet6" => &[Fam::V6],
        "inet46" => &[Fam::V4, Fam::V6],
        _ => &[Fam::V4],
    };
    let mut out = vec![];
    for &fam in fams {
        let (Ok(s), Ok(d)) = (addr_match(&r.source, Dir::Src, fam, c), addr_match(&r.destination, Dir::Dst, fam, c)) else {
            continue; // no address of this family to match
        };
        let mut m = vec![fam.nfproto().to_string()];
        m.extend(s);
        m.extend(d);
        m.extend(proto_match(&r.protocol, fam).map(String::from));
        m.extend(port_match(&r.source_port, "sport", c));
        m.extend(port_match(&r.destination_port, "dport", c));
        m.push("counter".into());
        if r.log {
            m.push(format!("log prefix \"vsfw rule {}: \"", idx + 1));
        }
        m.push(verdict(&r.action).into());
        m.push(format!("comment \"{}\"", q(&label)));
        out.push(m.join(" "));
    }
    if out.is_empty() {
        out.push(format!("# skipped (no addresses of this family): {}", q(&label)));
    }
    out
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

pub fn generate(c: &Config) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }

    let active: Vec<&Interface> = c.active().collect();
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
        if a.kind == "port" {
            l!("\t{}", set_line(&port_set(&a.name), "inet_service", &c.expand_alias(&a.name).unwrap_or_default()));
        } else {
            l!("\t{}", set_line(&alias_set(&a.name, Fam::V4), "ipv4_addr", &alias_entries(c, &a.name, Fam::V4)));
            l!("\t{}", set_line(&alias_set(&a.name, Fam::V6), "ipv6_addr", &alias_entries(c, &a.name, Fam::V6)));
        }
    }
    l!("");

    // --- user rules, per interface
    for i in &active {
        l!("\t# Firewall > Rules > {}", i.label());
        l!("\tchain rules_{} {{", i.id);
        for (n, r) in c.rules.iter().enumerate().filter(|(_, r)| r.interface == i.id) {
            for line in rule_lines(r, n, c) {
                l!("\t\t{line}");
            }
        }
        l!("\t}}");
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
    let lan_nets: Vec<String> = c.lans().filter_map(|i| i.net4()).collect();
    let nat_devs: Vec<String> = wans.iter().filter(|w| w.outbound_nat).map(|w| w.device.clone()).collect();
    if !lan_nets.is_empty() && !nat_devs.is_empty() {
        let nets = if lan_nets.len() == 1 { lan_nets[0].clone() } else { format!("{{ {} }}", lan_nets.join(", ")) };
        l!("\t\toifname {} ip saddr {nets} masquerade comment \"Outbound NAT\"", dev_set(&nat_devs));
    } else {
        l!("\t\t# outbound NAT disabled");
    }
    l!("\t}}");
    l!("}}");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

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
