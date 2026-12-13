//! nftables ruleset, modelled on pfSense's behaviour:
//! - default deny inbound on every interface; rules are per interface, first match wins
//! - an interface's rules apply both to traffic to the firewall and through it
//! - WAN: block private networks and bogons first (if enabled)
//! - LAN: anti-lockout rule for SSH and the web UI
//! - automatic outbound NAT (masquerade) for the LAN network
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
}

#[derive(Clone, Copy)]
enum Dir {
    Src,
    Dst,
}

/// Match expression for an address spec, or Err if it can't apply to this family.
fn addr_match(spec: &str, dir: Dir, fam: Fam, c: &Config) -> Result<Option<String>, ()> {
    let (sd, io, fib) = match dir {
        Dir::Src => ("saddr", "iifname", "fib saddr type local"),
        Dir::Dst => ("daddr", "oifname", "fib daddr type local"),
    };
    let ip = fam.ip();
    let wan = q(&c.interfaces.wan.ifname);
    let lan = q(&c.interfaces.lan.ifname);
    Ok(match spec {
        "" | "any" => None,
        "self" => Some(fib.into()),
        "lan-net" => match (fam, c.lan_net4()) {
            (Fam::V4, Some(net)) => Some(format!("ip {sd} {net}")),
            // The IPv6 LAN prefix comes from the ISP and can change, so match by interface.
            _ => Some(format!("{io} \"{lan}\"")),
        },
        "wan-net" => match (fam, c.wan_net4()) {
            (Fam::V4, Some(net)) => Some(format!("ip {sd} {net}")),
            _ => Some(format!("{io} \"{wan}\"")),
        },
        "lan-address" => match (fam, c.lan_ip4()) {
            (Fam::V4, Some(a)) => Some(format!("ip {sd} {a}")),
            _ => Some(fib.into()),
        },
        "wan-address" => match (fam, c.wan_ip4()) {
            (Fam::V4, Some(a)) => Some(format!("ip {sd} {a}")),
            _ => Some(fib.into()),
        },
        s if is_v4_spec(s) => {
            if fam != Fam::V4 {
                return Err(());
            }
            Some(format!("{ip} {sd} {s}"))
        }
        s if is_v6_spec(s) => {
            if fam != Fam::V6 {
                return Err(());
            }
            Some(format!("{ip} {sd} {s}"))
        }
        _ => return Err(()),
    })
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
        let mut m = vec![fam.nfproto().to_string()];
        let (Ok(s), Ok(d)) = (
            addr_match(&r.source, Dir::Src, fam, c),
            addr_match(&r.destination, Dir::Dst, fam, c),
        ) else {
            continue; // address doesn't exist in this family
        };
        m.extend(s);
        m.extend(d);
        if let Some(p) = proto_match(&r.protocol, fam) {
            m.push(p.into());
        }
        if !r.source_port.is_empty() {
            m.push(format!("th sport {}", r.source_port));
        }
        if !r.destination_port.is_empty() {
            m.push(format!("th dport {}", r.destination_port));
        }
        m.push("counter".into());
        if r.log {
            m.push(format!("log prefix \"vsfw {} #{}: \"", r.interface, idx + 1));
        }
        m.push(verdict(&r.action).into());
        m.push(format!("comment \"{}\"", q(&label)));
        out.push(m.join(" "));
    }
    if out.is_empty() {
        out.push(format!("# skipped (address family mismatch): {}", q(&label)));
    }
    out
}

fn ports_list(c: &Config) -> String {
    let mut p = vec![c.management.webui_port.to_string()];
    if c.management.ssh {
        p.insert(0, "22".into());
    }
    format!("{{ {} }}", p.join(", "))
}

pub fn generate(c: &Config) -> String {
    let wan = q(&c.interfaces.wan.ifname);
    let lan = q(&c.interfaces.lan.ifname);
    let w = &c.interfaces.wan;
    let mut o = String::new();
    let mgmt4: Vec<_> = c.management.wan_allow_from.iter().filter(|a| is_v4_spec(a)).cloned().collect();
    let mgmt6: Vec<_> = c.management.wan_allow_from.iter().filter(|a| is_v6_spec(a)).cloned().collect();

    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }

    l!("#!/usr/sbin/nft -f");
    l!("# {HEADER}");
    l!("# WAN = {wan}, LAN = {lan}");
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
    for (name, ty, els) in [("mgmt_v4", "ipv4_addr", &mgmt4), ("mgmt_v6", "ipv6_addr", &mgmt6)] {
        if els.is_empty() {
            l!("\tset {name} {{ type {ty}; flags interval; }}");
        } else {
            l!("\tset {name} {{ type {ty}; flags interval; elements = {{ {} }} }}", els.join(", "));
        }
    }
    l!("");

    // --- user rules, per interface
    for iface in ["wan", "lan"] {
        l!("\t# Firewall > Rules > {}", iface.to_uppercase());
        l!("\tchain rules_{iface} {{");
        for (i, r) in c.firewall.rules.iter().enumerate().filter(|(_, r)| r.interface == iface) {
            for line in rule_lines(r, i, c) {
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

    // --- WAN protections
    l!("\tchain wan_protect {{");
    if w.block_private {
        l!("\t\tip saddr @private_v4 counter drop comment \"Block private networks\"");
        l!("\t\tip6 saddr @private_v6 counter drop comment \"Block private networks\"");
    }
    if w.block_bogons {
        l!("\t\tip saddr @bogons_v4 counter drop comment \"Block bogon networks\"");
        l!("\t\tip6 saddr @bogons_v6 counter drop comment \"Block bogon networks\"");
    }
    l!("\t}}");
    l!("");

    // --- traffic to the firewall itself
    l!("\tchain wan_input {{");
    l!("\t\tudp sport 67 udp dport 68 accept comment \"DHCP client\"");
    l!("\t\tip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment \"DHCPv6 client\"");
    let ports = ports_list(c);
    if !mgmt4.is_empty() {
        l!("\t\tip saddr @mgmt_v4 tcp dport {ports} accept comment \"Management access from WAN\"");
    }
    if !mgmt6.is_empty() {
        l!("\t\tip6 saddr @mgmt_v6 tcp dport {ports} accept comment \"Management access from WAN\"");
    }
    l!("\t\tjump wan_protect");
    l!("\t\tjump rules_wan");
    l!("\t}}");
    l!("");
    l!("\tchain lan_input {{");
    l!("\t\ttcp dport {ports} accept comment \"Anti-lockout rule\"");
    if c.dhcp4.enabled {
        l!("\t\tudp dport 67 accept comment \"DHCP server\"");
    }
    if c.dhcp6.enabled {
        l!("\t\tudp dport 547 accept comment \"DHCPv6 server\"");
    }
    l!("\t\tjump rules_lan");
    l!("\t}}");
    l!("");

    // --- traffic through the firewall
    l!("\tchain wan_forward {{");
    l!("\t\tjump wan_protect");
    for p in c.nat.port_forwards.iter().filter(|p| p.enabled && p.filter_rule) {
        let port = if p.target_port.is_empty() { &p.dest_port } else { &p.target_port };
        let proto = proto_match(&p.protocol, Fam::V4).unwrap_or("meta l4proto tcp");
        let src = if p.source == "any" { String::new() } else { format!(" ip saddr {}", p.source) };
        l!(
            "\t\tmeta nfproto ipv4{src} ip daddr {} {proto} th dport {port} ct status dnat counter accept comment \"NAT {}\"",
            p.target,
            q(&p.description)
        );
    }
    if c.upnp.enabled {
        l!("\t\tjump upnp_forward");
    }
    l!("\t\tjump rules_wan");
    l!("\t}}");
    l!("");

    // --- base chains
    l!("\tchain input {{");
    l!("\t\ttype filter hook input priority filter; policy drop;");
    l!("\t\tct state established,related accept");
    l!("\t\tct state invalid drop");
    l!("\t\tiifname \"lo\" accept");
    l!("\t\ticmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit, packet-too-big, destination-unreachable, time-exceeded, parameter-problem }} accept comment \"IPv6 essentials\"");
    l!("\t\ticmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept");
    l!("\t\tiifname \"{wan}\" jump wan_input");
    l!("\t\tiifname \"{lan}\" jump lan_input");
    l!("\t\tcounter comment \"Default deny\"");
    l!("\t}}");
    l!("");
    l!("\tchain forward {{");
    l!("\t\ttype filter hook forward priority filter; policy drop;");
    l!("\t\tct state established,related accept");
    l!("\t\tct state invalid drop");
    l!("\t\ticmpv6 type {{ packet-too-big, destination-unreachable, time-exceeded, parameter-problem }} accept comment \"IPv6 essentials\"");
    l!("\t\toifname \"{wan}\" tcp flags syn tcp option maxseg size set rt mtu comment \"MSS clamping\"");
    l!("\t\tiifname \"{wan}\" jump wan_forward");
    l!("\t\tiifname \"{lan}\" jump rules_lan");
    l!("\t\tcounter comment \"Default deny\"");
    l!("\t}}");
    l!("");
    l!("\tchain output {{");
    l!("\t\ttype filter hook output priority filter; policy accept;");
    l!("\t}}");
    l!("");

    // --- NAT
    l!("\tchain prerouting {{");
    l!("\t\ttype nat hook prerouting priority dstnat; policy accept;");
    for p in &c.nat.port_forwards {
        let label = q(&p.description);
        if !p.enabled {
            l!("\t\t# disabled: {label}");
            continue;
        }
        let proto = proto_match(&p.protocol, Fam::V4).unwrap_or("meta l4proto tcp");
        let src = if p.source == "any" { String::new() } else { format!(" ip saddr {}", p.source) };
        // Same ports (or none given): leave them alone. One target port: send everything there.
        // Validation rejects shifted ranges.
        let to = match (port_range(&p.dest_port), port_range(&p.target_port)) {
            (_, Some((a, b))) if a == b && p.target_port != p.dest_port => format!("{}:{}", p.target, a),
            _ => p.target.clone(),
        };
        l!(
            "\t\tiifname \"{wan}\" meta nfproto ipv4{src} fib daddr type local {proto} th dport {} dnat ip to {to} comment \"{label}\"",
            p.dest_port
        );
    }
    if c.upnp.enabled {
        l!("\t\tiifname \"{wan}\" jump upnp_prerouting");
    }
    l!("\t}}");
    l!("");
    l!("\tchain postrouting {{");
    l!("\t\ttype nat hook postrouting priority srcnat; policy accept;");
    if c.upnp.enabled {
        l!("\t\toifname \"{wan}\" jump upnp_postrouting");
    }
    match (c.nat.outbound.as_str(), c.lan_net4()) {
        ("automatic", Some(net)) => {
            l!("\t\toifname \"{wan}\" ip saddr {net} masquerade comment \"Automatic outbound NAT\"");
        }
        _ => l!("\t\t# outbound NAT disabled"),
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
        assert!(s.contains("meta nfproto ipv4 ip saddr 10.20.30.0/24 counter accept comment \"Default allow LAN to any rule\""));
        // IPv6 LAN net is matched by interface.
        assert!(s.contains("meta nfproto ipv6 iifname \"ens19\" counter accept"));
        assert!(s.contains("dnat ip to 10.20.30.40 comment \"HTTPS to web\""));
        assert!(s.contains("ip daddr 10.20.30.40 meta l4proto tcp th dport 443 ct status dnat counter accept"));
        assert!(s.contains("# disabled: SSH"));
        assert!(s.contains("oifname \"ens18\" ip saddr 10.20.30.0/24 masquerade"));
        assert!(s.contains("Block private networks"));
        assert!(s.contains("chain upnp_forward"));
    }

    #[test]
    fn family_mismatch_is_skipped() {
        let mut c = sample();
        c.firewall.rules = vec![Rule { family: "inet6".into(), source: "10.0.0.0/8".into(), ..Default::default() }];
        assert!(generate(&c).contains("# skipped (address family mismatch)"));
    }

    #[test]
    fn mgmt_access_comes_before_private_block() {
        let mut c = sample();
        c.management.wan_allow_from = vec!["192.168.50.0/24".into()];
        let s = generate(&c);
        let a = s.find("Management access from WAN").unwrap();
        let b = s.find("chain wan_input").unwrap();
        let j = s[b..].find("jump wan_protect").unwrap() + b;
        assert!(a < j);
    }
}
