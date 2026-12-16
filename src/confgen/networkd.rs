//! systemd-networkd files: one .network per interface, a .netdev per VLAN and bridge,
//! a .network per bridge member, and a small .network for VLAN parents and bridges
//! that aren't interfaces themselves.

use super::HEADER;
use crate::model::*;
use std::fmt::Write;

pub struct NetFile {
    pub path: String,
    pub content: String,
    pub purpose: String,
}

const DIR: &str = "/etc/systemd/network";

/// Route priority for a WAN's default routes: the chosen default WAN (or the
/// first WAN) wins, the others are backups in order (lower numbers are preferred).
fn wan_metric(c: &Config, id: &str, default: &str) -> u32 {
    let mut order: Vec<&str> = c.wans().map(|w| w.id.as_str()).collect();
    if let Some(p) = order.iter().position(|w| *w == default) {
        let d = order.remove(p);
        order.insert(0, d);
    }
    let idx = order.iter().position(|w| *w == id).unwrap_or(0) as u32;
    1024 + 100 * idx
}

/// VLAN devices that sit on a given parent device.
fn vlans_on<'a>(c: &'a Config, parent: &str) -> Vec<&'a Interface> {
    c.active().filter(|i| i.is_vlan() && i.vlan_parent == parent).collect()
}

pub fn files(c: &Config) -> Vec<NetFile> {
    let mut out = vec![];
    for i in c.active() {
        if i.is_vlan() {
            out.push(NetFile {
                path: format!("{DIR}/10-vsfw-{}.netdev", i.id),
                content: format!(
                    "# {HEADER}\n# {} ({}): VLAN {} on {}\n[NetDev]\nName={}\nKind=vlan\n\n[VLAN]\nId={}\n",
                    i.label(),
                    i.id,
                    i.vlan_tag,
                    i.vlan_parent,
                    i.device,
                    i.vlan_tag
                ),
                purpose: format!("{}: VLAN {} device", i.label(), i.vlan_tag),
            });
        }
        out.push(NetFile {
            path: format!("{DIR}/20-vsfw-{}.network", i.id),
            content: network(c, i),
            purpose: format!("{} interface ({})", i.label(), if i.is_wan() { "WAN" } else { "LAN" }),
        });
    }
    for b in &c.bridges {
        let desc = if b.description.is_empty() { String::new() } else { format!(" ({})", b.description.replace('\n', " ")) };
        out.push(NetFile {
            path: format!("{DIR}/05-vsfw-bridge-{}.netdev", b.device),
            content: format!(
                "# {HEADER}\n# Bridge {}{desc}: {}\n[NetDev]\nName={}\nKind=bridge\n\n[Bridge]\nSTP={}\n",
                b.device,
                b.members.join(", "),
                b.device,
                if b.stp { "yes" } else { "no" }
            ),
            purpose: format!("bridge {}", b.device),
        });
        for m in &b.members {
            out.push(NetFile {
                path: format!("{DIR}/12-vsfw-member-{m}.network"),
                content: format!(
                    "# {HEADER}\n# A port of bridge {}; no addresses of its own.\n[Match]\nName={m}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nBridge={}\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n",
                    b.device, b.device
                ),
                purpose: format!("{m}: port of bridge {}", b.device),
            });
        }
    }
    // VLAN parents and bridges that aren't interfaces of their own still need to be up (and carry the VLANs).
    let mut parents: Vec<&str> = c.active().filter(|i| i.is_vlan()).map(|i| i.vlan_parent.as_str()).collect();
    parents.extend(c.bridges.iter().map(|b| b.device.as_str()));
    parents.sort();
    parents.dedup();
    for p in parents {
        if c.active().any(|i| i.device == p) {
            continue;
        }
        if c.bridges.iter().any(|b| b.device == p) {
            let mut o = format!("# {HEADER}\n# Bridge {p}: no interface uses it; up, with no addresses.\n[Match]\nName={p}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n");
            for v in vlans_on(c, p) {
                let _ = writeln!(o, "VLAN={}", v.device);
            }
            out.push(NetFile { path: format!("{DIR}/15-vsfw-parent-{p}.network"), content: o, purpose: format!("bridge {p}") });
            continue;
        }
        let mut o = format!("# {HEADER}\n# Carries VLANs only; no addresses of its own.\n[Match]\nName={p}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n");
        for v in vlans_on(c, p) {
            let _ = writeln!(o, "VLAN={}", v.device);
        }
        out.push(NetFile { path: format!("{DIR}/15-vsfw-parent-{p}.network"), content: o, purpose: format!("{p}: VLAN parent") });
    }
    out
}

fn network(c: &Config, i: &Interface) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    let dhcp4 = i.ipv4 == "dhcp";
    let dhcp6 = i.ipv6 == "dhcp6";
    // A network with its own /64 from vsfw-pd gets its address from there, not networkd.
    let track = i.ipv6 == "track" && c.has_ipv6_prefix(i) && !crate::pd::served_here(c, i);
    let static6 = is_cidr6(&i.ipv6);
    let metric = wan_metric(c, &i.id, &c.default_wan4);
    let metric6 = wan_metric(c, &i.id, &c.default_wan6);

    l!("# {HEADER}");
    l!("# {} ({}), {}", i.label(), i.id, if i.is_wan() { "WAN" } else { "LAN" });
    l!("[Match]");
    l!("Name={}", i.device);
    l!("");
    l!("[Link]");
    if i.mtu > 0 {
        l!("MTUBytes={}", i.mtu);
    }
    if !i.is_wan() {
        l!("RequiredForOnline=no");
    }
    l!("");
    l!("[Network]");
    if i.is_wan() {
        l!(
            "DHCP={}",
            match (dhcp4, dhcp6) {
                (true, true) => "yes",
                (true, false) => "ipv4",
                (false, true) => "ipv6",
                (false, false) => "no",
            }
        );
    }
    if is_cidr4(&i.ipv4) {
        l!("Address={}", i.ipv4);
    }
    if static6 {
        l!("Address={}", i.ipv6);
    }
    if !i.is_wan() {
        l!("ConfigureWithoutCarrier=yes");
    }
    l!("IPv6AcceptRA={}", if dhcp6 { "yes" } else { "no" });
    if !i.is_wan() {
        l!("# Router advertisements are sent by dnsmasq.");
        l!("IPv6SendRA=no");
    }
    if i.is_wan() && !dhcp6 && !static6 {
        l!("LinkLocalAddressing=no");
    }
    l!("IPv4Forwarding=yes");
    l!("IPv6Forwarding=yes");
    l!("# DNS servers from the ISP are only recorded here; vsfw-dnswatch decides whether to use them.");
    l!("DNSDefaultRoute=no");
    for v in vlans_on(c, &i.device) {
        l!("VLAN={}", v.device);
    }
    if track {
        l!("DHCPPrefixDelegation=yes");
    }
    l!("");

    if i.is_wan() && !dhcp4 && !i.gateway4.is_empty() {
        l!("[Route]");
        l!("Gateway={}", i.gateway4);
        l!("Metric={metric}");
        l!("");
    }
    if i.is_wan() && static6 && !i.gateway6.is_empty() {
        l!("[Route]");
        l!("Gateway={}", i.gateway6);
        l!("Metric={metric6}");
        l!("");
    }
    for r in c.routes.iter().filter(|r| r.enabled && r.interface == i.id) {
        l!("[Route]");
        if !r.description.is_empty() {
            l!("# {}", r.description.replace('\n', " "));
        }
        l!("Destination={}", r.network);
        if r.gateway.is_empty() {
            l!("Scope=link");
        } else if r.gateway == "dhcp" {
            // The gateway networkd learns: from DHCPv4, or from router advertisements.
            l!("Gateway={}", if is_cidr6(&r.network) { "_ipv6ra" } else { "_dhcp4" });
        } else {
            l!("Gateway={}", r.gateway);
        }
        l!("");
    }
    if dhcp4 {
        l!("[DHCPv4]");
        l!("# Identify by MAC address, so the upstream server keeps the lease.");
        l!("ClientIdentifier=mac");
        l!("UseDNS=yes");
        l!("UseNTP=no");
        l!("RouteMetric={metric}");
        if !i.dhcp_hostname.is_empty() {
            l!("SendHostname=yes");
            l!("Hostname={}", i.dhcp_hostname);
        } else {
            l!("SendHostname=no");
        }
        if !i.dhcp_reject_from.is_empty() {
            l!("# Ignore offers from these DHCP servers (e.g. the modem's own).");
            l!("DenyList={}", i.dhcp_reject_from.join(" "));
        }
        l!("");
    }
    if dhcp6 {
        l!("[DHCPv6]");
        l!("UseDNS=yes");
        l!("UseNTP=no");
        if i.pd_length > 0 {
            l!("PrefixDelegationHint=::/{}", i.pd_length);
        }
        if i.ipv6_prefix_only {
            l!("# Only a delegated prefix; no address on this interface itself.");
            l!("UseAddress=no");
        }
        l!("");
        l!("[IPv6AcceptRA]");
        l!("UseDNS=yes");
        l!("RouteMetric={metric6}");
        if i.pd_length > 0 {
            l!("# Ask for a prefix even if the ISP's router advertisement doesn't say to.");
            l!("DHCPv6Client=always");
        }
        l!("");
    }
    if track {
        let up = c.iface(&i.track_interface).map(|w| w.device.clone()).unwrap_or_default();
        l!("[DHCPPrefixDelegation]");
        l!("# Take a /64 from {}'s delegated prefix (Track Interface).", i.track_interface);
        l!("UplinkInterface={up}");
        l!("SubnetId={}", i.track_prefix_id);
        l!("Announce=no");
        l!("Assign=yes");
        l!("Token=::1");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    fn file<'a>(f: &'a [NetFile], name: &str) -> &'a str {
        &f.iter().find(|x| x.path.ends_with(name)).unwrap_or_else(|| panic!("no {name}")).content
    }

    #[test]
    fn wan_file() {
        let f = files(&sample());
        let s = file(&f, "20-vsfw-wan.network");
        assert!(s.contains("Name=ens18"));
        assert!(s.contains("DHCP=yes"));
        assert!(s.contains("DenyList=10.0.0.1"));
        assert!(s.contains("PrefixDelegationHint=::/64"));
        assert!(s.contains("Hostname=testhost"));
    }

    #[test]
    fn bridge_files() {
        let mut c = sample();
        let lan = c.interfaces.iter().position(|i| i.id == "lan").unwrap();
        let old = c.interfaces[lan].device.clone();
        c.interfaces[lan].device = "br0".into();
        for v in c.interfaces.iter_mut().filter(|v| v.vlan_parent == old) {
            v.vlan_parent = "br0".into();
            v.device = format!("br0.{}", v.vlan_tag);
        }
        c.bridges.push(Bridge { device: "br0".into(), members: vec![old.clone(), "ens21".into()], stp: true, description: "LAN ports".into() });
        c.bridges.push(Bridge { device: "br1".into(), members: vec!["ens22".into()], ..Default::default() });
        assert!(validate(&c).is_empty(), "{:?}", validate(&c));
        let f = files(&c);
        assert!(file(&f, "05-vsfw-bridge-br0.netdev").contains("[NetDev]\nName=br0\nKind=bridge\n\n[Bridge]\nSTP=yes"));
        assert!(file(&f, &format!("12-vsfw-member-{old}.network")).contains(&format!("Name={old}\n")));
        assert!(file(&f, "12-vsfw-member-ens21.network").contains("Bridge=br0\n"));
        assert!(file(&f, "20-vsfw-lan.network").contains("Name=br0\n"));
        assert!(file(&f, "20-vsfw-lan.network").contains("VLAN=br0.10\n"), "a VLAN on the bridge");
        // br1: no interface uses it; it is still brought up.
        assert!(file(&f, "15-vsfw-parent-br1.network").contains("Name=br1\n"));
        assert!(!f.iter().any(|x| x.path.ends_with("15-vsfw-parent-br0.network")));
        // A member cannot also be an interface's port, nor be in two bridges; a WAN cannot use a bridge.
        c.bridges[1].members.push("ens21".into());
        let wan = c.interfaces.iter().position(|i| i.is_wan()).unwrap();
        let wdev = c.interfaces[wan].device.clone();
        c.bridges[1].members.push(wdev);
        let e = validate(&c).join("\n");
        assert!(e.contains("ens21 is already a member of another bridge"), "{e}");
        assert!(e.contains("is the network port of interface"), "{e}");
        c.bridges[1].members.truncate(1);
        c.interfaces[wan].device = "br1".into();
        assert!(validate(&c).join("\n").contains("a WAN cannot use a bridge"));
    }

    #[test]
    fn lan_and_vlan_files() {
        let f = files(&sample());
        let lan = file(&f, "20-vsfw-lan.network");
        assert!(lan.contains("Address=10.20.30.1/24"));
        assert!(lan.contains("UplinkInterface=ens18"));
        assert!(lan.contains("VLAN=ens19.10"));
        let netdev = file(&f, "10-vsfw-opt1.netdev");
        assert!(netdev.contains("Name=ens19.10\nKind=vlan"));
        assert!(netdev.contains("Id=10"));
        let guest = file(&f, "20-vsfw-opt1.network");
        assert!(guest.contains("Address=10.40.0.1/24"));
        assert!(guest.contains("SubnetId=1"));
        assert!(!f.iter().any(|x| x.path.contains("opt2")), "disabled interface");
    }

    #[test]
    fn one_64_per_network() {
        // The guest network (Prefix ID 1) gets its /64 from vsfw-pd; the LAN (Prefix ID 0)
        // from networkd, as before.
        let mut c = sample();
        c.iface_mut("wan").unwrap().pd_per_network = true;
        let f = files(&c);
        assert!(file(&f, "20-vsfw-lan.network").contains("SubnetId=0"));
        let guest = file(&f, "20-vsfw-opt1.network");
        assert!(!guest.contains("DHCPPrefixDelegation") && !guest.contains("SubnetId"), "{guest}");
        let p = crate::pd::policy(&c).unwrap();
        assert_eq!((p.wan.as_str(), p.networks.len()), ("ens18", 1));
        assert_eq!((p.networks[0].prefix_id, p.networks[0].device.as_str()), (1, "ens19.10"));
        // Off: nothing for vsfw-pd, networkd serves both.
        assert!(crate::pd::policy(&sample()).is_none());
        // Needs prefix delegation.
        c.iface_mut("wan").unwrap().pd_length = 0;
        assert!(validate(&c).join("\n").contains("one /64 per network needs prefix delegation"));
    }

    #[test]
    fn vlan_parent_without_interface() {
        let mut c = sample();
        c.iface_mut("lan").unwrap().device = "ens20".into();
        let f = files(&c);
        let p = file(&f, "15-vsfw-parent-ens19.network");
        assert!(p.contains("VLAN=ens19.10"));
        assert!(p.contains("LinkLocalAddressing=no"));
    }

    #[test]
    fn second_wan_is_backup() {
        let mut c = sample();
        c.interfaces.push(Interface { id: "opt4".into(), role: "wan".into(), device: "ens21".into(), ipv4: "dhcp".into(), ..Default::default() });
        let f = files(&c);
        assert!(file(&f, "20-vsfw-wan.network").contains("RouteMetric=1024"));
        assert!(file(&f, "20-vsfw-opt4.network").contains("RouteMetric=1124"));
        // A chosen default WAN comes first; the others keep their order.
        let mut c2 = c.clone();
        c2.default_wan4 = "opt4".into();
        let f2 = files(&c2);
        assert!(file(&f2, "20-vsfw-opt4.network").contains("[DHCPv4]") == file(&f, "20-vsfw-opt4.network").contains("[DHCPv4]"));
        assert!(file(&f2, "20-vsfw-wan.network").contains("RouteMetric=1124"));
    }

    #[test]
    fn static_routes() {
        let mut c = Config::default();
        c.interfaces[1].ipv4 = "10.0.0.1/24".into();
        c.routes.push(StaticRoute { network: "10.20.0.0/16".into(), gateway: "10.0.0.2".into(), interface: "lan".into(), ..Default::default() });
        c.routes.push(StaticRoute { network: "10.30.0.0/16".into(), interface: "lan".into(), ..Default::default() });
        c.routes.push(StaticRoute { enabled: false, network: "10.40.0.0/16".into(), gateway: "10.0.0.3".into(), interface: "lan".into(), ..Default::default() });
        let lan = c.interfaces[1].clone();
        let s = network(&c, &lan);
        assert!(s.contains("[Route]\nDestination=10.20.0.0/16\nGateway=10.0.0.2\n"));
        assert!(s.contains("[Route]\nDestination=10.30.0.0/16\nScope=link\n"));
        let mut d = c.clone();
        d.routes = vec![StaticRoute { network: "198.51.100.0/24".into(), gateway: "dhcp".into(), interface: "lan".into(), ..Default::default() }];
        assert!(!validate_route(&d, &d.routes[0]).is_empty(), "dhcp needs a DHCP WAN");
        let wan = d.wans().next().unwrap().id.clone();
        d.routes[0].interface = wan;
        assert!(validate_route(&d, &d.routes[0]).is_empty(), "{:?}", validate_route(&d, &d.routes[0]));
        assert!(files(&d).iter().any(|f| f.content.contains("Destination=198.51.100.0/24\nGateway=_dhcp4\n")));
        assert!(!s.contains("10.40.0.0"));
        assert!(validate_route(&c, &c.routes[0]).is_empty());
        let bad = StaticRoute { network: "10.20.0.0/16".into(), gateway: "2001:db8::1".into(), interface: "nope".into(), ..Default::default() };
        assert_eq!(validate_route(&c, &bad).len(), 2);
    }
}
