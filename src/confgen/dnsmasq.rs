//! dnsmasq: DNS forwarder, DHCPv4, DHCPv6 and router advertisements in one
//! daemon.

use super::{GEN_DIR, HEADER};
use crate::model::*;
use std::fmt::Write;

pub fn generate(c: &Config) -> String {
    let domain = &c.system.domain;
    let dns = &c.dns;
    let lans: Vec<&Interface> = c.lans().collect();
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }

    l!("# {HEADER}");
    l!("");
    l!("# ---- Where to listen: every LAN interface, and the firewall itself");
    for i in &lans {
        l!("interface={}", i.device);
    }
    l!("interface=lo");
    if c.tailscale.enabled && dns.enabled {
        // Tailnet devices also reach the LAN address this way, through the subnet route:
        // dnsmasq drops queries that arrive on an interface not listed here.
        l!("# Tailnet devices, as far as the rules of the Tailscale tab allow; DNS only");
        l!("interface={TAILSCALE_DEV}");
        l!("no-dhcp-interface={TAILSCALE_DEV}");
    }
    l!("bind-dynamic");
    l!("");

    l!("# ---- DNS forwarder");
    if !dns.enabled {
        l!("port=0");
    } else {
        l!("domain-needed");
        if dns.bogus_priv {
            l!("bogus-priv");
        }
        match dns.upstream.as_str() {
            "tls" => {
                l!("# Upstream: vsfw-dot, which forwards over TLS.");
                l!("no-resolv");
                l!("server={}", crate::dot::LISTEN.replace(':', "#"));
            }
            "resolver" => {
                l!("# Upstream: unbound, which resolves from the root servers.");
                l!("no-resolv");
                l!("server={}", crate::dot::LISTEN.replace(':', "#"));
                if dns.dnssec {
                    l!("# Pass on unbound's DNSSEC result (the AD flag).");
                    l!("proxy-dnssec");
                }
            }
            _ => {
                // Upstream servers come from the file vsfw-dnswatch maintains (entered and ISP servers);
                // dnsmasq rereads it when it changes.
                l!("resolv-file={}", crate::dnswatch::UPSTREAM);
            }
        }
        l!("cache-size=1000");
        // /etc/hosts maps the firewall's name to 127.0.1.1, which LAN clients must not get.
        l!("no-hosts");
        let fqdn = if domain.is_empty() { c.system.hostname.clone() } else { format!("{}.{domain}", c.system.hostname) };
        let lans: Vec<&Interface> = c.active().filter(|i| !i.is_wan()).collect();
        if is_hostname(&c.system.hostname) && !lans.is_empty() {
            // localise-queries makes dnsmasq (2.91, 2.92) refuse every zone transfer; with
            // secondaries, the name resolves to all of the firewall's LAN addresses instead.
            if lans.len() > 1 && (dns.secondaries.is_empty() || domain.is_empty()) {
                l!("# The firewall's own name: its address on the interface the query arrives on.");
                l!("localise-queries");
            } else {
                l!("# The firewall's own name: its LAN address(es).");
            }
            for i in &lans {
                l!("interface-name={fqdn},{}", i.device);
                if !domain.is_empty() {
                    l!("interface-name={},{}", c.system.hostname, i.device);
                }
            }
        }
        if dns.rebind_protection {
            l!("stop-dns-rebind");
            l!("rebind-localhost-ok");
            for d in &dns.rebind_ok_domains {
                l!("rebind-domain-ok=/{d}/");
            }
        }
        if !domain.is_empty() {
            l!("local=/{domain}/");
            l!("expand-hosts");
        }
        if !dns.register_dhcp {
            l!("dhcp-ignore-names");
        }
        if !dns.secondaries.is_empty() && !domain.is_empty() {
            l!("");
            l!("# Zone transfers of {domain} (host names, DHCP names included) to the secondary");
            l!("# DNS servers. dnsmasq sends no NOTIFY: they check the serial every refresh, and");
            l!("# the serial (start time to begin with) goes up when DHCP names change.");
            l!("auth-server={fqdn}");
            let mut nets: Vec<String> = lans.iter().filter_map(|i| i.net4()).collect();
            // The interfaces' IPv6 subnets, which follow a changing delegated prefix.
            nets.extend(lans.iter().map(|i| format!("{}/6", i.device)));
            l!("auth-zone={domain},{}", nets.join(","));
            let refresh = dns.zone_refresh.max(30);
            l!("auth-soa=0,hostmaster.{domain},{refresh},{},604800", (refresh / 2).max(15));
            l!("auth-peer={}", dns.secondaries.join(","));
        }
        if !dns.host_overrides.is_empty() {
            l!("");
            l!("# Host overrides");
        }
        for h in &dns.host_overrides {
            let fqdn = if h.domain.is_empty() { h.host.clone() } else { format!("{}.{}", h.host, h.domain) };
            if !h.description.is_empty() {
                l!("# {}", h.description);
            }
            if h.host.is_empty() {
                l!("address=/{}/{}", h.domain, h.ip);
            } else {
                l!("host-record={fqdn},{},{}", h.host, h.ip);
            }
        }
        if !dns.domain_overrides.is_empty() {
            l!("");
            l!("# Domain overrides: these domains are asked of the given servers. Their answers");
            l!("# may hold private addresses, so rebind protection does not apply to them.");
        }
        for o in &dns.domain_overrides {
            let d = o.domain.trim_end_matches('.');
            if !o.description.is_empty() {
                l!("# {}", o.description);
            }
            l!("server=/{d}/{}", o.server);
            if dns.rebind_protection {
                l!("rebind-domain-ok=/{d}/");
            }
        }
        let ts = &c.tailscale;
        if ts.enabled && !ts.magicdns_domain.is_empty() {
            let d = ts.magicdns_domain.trim_end_matches('.');
            l!("");
            l!("# VPN > Tailscale: tailnet names (MagicDNS), answered by tailscaled");
            l!("server=/{d}/100.100.100.100");
            if dns.rebind_protection {
                l!("rebind-domain-ok=/{d}/");
            }
        }
        if !dns.custom_options.is_empty() {
            l!("");
            l!("# Custom options");
            for line in &dns.custom_options {
                l!("{line}");
            }
        }
    }
    if !domain.is_empty() {
        l!("domain={domain}");
    }
    l!("");

    let pools: Vec<(&Interface, &Dhcp4)> =
        lans.iter().filter_map(|i| c.dhcp4_for(&i.id).filter(|d| d.enabled).map(|d| (*i, d))).collect();
    if !pools.is_empty() {
        l!("# ---- DHCP (IPv4)");
        l!("dhcp-authoritative");
        l!("dhcp-leasefile=/var/lib/misc/vsfw-dnsmasq.leases");
        if pools.iter().any(|(_, d)| d.pxe_enabled && !d.pxe_server.is_empty()) {
            l!("# Network boot (PXE): client architecture");
            l!("dhcp-match=set:bios,option:client-arch,0");
            l!("dhcp-match=set:efi32,option:client-arch,6");
            l!("dhcp-match=set:efi64,option:client-arch,7");
            l!("dhcp-match=set:efi64,option:client-arch,9");
            l!("dhcp-match=set:arm64,option:client-arch,11");
        }
    }
    // Names given on Status > Devices, for devices without a static mapping's host name.
    let names = if dns.enabled && dns.register_dhcp { c.device_dns_names() } else { vec![] };
    let mapped = |mac: &str| pools.iter().any(|(_, d)| d.static_maps.iter().any(|s| s.mac.eq_ignore_ascii_case(mac)));
    if !pools.is_empty() && names.iter().any(|(m, _)| !mapped(m)) {
        l!("# Device names (Status > Devices)");
        for (mac, name) in names.iter().filter(|(m, _)| !mapped(m)) {
            l!("dhcp-host={mac},{name}");
        }
    }
    for (i, d4) in &pools {
        let id = &i.id;
        l!("");
        l!("# {} ({})", i.label(), i.device);
        let mask = parse_cidr4(&i.ipv4).map(|(_, len)| netmask4(len).to_string()).unwrap_or_default();
        l!("dhcp-range=set:{id},{},{},{},{}", d4.range_start, d4.range_end, mask, lease(d4.lease_secs));
        if !d4.dns_servers.is_empty() {
            l!("dhcp-option=tag:{id},option:dns-server,{}", d4.dns_servers.join(","));
        }
        if !d4.domain.is_empty() && d4.domain != *domain {
            l!("dhcp-option=tag:{id},option:domain-name,{}", d4.domain);
        }
        if c.ntp.enabled && c.ntp.serve.iter().any(|s| *s == d4.interface) {
            l!("# The firewall serves time on this interface (0.0.0.0 = this address).");
            l!("dhcp-option=tag:{id},option:ntp-server,0.0.0.0");
        }
        if !d4.domain_search.is_empty() {
            l!("dhcp-option=tag:{id},option:domain-search,{}", d4.domain_search.join(","));
        }
        if d4.pxe_enabled && !d4.pxe_server.is_empty() {
            for (tag, file) in [("bios", &d4.pxe_bios), ("efi32", &d4.pxe_uefi32), ("efi64", &d4.pxe_uefi64), ("arm64", &d4.pxe_arm64)] {
                if !file.is_empty() {
                    l!("dhcp-boot=tag:{id},tag:{tag},{file},,{}", d4.pxe_server);
                }
            }
        }
        if !d4.static_maps.is_empty() {
            l!("# Static mappings");
        }
        for (n, s) in d4.static_maps.iter().enumerate() {
            let tag = format!("{id}_h{n}");
            let mut s = s.clone();
            if s.hostname.is_empty() {
                s.hostname = names.iter().find(|(m, _)| m.eq_ignore_ascii_case(&s.mac)).map(|x| x.1.clone()).unwrap_or_default();
            }
            let mut parts = vec![s.mac.clone()];
            if !s.dns_servers.is_empty() {
                parts.push(format!("set:{tag}"));
            }
            if !s.ip.is_empty() {
                parts.push(s.ip.clone());
            }
            if is_hostname(&s.hostname) {
                parts.push(s.hostname.clone());
            }
            if s.lease_secs > 0 {
                parts.push(lease(s.lease_secs));
            }
            if !s.description.is_empty() {
                l!("# {}", s.description);
            }
            l!("dhcp-host={}", parts.join(","));
            if !s.dns_servers.is_empty() {
                l!("dhcp-option=tag:{tag},option:dns-server,{}", s.dns_servers.join(","));
            }
            // Static mappings are in DNS even while the device is offline.
            if dns.enabled && dns.register_dhcp && is_hostname(&s.hostname) && !s.ip.is_empty() && !domain.is_empty() {
                // A DHCPv6 static mapping with the same name: the short name in a host-record
                // makes dnsmasq try to give that IPv6-only entry this IPv4 address and log
                // "duplicate IP address ... in dhcp-config directive" at every start. The full
                // name alone avoids it; the short name still resolves while the lease is active.
                let v6_twin = c.dhcp6.iter().flat_map(|d| &d.static_maps).any(|m| m.hostname.eq_ignore_ascii_case(&s.hostname));
                if v6_twin {
                    l!("host-record={}.{domain},{}", s.hostname, s.ip);
                } else {
                    l!("host-record={}.{domain},{},{}", s.hostname, s.hostname, s.ip);
                }
            }
        }
    }
    if !pools.is_empty() {
        l!("");
    }

    l!("# ---- IPv6: router advertisements and DHCPv6");
    let v6: Vec<&Interface> = lans.iter().copied().filter(|i| c.has_ipv6_prefix(i)).collect();
    if v6.is_empty() {
        l!("# No LAN interface has an IPv6 prefix, so none of this is used.");
    } else {
        l!("enable-ra");
        l!("# Old prefixes after a renumbering, advertised as deprecated for a while (vsfw-dnswatch).");
        l!("conf-dir={},*.conf", crate::renumber::DNSMASQ_DIR);
    }
    let off = Dhcp6::default();
    for i in v6 {
        let d6 = c.dhcp6_for(&i.id).unwrap_or(&off);
        let id6 = format!("{}6", i.id);
        l!("");
        l!("# {} ({})", i.label(), i.device);
        if d6.ra_mode == "disabled" {
            l!("# Router advertisements disabled.");
            continue;
        }
        // The prefix is taken from the interface's own address, so it follows a tracked prefix.
        let ctor = format!(",constructor:{}", i.device);
        let lt = lease(d6.lease_secs);
        let mode = if d6.enabled { d6.ra_mode.as_str() } else { "slaac" };
        match mode {
            "assisted" => {
                l!("# Assisted: SLAAC and DHCPv6 addresses");
                l!("dhcp-range=set:{id6},{},{}{ctor},slaac,64,{lt}", d6.range_start, d6.range_end);
            }
            "managed" => {
                l!("# Managed: DHCPv6 addresses only");
                l!("dhcp-range=set:{id6},{},{}{ctor},64,{lt}", d6.range_start, d6.range_end);
            }
            "stateless" => {
                l!("# Stateless: SLAAC, DHCPv6 for DNS information only");
                l!("dhcp-range=set:{id6},::{ctor},ra-stateless,64,{lt}");
            }
            _ => {
                l!("# SLAAC only");
                l!("dhcp-range=set:{id6},::{ctor},ra-only,64,{lt}");
            }
        }
        // Router preference, interval and lifetime of the advertisements.
        if d6.ra_priority != "medium" || d6.ra_interval != 0 || d6.ra_lifetime.is_some() {
            let prio = if d6.ra_priority == "medium" { String::new() } else { format!("{},", d6.ra_priority) };
            let iv = if d6.ra_interval == 0 { 600 } else { d6.ra_interval };
            let life = d6.ra_lifetime.map(|l| format!(",{l}")).unwrap_or_default();
            l!("ra-param={},{prio}{iv}{life}", i.device);
        }
        // Also sent in the advertisements (RDNSS, DNSSL), for clients without DHCPv6.
        if !d6.dns_servers.is_empty() {
            let v: Vec<String> = d6.dns_servers.iter().map(|s| format!("[{s}]")).collect();
            l!("dhcp-option=tag:{id6},option6:dns-server,{}", v.join(","));
        }
        if !c.system.domain.is_empty() {
            l!("dhcp-option=tag:{id6},option6:domain-search,{}", c.system.domain);
        }
        if d6.enabled && matches!(mode, "assisted" | "managed") {
            for s in &d6.static_maps {
                let mut parts = vec![format!("id:{}", s.duid)];
                if !s.ip.is_empty() {
                    parts.push(format!("[{}]", s.ip));
                }
                if is_hostname(&s.hostname) {
                    parts.push(s.hostname.clone());
                }
                l!("dhcp-host={}", parts.join(","));
            }
        }
    }
    o
}

/// dnsmasq rejects leases under 2 minutes.
fn lease(secs: u32) -> String {
    secs.max(120).to_string()
}

pub fn unit() -> String {
    format!(
        "# {HEADER}
[Unit]
Description=vsfw DNS forwarder and DHCP server (dnsmasq)
After=network.target systemd-networkd.service
Wants=network.target

[Service]
Type=simple
ExecStartPre=/bin/mkdir -p {renum}
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file={GEN_DIR}/dnsmasq.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file={GEN_DIR}/dnsmasq.conf --pid-file=/run/vsfw-dnsmasq.pid
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
",
        renum = crate::renumber::DNSMASQ_DIR
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    /// Tailnet devices get answers, also at the LAN address, and never DHCP.
    #[test]
    fn answers_the_tailnet() {
        let mut c = sample();
        assert!(!generate(&c).contains("tailscale0"));
        c.tailscale.enabled = true;
        assert!(generate(&c).contains("interface=tailscale0\nno-dhcp-interface=tailscale0\nbind-dynamic\n"));
        c.dns.enabled = false;
        assert!(!generate(&c).contains("tailscale0"));
    }

    #[test]
    fn dhcp_and_dns() {
        let s = generate(&sample());
        assert!(s.contains("interface=ens19\ninterface=ens19.10\ninterface=lo"));
        assert!(s.contains("resolv-file=/run/vsfw/resolv.dnsmasq"));
        assert!(s.contains("rebind-domain-ok=/plex.direct/"));
        assert!(s.contains("# Domain controller\nserver=/corp.example.test/10.20.30.53\nrebind-domain-ok=/corp.example.test/\n"));
        assert!(s.contains("server=/lab.example.test/10.50.0.2#5353\n"));
        assert!(s.contains("dhcp-range=set:lan,10.20.30.100,10.20.30.200,255.255.255.0,86400"));
        assert!(s.contains("dhcp-range=set:opt1,10.40.0.100,10.40.0.200,255.255.255.0,7200"));
        assert!(s.contains("dhcp-option=tag:lan,option:dns-server,10.20.30.1,10.20.30.53"));
        assert!(s.contains("# Storage\ndhcp-host=aa:bb:cc:00:00:01,10.20.30.10,nas\n"));
        assert!(s.contains("dhcp-host=aa:bb:cc:00:00:02,set:lan_h1,10.20.30.53,dns,3600"));
        assert!(s.contains("dhcp-option=tag:lan_h1,option:dns-server,1.1.1.1"));
        assert!(s.contains("dhcp-boot=tag:lan,tag:efi64,boot.efi,,10.20.30.5"));
        assert!(s.contains("host-record=firewall.example.test,firewall,10.20.30.1"));
    }

    #[test]
    fn zone_transfers_to_secondaries() {
        let mut c = sample();
        let s = generate(&c);
        assert!(!s.contains("auth-"), "off unless secondaries are set");
        assert!(s.contains("localise-queries"), "two LANs, no secondaries: answers per interface");
        c.dns.secondaries = vec!["10.20.30.51".into(), "10.20.30.52".into()];
        let s = generate(&c);
        assert!(s.contains(
            "auth-server=firewall.example.test\n\
             auth-zone=example.test,10.20.30.0/24,10.40.0.0/24,ens19/6,ens19.10/6\n\
             auth-soa=0,hostmaster.example.test,60,30,604800\n\
             auth-peer=10.20.30.51,10.20.30.52\n"
        ));
        assert!(!s.contains("localise-queries"), "it makes dnsmasq refuse zone transfers");
        c.dns.zone_refresh = 300;
        assert!(generate(&c).contains("auth-soa=0,hostmaster.example.test,300,150,604800"));
        // No domain: no zone.
        c.system.domain.clear();
        assert!(!generate(&c).contains("auth-"));
    }

    #[test]
    fn ipv4_and_ipv6_static_mapping_with_one_name() {
        let mut c = sample();
        c.dns.enabled = true;
        c.dns.register_dhcp = true;
        let v6 = c.dhcp6.iter().flat_map(|d| &d.static_maps).next().expect("sample has a DHCPv6 static mapping").hostname.clone();
        let d4 = c.dhcp4.iter_mut().next().unwrap();
        d4.static_maps.push(StaticMap4 { mac: "02:00:00:00:00:51".into(), ip: "10.20.30.51".into(), hostname: v6.clone(), ..Default::default() });
        d4.static_maps.push(StaticMap4 { mac: "02:00:00:00:00:52".into(), ip: "10.20.30.52".into(), hostname: "solo".into(), ..Default::default() });
        let s = generate(&c);
        // Full name only for the name shared with the IPv6 mapping (no dnsmasq duplicate warning).
        assert!(s.contains(&format!("host-record={v6}.example.test,10.20.30.51\n")), "{s}");
        assert!(s.contains("host-record=solo.example.test,solo,10.20.30.52\n"));
    }

    #[test]
    fn ipv6_per_interface() {
        let s = generate(&sample());
        assert!(s.contains("enable-ra"));
        assert!(s.contains("dhcp-range=set:lan6,::1000,::2000,constructor:ens19,slaac,64,"));
        assert!(s.contains("dhcp-host=id:00:02:00:00:ab:11:00:11:22:33:44:55:66:77,[::53],dns"));
        assert!(s.contains("dhcp-option=tag:lan6,option6:dns-server,[fe80::53]"));
        // The guest VLAN tracks too, with no DHCPv6 server: SLAAC.
        assert!(s.contains("dhcp-range=set:opt16,::,constructor:ens19.10,ra-only,64,"));
    }

    #[test]
    fn device_names() {
        let mut c = sample();
        c.dns.register_dhcp = true;
        let dev = |mac: &str, name: &str| DeviceInfo { mac: mac.into(), name: name.into(), ..Default::default() };
        c.dhcp4[0].static_maps.push(StaticMap4 { mac: "02:00:00:00:00:09".into(), ip: "10.20.30.99".into(), ..Default::default() });
        c.devices = vec![
            dev("02:00:00:00:00:01", "Dad's TV"),
            dev("02:00:00:00:00:02", "dads tv"),      // the name is taken
            dev("02:00:00:00:00:03", "NAS"),          // a static mapping's name
            dev("aa:bb:cc:00:00:01", "Big storage"),  // has the mapping's host name (nas)
            dev("02:00:00:00:00:09", "Porch camera"), // a mapping without a host name
            dev("02:00:00:00:00:04", "\u{5bb6}"),      // nothing usable in DNS
        ];
        let s = generate(&c);
        assert!(s.contains("# Device names (Status > Devices)\ndhcp-host=02:00:00:00:00:01,dads-tv\n\n"), "{s}");
        assert!(s.contains("dhcp-host=02:00:00:00:00:09,10.20.30.99,porch-camera\n"));
        assert!(s.contains("host-record=porch-camera.example.test,porch-camera,10.20.30.99\n"));
        assert!(!s.contains("big-storage"));
        // Icons and notes change nothing on the system; a DNS name does.
        let applied = c.clone();
        c.devices[0].notes = "Living room".into();
        c.devices[0].name = "Dads TV".into();
        assert_eq!(applied.without_device_details(), c.without_device_details());
        c.devices[0].name = "Kitchen TV".into();
        c.devices[0].icon = "tv".into();
        assert_ne!(applied.without_device_details(), c.without_device_details());
        let back = applied.clone().with_device_details_of(&c);
        assert_eq!((back.devices[0].name.as_str(), back.devices[0].icon.as_str(), back.devices[0].notes.as_str()), ("Dad's TV", "tv", "Living room"));
        c.dns.register_dhcp = false;
        assert!(!generate(&c).contains("kitchen-tv"));
    }

    #[test]
    fn pxe_off_means_no_boot_options() {
        let mut c = sample();
        c.dhcp4[0].pxe_enabled = false;
        let s = generate(&c);
        assert!(!s.contains("dhcp-boot"));
        assert!(!s.contains("client-arch"));
    }

    #[test]
    fn dns_off_keeps_dhcp() {
        let mut c = sample();
        c.dns.enabled = false;
        let s = generate(&c);
        assert!(s.contains("port=0"));
        assert!(s.contains("dhcp-range=set:lan,10.20.30.100"));
    }

    #[test]
    fn firewall_name_resolves_to_lan_address() {
        let mut c = Config::default();
        c.system.hostname = "gw".into();
        c.system.domain = "home.test".into();
        let s = generate(&c);
        assert!(s.contains("no-hosts"));
        assert!(s.contains("interface-name=gw.home.test,eth1"));
        assert!(!s.contains("interface-name=gw.home.test,eth0"));
    }
}
