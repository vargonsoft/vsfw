//! dnsmasq: DNS forwarder, DHCPv4, DHCPv6 and router advertisements in one
//! daemon (pfSense needed dnsmasq + ISC dhcpd + radvd for the same job).

use super::{GEN_DIR, HEADER};
use crate::model::*;
use std::fmt::Write;

pub fn generate(c: &Config) -> String {
    let lan = &c.interfaces.lan;
    let ifn = &lan.ifname;
    let domain = &c.system.domain;
    let d4 = &c.dhcp4;
    let d6 = &c.dhcp6;
    let dns = &c.dns;
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }

    l!("# {HEADER}");
    l!("");
    l!("# ---- Where to listen");
    l!("interface={ifn}");
    l!("interface=lo");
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
        l!("no-resolv");
        l!("no-poll");
        l!("cache-size=1000");
        for s in &c.system.dns_servers {
            l!("server={s}");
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

    if d4.enabled {
        l!("# ---- DHCP (IPv4)");
        l!("dhcp-authoritative");
        l!("dhcp-leasefile=/var/lib/misc/vsfw-dnsmasq.leases");
        let mask = parse_cidr4(&lan.address).map(|(_, len)| netmask4(len).to_string()).unwrap_or_default();
        l!("dhcp-range={},{},{},{}", d4.range_start, d4.range_end, mask, lease(d4.lease_secs));
        if !d4.dns_servers.is_empty() {
            l!("dhcp-option=option:dns-server,{}", d4.dns_servers.join(","));
        }
        if !d4.domain.is_empty() && d4.domain != *domain {
            l!("dhcp-option=option:domain-name,{}", d4.domain);
        }
        if !d4.domain_search.is_empty() {
            l!("dhcp-option=option:domain-search,{}", d4.domain_search.join(","));
        }
        if !d4.pxe_server.is_empty() {
            l!("");
            l!("# Network boot (PXE): boot file by client architecture");
            l!("dhcp-match=set:bios,option:client-arch,0");
            l!("dhcp-match=set:efi32,option:client-arch,6");
            l!("dhcp-match=set:efi64,option:client-arch,7");
            l!("dhcp-match=set:efi64,option:client-arch,9");
            l!("dhcp-match=set:arm64,option:client-arch,11");
            for (tag, file) in [("bios", &d4.pxe_bios), ("efi32", &d4.pxe_uefi32), ("efi64", &d4.pxe_uefi64), ("arm64", &d4.pxe_arm64)] {
                if !file.is_empty() {
                    l!("dhcp-boot=tag:{tag},{file},,{}", d4.pxe_server);
                }
            }
        }
        if !d4.static_maps.is_empty() {
            l!("");
            l!("# Static mappings");
        }
        for (i, s) in d4.static_maps.iter().enumerate() {
            let mut parts = vec![s.mac.clone()];
            if !s.dns_servers.is_empty() {
                parts.push(format!("set:host{i}"));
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
                l!("dhcp-option=tag:host{i},option:dns-server,{}", s.dns_servers.join(","));
            }
            // pfSense registered static mappings in DNS even while the device was offline.
            if dns.enabled && dns.register_dhcp && is_hostname(&s.hostname) && !s.ip.is_empty() && !domain.is_empty() {
                l!("host-record={}.{domain},{},{}", s.hostname, s.hostname, s.ip);
            }
        }
        l!("");
    }

    let track = lan.ipv6_track_wan && c.interfaces.wan.ipv6 == "dhcp6" && c.interfaces.wan.pd_length > 0;
    l!("# ---- IPv6: router advertisements and DHCPv6");
    if !track {
        l!("# LAN has no IPv6 prefix (not tracking the WAN), so none of this is used.");
    } else if d6.ra_mode == "disabled" {
        l!("# Router advertisements disabled.");
    } else {
        l!("enable-ra");
        let ctor = format!("constructor:{ifn}");
        let lt = lease(d6.lease_secs);
        let mode = if d6.enabled { d6.ra_mode.as_str() } else { "slaac" };
        match mode {
            "assisted" => {
                l!("# Assisted: SLAAC and DHCPv6 addresses");
                l!("dhcp-range={},{},{ctor},slaac,64,{lt}", d6.range_start, d6.range_end);
            }
            "managed" => {
                l!("# Managed: DHCPv6 addresses only");
                l!("dhcp-range={},{},{ctor},64,{lt}", d6.range_start, d6.range_end);
            }
            "stateless" => {
                l!("# Stateless: SLAAC, DHCPv6 for DNS information only");
                l!("dhcp-range=::,{ctor},ra-stateless,64,{lt}");
            }
            _ => {
                l!("# SLAAC only");
                l!("dhcp-range=::,{ctor},ra-only,64,{lt}");
            }
        }
        if d6.enabled && !d6.dns_servers.is_empty() {
            let v: Vec<String> = d6.dns_servers.iter().map(|s| format!("[{s}]")).collect();
            l!("dhcp-option=option6:dns-server,{}", v.join(","));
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
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file={GEN_DIR}/dnsmasq.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file={GEN_DIR}/dnsmasq.conf --pid-file=/run/vsfw-dnsmasq.pid
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    #[test]
    fn dhcp_and_dns() {
        let s = generate(&sample());
        assert!(s.contains("interface=ens19"));
        assert!(s.contains("server=9.9.9.9"));
        assert!(s.contains("rebind-domain-ok=/plex.direct/"));
        assert!(s.contains("dhcp-range=10.20.30.100,10.20.30.200,255.255.255.0,86400"));
        assert!(s.contains("# Storage\ndhcp-host=aa:bb:cc:00:00:01,10.20.30.10,nas\n"));
        assert!(s.contains("dhcp-host=aa:bb:cc:00:00:02,set:host1,10.20.30.53,dns,3600"));
        assert!(s.contains("dhcp-option=tag:host1,option:dns-server,1.1.1.1"));
        assert!(s.contains("dhcp-boot=tag:efi64,boot.efi,,10.20.30.5"));
        assert!(s.contains("host-record=firewall.example.test,firewall,10.20.30.1"));
    }

    #[test]
    fn ipv6_assisted() {
        let s = generate(&sample());
        assert!(s.contains("enable-ra"));
        assert!(s.contains("dhcp-range=::1000,::2000,constructor:ens19,slaac,64,"));
        assert!(s.contains("dhcp-host=id:00:02:00:00:ab:11:00:11:22:33:44:55:66:77,[::53],dns"));
        assert!(s.contains("dhcp-option=option6:dns-server,[fe80::53]"));
    }

    #[test]
    fn dns_off_keeps_dhcp() {
        let mut c = sample();
        c.dns.enabled = false;
        let s = generate(&c);
        assert!(s.contains("port=0"));
        assert!(s.contains("dhcp-range=10.20.30.100"));
    }
}
