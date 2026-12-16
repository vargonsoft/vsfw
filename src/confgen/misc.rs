//! Smaller generated files: sysctl, Dynamic DNS policy, miniupnpd.

use super::{GEN_DIR, HEADER};
use crate::model::*;
use std::fmt::Write;

pub fn sysctl(_c: &Config) -> String {
    format!(
        "# {HEADER}
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
# Ignore ICMP redirects and source-routed packets.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
# Room for a busy home network's connections (nf_conntrack loads at boot first:
# /usr/lib/modules-load.d/vsfw.conf).
net.netfilter.nf_conntrack_max = 65536
# Any user may ping (ICMP sockets, no raw socket needed): the web interface runs
# Diagnostics > Ping as an unprivileged user. Debian's default, from the optional
# linux-sysctl-defaults package.
net.ipv4.ping_group_range = 0 2147483647
"
    )
}

/// The Dynamic DNS records for vsfw-ddns (JSON, with credentials).
pub fn ddns_policy(c: &Config) -> String {
    let entries = c
        .ddns
        .iter()
        .filter(|d| d.enabled)
        .map(|d| crate::ddns::Entry {
            provider: d.provider.clone(),
            host: d.host.clone(),
            domain: d.domain.clone(),
            username: d.username.clone(),
            password: d.password.clone(),
            secret: d.secret.clone(),
            extra: d.extra.clone(),
            record: d.record.clone(),
            algorithm: d.algorithm.clone(),
            ttl: d.ttl,
            source: c.iface(&d.source).map(|i| i.device.clone()).unwrap_or_default(),
            device: if d.ip_source == "web" { String::new() } else { c.iface(&d.interface).map(|i| i.device.clone()).unwrap_or_default() },
            description: d.description.clone(),
        })
        .collect();
    serde_json::to_string_pretty(&crate::ddns::Policy { entries }).unwrap_or_default() + "\n"
}

pub const UPNP_LEASES: &str = "/var/lib/vsfw/upnp.leases";

/// miniupnpd's unit. Before it starts, its chains are emptied: a rollback restores the
/// ruleset with the mappings of that moment, which the new miniupnpd would not know about;
/// it adds the mappings in its lease file again itself. No StateDirectory=: for this root
/// service systemd would chown /var/lib/vsfw (the web interface's, owned by vsfw) to root.
/// miniupnpd runs as a daemon (as in Debian's own unit): its foreground option `-d`
/// is debug mode, which logged every discovery packet (about 70,000 lines an hour
/// on a home network) and pushed everything else out of the journal.
pub const MINIUPNPD_PID: &str = "/run/vsfw-miniupnpd.pid";

pub fn miniupnpd_unit() -> String {
    let flush = ["upnp_forward", "upnp_prerouting", "upnp_postrouting"].map(|ch| format!("-/usr/sbin/nft flush chain inet vsfw {ch}"));
    unit("UPnP and NAT-PMP (miniupnpd)", &format!("/usr/sbin/miniupnpd -f {GEN_DIR}/miniupnpd.conf -P {MINIUPNPD_PID}"))
        .replace("Type=simple\n", &format!("Type=forking\nPIDFile={MINIUPNPD_PID}\n"))
        .replace(
            "ExecStart=",
            &format!("{}ExecStart=", flush.iter().map(|f| format!("ExecStartPre={f}\n")).collect::<String>()),
        )
}

/// Tailscale: tailscaled (from Tailscale's package) runs while this unit is enabled; the
/// unit applies vsfw's settings to it and can be restarted without disturbing the tailnet.
pub fn tailscale_unit() -> String {
    format!(
        "# {HEADER}
[Unit]
Description=vsfw Tailscale settings
Wants=tailscaled.service
After=tailscaled.service network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={} tailscale configure --policy {}

[Install]
WantedBy=multi-user.target
",
        crate::VSFW_BIN,
        crate::tailscale::POLICY
    )
}

/// Stable UUID-shaped id from the hostname, so UPnP clients see the same router across restarts.
fn stable_uuid(seed: &str) -> String {
    let mut h: u128 = 0x6c62272e07bb014262b821756295c58d;
    for b in seed.bytes() {
        h ^= b as u128;
        h = h.wrapping_mul(0x0000000001000000000000000000013B);
    }
    let s = format!("{h:032x}");
    format!("{}-{}-{}-{}-{}", &s[0..8], &s[8..12], &s[12..16], &s[16..20], &s[20..32])
}

pub fn miniupnpd(c: &Config) -> String {
    let u = &c.upnp;
    let inside: Vec<&Interface> = u.interfaces.iter().filter_map(|id| c.iface(id)).filter(|i| i.enabled).collect();
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    l!("# {HEADER}");
    l!("ext_ifname={}", c.iface(&u.ext_interface).map(|i| i.device.as_str()).unwrap_or(""));
    for i in &inside {
        l!("listening_ip={}", i.device);
    }
    l!("enable_upnp={}", if u.upnp { "yes" } else { "no" });
    l!("enable_natpmp={}", if u.natpmp { "yes" } else { "no" });
    l!("secure_mode={}", if u.secure_mode { "yes" } else { "no" });
    l!("system_uptime=yes");
    l!("uuid={}", stable_uuid(&c.system.hostname));
    match u.wan_address.as_str() {
        "private" => l!("ext_allow_private_ipv4=yes"),
        "stun" => {
            l!("ext_perform_stun=yes");
            l!("ext_stun_host={}", u.stun_host);
            l!("ext_stun_port={}", u.stun_port);
        }
        _ => {}
    }
    l!("# Mappings survive a restart of miniupnpd (and so an apply).");
    l!("lease_file={UPNP_LEASES}");
    l!("");
    l!("# Put mappings in vsfw's own nftables table and chains.");
    l!("upnp_table_name=vsfw");
    l!("upnp_nat_table_name=vsfw");
    l!("upnp_forward_chain=upnp_forward");
    l!("upnp_nat_chain=upnp_prerouting");
    l!("upnp_nat_postrouting_chain=upnp_postrouting");
    l!("");
    l!("# Only clients on the chosen interfaces, only unprivileged ports.");
    for net in inside.iter().filter_map(|i| i.net4()) {
        l!("allow 1024-65535 {net} 1024-65535");
    }
    l!("deny 0-65535 0.0.0.0/0 0-65535");
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confgen::tests::sample;

    #[test]
    fn ddns_policy_lists_enabled_records() {
        let p: crate::ddns::Policy = serde_json::from_str(&ddns_policy(&sample())).unwrap();
        assert_eq!(p.entries.len(), 5, "googledomains is imported disabled; RFC 2136 \"both\" makes two");
        assert_eq!((p.entries[0].provider.as_str(), p.entries[0].device.as_str()), ("namecheap", "ens18"));
    }

    #[test]
    fn upnp_limits_to_lan() {
        let s = miniupnpd(&sample());
        assert!(s.contains("allow 1024-65535 10.20.30.0/24 1024-65535"));
        assert!(s.contains("allow 1024-65535 10.40.0.0/24 1024-65535"));
        assert!(s.contains("listening_ip=ens19.10"));
        assert!(s.contains("ext_ifname=ens18"));
    }

    #[test]
    fn upnp_wan_address() {
        let mut c = sample();
        let s = miniupnpd(&c);
        assert!(!s.contains("ext_allow_private_ipv4") && !s.contains("ext_perform_stun"));
        assert!(s.contains("lease_file=/var/lib/vsfw/upnp.leases"));
        c.upnp.wan_address = "private".into();
        assert!(miniupnpd(&c).contains("ext_allow_private_ipv4=yes"));
        c.upnp.wan_address = "stun".into();
        let s = miniupnpd(&c);
        assert!(s.contains("ext_perform_stun=yes\next_stun_host=stun.l.google.com\next_stun_port=19302"));
    }

    #[test]
    fn upnp_unit_flushes_chains_first() {
        let u = miniupnpd_unit();
        let pre = u.find("ExecStartPre=-/usr/sbin/nft flush chain inet vsfw upnp_forward").unwrap();
        assert!(pre < u.find("ExecStart=/usr/sbin/miniupnpd").unwrap());
        assert!(!u.contains("StateDirectory"), "would chown /var/lib/vsfw to root");
        // A daemon, not debug mode (-d logs every packet).
        assert!(u.contains("Type=forking\nPIDFile=/run/vsfw-miniupnpd.pid\n"), "{u}");
        assert!(u.contains("ExecStart=/usr/sbin/miniupnpd -f /etc/vsfw/generated/miniupnpd.conf -P /run/vsfw-miniupnpd.pid\n"), "{u}");
        assert!(!u.contains(" -d "), "{u}");
        assert_eq!(u.matches("ExecStartPre=").count(), 3);
    }

    #[test]
    fn uuid_is_stable() {
        assert_eq!(stable_uuid("a"), stable_uuid("a"));
        assert_ne!(stable_uuid("a"), stable_uuid("b"));
    }
}

/// The firewall's own resolver when its DNS forwarder runs. Without the forwarder,
/// vsfw-dnswatch writes /etc/resolv.conf with the upstream servers.
pub fn resolv_conf(c: &Config) -> Option<String> {
    if !c.dns.enabled {
        return None;
    }
    let mut o = format!("# {HEADER}\nnameserver 127.0.0.1\n");
    if !c.system.domain.is_empty() {
        o.push_str(&format!("search {}\n", c.system.domain));
    }
    Some(o)
}

/// What vsfw-dnswatch needs to keep the upstream servers current.
pub fn dns_policy(c: &Config) -> String {
    let p = crate::dnswatch::Policy {
        manual: c.system.dns_servers.iter().filter(|s| !c.system.dns_off.contains(s)).map(|s| crate::model::dns_server_system(c, s)).collect(),
        use_isp: c.system.isp_dns,
        off: c.system.dns_off.clone(),
        wan_devices: c.wans().map(|w| w.device.clone()).collect(),
        wan_addr_sets: c.wans().filter(|w| w.ipv4 == "dhcp").map(|w| (super::nft::wan_addr_set(&w.id), w.device.clone())).collect(),
        lan6_devices: c
            .interfaces
            .iter()
            .filter(|i| i.enabled && !i.is_wan() && c.has_ipv6_prefix(i) && c.dhcp6_for(&i.id).is_none_or(|d| d.ra_mode != "disabled"))
            .map(|i| i.device.clone())
            .collect(),
        target: if c.dns.enabled { crate::dnswatch::UPSTREAM.into() } else { "/etc/resolv.conf".into() },
        extra: if !c.dns.enabled && !c.system.domain.is_empty() { vec![format!("search {}", c.system.domain)] } else { vec![] },
    };
    serde_json::to_string_pretty(&p).unwrap_or_default() + "\n"
}

pub const ROOT_KEY: &str = "/usr/share/dns/root.key";

/// unbound as dnsmasq's upstream in resolver mode: local only, small caches.
pub fn unbound_conf(c: &Config) -> String {
    let v6 = c.wans().any(|w| w.ipv6 != "none" && !w.ipv6.is_empty());
    let dnssec = c.dns.dnssec;
    let mut o = format!(
        "# {HEADER}
server:
    interface: {}
    access-control: 127.0.0.0/8 allow
    do-ip6: {}
    username: \"unbound\"
    chroot: \"\"
    directory: \"/etc/unbound\"
    pidfile: \"\"
    use-syslog: no
    logfile: \"\"
    log-time-ascii: no
    verbosity: 0
    num-threads: 1
    msg-cache-size: 4m
    rrset-cache-size: 8m
    key-cache-size: 2m
    neg-cache-size: 1m
    outgoing-range: 256
    num-queries-per-thread: 128
    so-reuseport: no
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    prefetch: yes
    edns-buffer-size: 1232
",
        crate::dot::LISTEN.replace(':', "@"),
        if v6 { "yes" } else { "no" }
    );
    if dnssec {
        o.push_str(&format!("    module-config: \"validator iterator\"\n    trust-anchor-file: \"{ROOT_KEY}\"\n    val-log-level: 1\n"));
    } else {
        o.push_str("    module-config: \"iterator\"\n");
    }
    o.push_str("\nremote-control:\n    control-enable: no\n");
    o
}

pub fn unbound_unit() -> String {
    format!(
        "# {HEADER}
[Unit]
Description=vsfw DNS resolver (unbound)
After=network-online.target
Wants=network-online.target
Before=vsfw-dnsmasq.service

[Service]
Type=simple
ExecStart=/usr/sbin/unbound -d -p -c {GEN_DIR}/unbound.conf
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
"
    )
}

pub fn dot_unit(c: &Config) -> String {
    let bin = crate::VSFW_BIN;
    // Validated: IP addresses and host names only.
    let servers: Vec<String> = c.dns.tls_servers.iter().map(crate::dot::arg).collect();
    format!(
        "# {HEADER}
[Unit]
Description=vsfw DNS over TLS forwarder
After=network-online.target
Wants=network-online.target
Before=vsfw-dnsmasq.service

[Service]
Type=simple
ExecStart={bin} dot {}
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
",
        servers.join(" ")
    )
}

/// A systemd service unit for a vsfw-managed daemon.
/// vsfw-sqm: sets up CAKE once the WAN devices exist; stopping removes it.
pub fn sqm_unit() -> String {
    let bin = crate::VSFW_BIN;
    format!(
        "# {HEADER}
[Unit]
Description=vsfw traffic shaper (CAKE)
After=systemd-networkd.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={bin} sqm
ExecStop={bin} sqm --stop

[Install]
WantedBy=multi-user.target
"
    )
}

pub fn unit(what: &str, exec: &str) -> String {
    format!(
        "# {HEADER}
[Unit]
Description=vsfw {what}
After=network-online.target systemd-networkd.service
Wants=network-online.target

[Service]
Type=simple
ExecStart={exec}
CacheDirectory=vsfw
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
"
    )
}
