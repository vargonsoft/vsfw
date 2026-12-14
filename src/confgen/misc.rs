//! Smaller generated files: sysctl, ddclient, miniupnpd.

use super::HEADER;
use crate::model::*;
use std::fmt::Write;

pub fn sysctl(_c: &Config) -> String {
    format!(
        "# {HEADER}
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
# Ignore ICMP redirects and source-routed packets, as pfSense does.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
# Room for a busy home network's connections.
net.netfilter.nf_conntrack_max = 65536
"
    )
}

const NAMECHEAP_SERVER: &str = "dynamicdns.park-your-domain.com";

pub fn ddclient(c: &Config) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    l!("# {HEADER}");
    l!("daemon=300");
    l!("syslog=yes");
    l!("ssl=yes");
    l!("");

    // Namecheap uses one password per domain, so group hosts by domain + password + IP source.
    let mut groups: Vec<(&str, &str, String, Vec<&str>)> = vec![];
    for d in c.ddns.iter().filter(|d| d.enabled && d.provider == "namecheap") {
        let source = if d.ip_source == "web" {
            "usev4=webv4, webv4=ipify-ipv4".to_string()
        } else {
            format!("usev4=ifv4, ifv4={}", c.iface(&d.interface).map(|i| i.device.as_str()).unwrap_or("?"))
        };
        match groups.iter_mut().find(|g| g.0 == d.domain && g.1 == d.password && g.2 == source) {
            Some(g) => g.3.push(&d.host),
            None => groups.push((&d.domain, &d.password, source, vec![&d.host])),
        }
    }
    for (domain, password, source, hosts) in groups {
        l!("{source}");
        l!("protocol=namecheap");
        l!("server={NAMECHEAP_SERVER}");
        l!("login={domain}");
        l!("password='{}'", password.replace('\'', ""));
        l!("{}", hosts.join(","));
        l!("");
    }
    o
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
    fn ddclient_groups_hosts_by_password() {
        let s = ddclient(&sample());
        // The two sample entries have different passwords, so two groups.
        assert_eq!(s.matches("protocol=namecheap").count(), 2);
        assert!(s.contains("login=example.test"));
        assert!(s.contains("usev4=ifv4, ifv4=ens18"));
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
        manual: c.system.dns_servers.iter().filter(|s| !c.system.dns_off.contains(s)).cloned().collect(),
        use_isp: c.system.isp_dns,
        off: c.system.dns_off.clone(),
        wan_devices: c.wans().map(|w| w.device.clone()).collect(),
        wan_addr_sets: c.wans().filter(|w| w.ipv4 == "dhcp").map(|w| (super::nft::wan_addr_set(&w.id), w.device.clone())).collect(),
        target: if c.dns.enabled { crate::dnswatch::UPSTREAM.into() } else { "/etc/resolv.conf".into() },
        extra: if !c.dns.enabled && !c.system.domain.is_empty() { vec![format!("search {}", c.system.domain)] } else { vec![] },
    };
    serde_json::to_string_pretty(&p).unwrap_or_default() + "\n"
}

/// A systemd service unit for a vsfw-managed daemon.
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
