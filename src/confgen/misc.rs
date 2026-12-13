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
    let mut groups: Vec<(&str, &str, &str, Vec<&str>)> = vec![];
    for d in c.ddns.iter().filter(|d| d.enabled && d.provider == "namecheap") {
        match groups.iter_mut().find(|g| g.0 == d.domain && g.1 == d.password && g.2 == d.ip_source) {
            Some(g) => g.3.push(&d.host),
            None => groups.push((&d.domain, &d.password, &d.ip_source, vec![&d.host])),
        }
    }
    for (domain, password, source, hosts) in groups {
        if source == "web" {
            l!("usev4=webv4, webv4=ipify-ipv4");
        } else {
            l!("usev4=ifv4, ifv4={}", c.interfaces.wan.ifname);
        }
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
    let lan_net = c.lan_net4().unwrap_or_default();
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    l!("# {HEADER}");
    l!("ext_ifname={}", c.interfaces.wan.ifname);
    l!("listening_ip={}", c.interfaces.lan.ifname);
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
    l!("# Only LAN clients, only unprivileged ports.");
    if !lan_net.is_empty() {
        l!("allow 1024-65535 {lan_net} 1024-65535");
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
        assert!(s.contains("ext_ifname=ens18"));
    }

    #[test]
    fn uuid_is_stable() {
        assert_eq!(stable_uuid("a"), stable_uuid("a"));
        assert_ne!(stable_uuid("a"), stable_uuid("b"));
    }
}
