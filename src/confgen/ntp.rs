//! chrony: time synchronization, and an NTP server for LAN interfaces.

use super::HEADER;
use crate::model::*;
use std::fmt::Write;

/// Under /etc/chrony: the Debian AppArmor profile for chronyd only allows reading its configuration there.
pub const CONF: &str = "/etc/chrony/vsfw.conf";

/// Public NTP servers offered in the web UI: (address, pool, note).
pub const KNOWN: &[(&str, bool, &str)] = &[
    ("pool.ntp.org", true, "NTP Pool Project, worldwide volunteers"),
    ("2.debian.pool.ntp.org", true, "NTP Pool Project, Debian zone (IPv4 and IPv6)"),
    ("time.cloudflare.com", false, "Cloudflare, anycast; NTS"),
    ("nts.netnod.se", false, "Netnod, Sweden; NTS"),
    ("time.nist.gov", false, "NIST, United States"),
    ("time.apple.com", false, "Apple"),
    ("time.google.com", false, "Google; smears leap seconds, do not mix with other servers"),
];

/// Servers known to offer NTS; added with NTS on.
pub const NTS_KNOWN: &[&str] = &["time.cloudflare.com", "nts.netnod.se", "ptbtime1.ptb.de", "ntppool1.time.nl"];

pub fn chrony_conf(c: &Config) -> String {
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    l!("# {HEADER}");
    for s in c.ntp.servers.iter().filter(|s| s.enabled) {
        let nts = if s.nts { " nts" } else { "" };
        if s.pool {
            l!("pool {} iburst maxsources 4{nts}", s.address);
        } else {
            l!("server {} iburst{nts}", s.address);
        }
    }
    if c.ntp.servers.iter().any(|s| s.enabled && s.nts) {
        l!("# NTS: keys and cookies are kept, so a restart needs no new key exchange (TCP port 4460).");
        l!("ntsdumpdir /var/lib/chrony");
    }
    l!("driftfile /var/lib/chrony/chrony.drift");
    l!("# Step the clock when it is far off during the first updates (e.g. after boot without a battery-backed clock).");
    l!("makestep 1.0 3");
    l!("rtcsync");
    // Leap seconds from tzdata's list (chrony 4.4+). The "right/" zones that leapsectz
    // reads are not in the image, which chrony reported at every start.
    l!("leapseclist /usr/share/zoneinfo/leap-seconds.list");
    let served: Vec<&Interface> = c.ntp.serve.iter().filter_map(|id| c.iface(id)).filter(|i| i.enabled && !i.is_wan()).collect();
    if served.is_empty() {
        l!("# Not serving time to other hosts.");
        l!("port 0");
    } else {
        l!("# Serve time to: {}. The firewall opens UDP 123 on these interfaces only.", served.iter().map(|i| i.label()).collect::<Vec<_>>().join(", "));
        for i in &served {
            if is_cidr4(&i.ipv4) {
                l!("allow {}", i.ipv4);
            }
            if i.ipv6 != "none" {
                l!("allow fe80::/10");
            }
        }
        if served.iter().any(|i| i.ipv6 != "none") {
            l!("# IPv6 prefixes can change (prefix delegation), so IPv6 is allowed by the firewall rules alone.");
            l!("allow ::/0");
        }
    }
    o
}

pub fn unit() -> String {
    format!(
        "# {HEADER}
[Unit]
Description=vsfw time synchronization (chrony)
After=network-online.target systemd-networkd.service
Wants=network-online.target
Conflicts=chrony.service systemd-timesyncd.service

[Service]
Type=simple
# chronyd drops to _chrony after start: its state (drift, NTS keys) and the
# command socket directory must belong to that user, or it cannot save its
# state and disables the socket (chronyc then cannot show NTS or change anything).
ExecStartPre=+/usr/bin/install -d -o _chrony -g _chrony -m 0750 /run/chrony /var/lib/chrony
ExecStartPre=+/usr/bin/chown -R _chrony:_chrony /var/lib/chrony
ExecStart=/usr/sbin/chronyd -n -f {CONF}
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_and_serving() {
        let mut c = Config::default();
        c.interfaces[1].ipv4 = "10.0.0.1/24".into();
        c.ntp.servers.push(NtpServer { address: "time.cloudflare.com".into(), ..Default::default() });
        c.ntp.servers.push(NtpServer { address: "10.0.0.5".into(), enabled: false, ..Default::default() });
        c.ntp.servers.push(NtpServer { address: "nts.netnod.se".into(), nts: true, ..Default::default() });
        let s = chrony_conf(&c);
        assert!(s.contains("pool 2.debian.pool.ntp.org iburst maxsources 4\nserver time.cloudflare.com iburst\n"));
        assert!(!s.contains("10.0.0.5"));
        assert!(s.contains("server nts.netnod.se iburst nts\n") && s.contains("ntsdumpdir /var/lib/chrony\n"));
        assert!(s.contains("port 0"));
        assert!(s.contains("leapseclist /usr/share/zoneinfo/leap-seconds.list\n") && !s.contains("leapsectz"));
        c.ntp.serve = vec!["lan".into()];
        let s = chrony_conf(&c);
        assert!(s.contains("allow 10.0.0.1/24") && !s.contains("port 0"));
    }
}
