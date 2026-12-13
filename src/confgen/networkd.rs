//! systemd-networkd interface files.

use super::HEADER;
use crate::model::*;
use std::fmt::Write;

pub fn wan(c: &Config) -> String {
    let w = &c.interfaces.wan;
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    let dhcp4 = w.ipv4 == "dhcp";
    let dhcp6 = w.ipv6 == "dhcp6";

    l!("# {HEADER}");
    l!("# {} ({})", w.description, w.ifname);
    l!("[Match]");
    l!("Name={}", w.ifname);
    l!("");
    if w.mtu > 0 {
        l!("[Link]");
        l!("MTUBytes={}", w.mtu);
        l!("");
    }
    l!("[Network]");
    l!(
        "DHCP={}",
        match (dhcp4, dhcp6) {
            (true, true) => "yes",
            (true, false) => "ipv4",
            (false, true) => "ipv6",
            (false, false) => "no",
        }
    );
    if !dhcp4 {
        l!("Address={}", w.ipv4);
        if !w.gateway4.is_empty() {
            l!("Gateway={}", w.gateway4);
        }
    }
    l!("IPv6AcceptRA={}", if dhcp6 { "yes" } else { "no" });
    if !dhcp6 {
        l!("LinkLocalAddressing=no");
    }
    l!("IPv4Forwarding=yes");
    l!("IPv6Forwarding=yes");
    l!("# The firewall uses its own DNS forwarder, not the ISP's servers.");
    l!("DNSDefaultRoute=no");
    l!("");
    if dhcp4 {
        l!("[DHCPv4]");
        l!("UseDNS=no");
        l!("UseNTP=no");
        if !w.dhcp_hostname.is_empty() {
            l!("SendHostname=yes");
            l!("Hostname={}", w.dhcp_hostname);
        } else {
            l!("SendHostname=no");
        }
        if !w.dhcp_reject_from.is_empty() {
            l!("# Ignore offers from these DHCP servers (e.g. the modem's own).");
            l!("DenyList={}", w.dhcp_reject_from.join(" "));
        }
        l!("");
    }
    if dhcp6 {
        l!("[DHCPv6]");
        l!("UseDNS=no");
        l!("UseNTP=no");
        if w.pd_length > 0 {
            l!("PrefixDelegationHint=::/{}", w.pd_length);
        }
        if w.ipv6_prefix_only {
            l!("# Only a delegated prefix; no address on the WAN itself.");
            l!("UseAddress=no");
        }
        l!("");
        l!("[IPv6AcceptRA]");
        l!("UseDNS=no");
        if w.pd_length > 0 {
            l!("# Ask for a prefix even if the ISP's router advertisement doesn't say to.");
            l!("DHCPv6Client=always");
        }
        l!("");
    }
    o
}

pub fn lan(c: &Config) -> String {
    let l_ = &c.interfaces.lan;
    let w = &c.interfaces.wan;
    let mut o = String::new();
    macro_rules! l { ($($t:tt)*) => {{ let _ = writeln!(o, $($t)*); }} }
    let track = l_.ipv6_track_wan && w.ipv6 == "dhcp6" && w.pd_length > 0;

    l!("# {HEADER}");
    l!("# {} ({})", l_.description, l_.ifname);
    l!("[Match]");
    l!("Name={}", l_.ifname);
    l!("");
    l!("[Link]");
    l!("RequiredForOnline=no");
    l!("");
    l!("[Network]");
    l!("Address={}", l_.address);
    l!("ConfigureWithoutCarrier=yes");
    l!("IPv6AcceptRA=no");
    l!("# Router advertisements on the LAN are sent by dnsmasq.");
    l!("IPv6SendRA=no");
    l!("IPv4Forwarding=yes");
    l!("IPv6Forwarding=yes");
    l!("DNSDefaultRoute=no");
    if track {
        l!("DHCPPrefixDelegation=yes");
        l!("");
        l!("[DHCPPrefixDelegation]");
        l!("# Take a /64 from the WAN's delegated prefix (pfSense: Track Interface).");
        l!("UplinkInterface={}", w.ifname);
        l!("SubnetId={}", l_.ipv6_prefix_id);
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

    #[test]
    fn wan_file() {
        let s = wan(&sample());
        assert!(s.contains("Name=ens18"));
        assert!(s.contains("DHCP=yes"));
        assert!(s.contains("DenyList=10.0.0.1"));
        assert!(s.contains("PrefixDelegationHint=::/64"));
        assert!(s.contains("Hostname=testhost"));
    }

    #[test]
    fn lan_file_tracks_wan_prefix() {
        let s = lan(&sample());
        assert!(s.contains("Address=10.20.30.1/24"));
        assert!(s.contains("UplinkInterface=ens18"));
        assert!(s.contains("Token=::1"));
    }
}
