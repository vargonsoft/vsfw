# TODO

Features pfSense has that vsfw does not (yet), grouped by how much a home
firewall needs them. "Built, untested" means the generator exists but has not
run against a real ISP.

## Needed before replacing pfSense

- **Packaging leftovers.** An apt repository or release builds, and upgrade
  testing between versions. The network takeover (ifupdown, dhcpcd,
  NetworkManager, a resolv.conf symlink) is untested with NetworkManager and
  a standalone dhcpcd; netplan is not handled.
- **Disk image leftovers** (`packaging/image`). Built and boot-tested in
  QEMU only (UEFI, virtio). Still to do:
  - a kernel update through apt on a running image (kernel-install writing
    the new entry to the ESP) is untested;
  - legacy BIOS boot (only UEFI now), and testing on real hardware and Proxmox;
  - optional appliance-style updates (A/B root partitions, no apt).
- **Dynamic DNS (built in).** Only Namecheap has run against the real
  service; the other 45 are built from their documented APIs and tested
  against recorded replies. Not carried over from pfSense: services that
  have shut down (Google Domains, Yandex, DHS, DyNS, GratisDNS) and those
  pfSense drives through their web login (Hover, one.com). RFC 2136: no
  HMAC-SHA224 keys (rare; imported disabled), replies are not checked for
  the server's TSIG signature, and pfSense's update source address option
  is not carried over.
- **Routing leftovers.** Static routes through a DHCP-assigned gateway
  (pfSense's "WAN_DHCP" routes are skipped on import); choosing the default
  gateway among several WANs.
- **IPv6 end to end (built, untested).** WAN DHCPv6 with prefix delegation,
  WAN router advertisement acceptance, LAN router advertisements (SLAAC,
  stateless DHCPv6, managed, RA only) and RDNSS are generated. Still needed:
  - a test against a real ISP;
  - the delegated prefix and WAN IPv6 state shown on the dashboard;
  - RA options (priority, interval, router lifetime) and DNS in RA;
  - behaviour when the delegated prefix changes (renumbering).
- **Services status.** Status > Services: each service's state, uptime,
  restart count and last failure, with start/stop/restart buttons.
- **ARP/NDP table.** Diagnostics > ARP Table and NDP Table.
- **NTP extras.** NTS (authenticated time, supported by Cloudflare) per
  server.

## Useful soon

- **Diagnostics.** Ping, traceroute, DNS lookup, test TCP port, packet capture
  (tcpdump with pcap download), connection table (conntrack) view and reset.
- **Traffic graphs.** Per-interface throughput on the dashboard and a history
  (small RRD-like ring buffer in the state directory; 256 MB RAM limit).
- **Remote syslog.** Send logs to another host (pfSense Status > System Logs
  > Settings).
- **Notifications.** Email or webhook alerts on gateway down, apply rollback,
  failed logins, Dynamic DNS failure.
- **Users.** More than one administrator, password change in the UI, session
  timeout setting, SSH authorized keys management, optional TOTP.
- **Web UI certificate.** ACME (Let's Encrypt) or an uploaded certificate in
  place of the self-signed one.
- **Updates.** Show pending Debian updates; unattended-upgrades setting.
- **DNS.**
  - Host overrides and domain overrides (pfSense DNS Forwarder > Overrides).
  - DNS over TLS to upstream servers (would need unbound or stubby).
  - Optional DNS Resolver mode (unbound) as in pfSense's default.
- **Smart queueing (SQM).** CAKE or fq_codel on WAN with a bandwidth setting:
  the usual fix for bufferbloat, and simple on Linux (pfSense: limiters).
- **Firewall extras.** Rule schedules, rule separators/groups, floating rules,
  1:1 NAT, manual outbound NAT rules (static port for game consoles),
  per-rule state limits.
- **Aliases.** URL table aliases (block lists fetched on a timer), GeoIP
  country aliases.

## Later or maybe never

- WireGuard VPN (most likely of the VPNs to be wanted), OpenVPN, IPsec.
- Multi-WAN: gateway groups for failover and load balancing.
- PPPoE WAN.
- mDNS repeater across VLANs (Avahi reflector), IGMP proxy (IPTV),
  Wake-on-LAN.
- SNMP.
- Captive portal.
- High availability (CARP / keepalived and config sync).
