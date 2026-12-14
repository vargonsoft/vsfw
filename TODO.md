# TODO

Features pfSense has that vsfw does not (yet), grouped by how much a home
firewall needs them. "Built, untested" means the generator exists but has not
run against a real ISP.

## Needed before replacing pfSense

- **Packaging leftovers.** `packaging/release.sh` builds the package, image,
  checksums and a signed apt repository; an upgrade from the previous
  release through that repository is tested. Still to do: a public place to
  publish the repository, and the signing key's custody.
- **Disk image leftovers** (`packaging/image`). Built and boot-tested in
  QEMU only (UEFI, virtio). Still to do:
  - a kernel update through apt on a running image (kernel-install writing
    the new entry to the ESP) is untested;
  - legacy BIOS boot (only UEFI now), and testing on real hardware and Proxmox;
  - optional appliance-style updates (A/B root partitions, no apt).
- **Dynamic DNS (built in).** Only Namecheap has run against the real
  service; the other 45 are built from their documented APIs and tested
  against recorded replies. RFC 2136 is tested against BIND 9.20 (all six
  key algorithms, signed replies, source address). Not carried over from
  pfSense: services that have shut down (Google Domains, Yandex, DHS, DyNS,
  GratisDNS) and those pfSense drives through their web login (Hover,
  one.com).
- **IPv6 against a real ISP (built, tested locally).** WAN DHCPv6 with
  prefix delegation, WAN router advertisements, LAN router advertisements
  (all modes, priority, interval, router lifetime, RDNSS and DNSSL) and
  renumbering are tested on an isolated network only. When the delegated
  prefix changes, the old prefix is advertised as deprecated (preferred
  lifetime 0) for two hours; its valid lifetime stays as dnsmasq sends it
  (infinite), so hosts drop the old addresses only when they expire on
  their own or the host reconnects.
- **Multi-WAN gateways.** The default gateway can be chosen per IP version,
  and the other WANs' default routes are backups by metric; tested with
  generated files only (fwdev has one WAN).

## Useful soon

- **Web UI certificate.** ACME (Let's Encrypt) or an uploaded certificate in
  place of the self-signed one.
- **Updates.** Show pending Debian updates (and a newer vsfw from the
  repository); unattended-upgrades setting.
- **DNS.**
  - Domain overrides (pfSense DNS Forwarder > Domain Overrides: a domain
    sent to another server); host overrides are done.
  - DNS over TLS to upstream servers (would need unbound or stubby).
  - Optional DNS Resolver mode (unbound) as in pfSense's default.
- **Smart queueing (SQM).** CAKE or fq_codel on WAN with a bandwidth setting:
  the usual fix for bufferbloat, and simple on Linux (pfSense: limiters).
- **Firewall extras.** Rule schedules, rule separators/groups, floating rules,
  1:1 NAT, manual outbound NAT rules (static port for game consoles),
  per-rule state limits.
- **Aliases.** URL table aliases (block lists fetched on a timer), GeoIP
  country aliases.
- **Notifications.** Email or webhook alerts on gateway down, apply rollback,
  failed logins, Dynamic DNS failure.
- **Remote syslog extras.** TLS (RFC 5425) and a chosen source address
  (pfSense's source address setting is not imported).
- **Users extras.** WebAuthn/passkeys; per-user privileges (pfSense's
  privilege lists; every vsfw user is an administrator).

## Later or maybe never

- WireGuard VPN (most likely of the VPNs to be wanted), OpenVPN, IPsec.
- Multi-WAN: gateway groups for failover and load balancing.
- PPPoE WAN.
- mDNS repeater across VLANs (Avahi reflector), IGMP proxy (IPTV),
  Wake-on-LAN.
- SNMP.
- Captive portal.
- High availability (CARP / keepalived and config sync).
