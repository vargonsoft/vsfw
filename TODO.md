# TODO

What vsfw does not do yet, or has not been tested doing, grouped by how
much a home firewall needs it. "Built, untested" means the code exists but
has not run against the real service or hardware.

## Needed for wider use

- **Updates from releases.** vsfw checks this project's GitHub releases and
  installs a newer one (System > Updates). Tested in QEMU, from a build
  older than a published release; not yet on a real firewall. Still to do:
  - signed checksums: `SHA256SUMS` is not signed, so a release is trusted as
    far as GitHub and HTTPS are;
  - a way back to the previous release from the web interface (today:
    `apt install` an older package by hand).
- **Packaging leftovers.** `packaging/release.sh` can also build a signed apt
  repository; an upgrade through it is tested, but it is not published
  anywhere, and the signing key has no custody plan. The GitHub releases
  may make it unnecessary.
- **Disk images and installer** (`packaging/image`, `packaging/iso`). Built
  and tested in QEMU (UEFI and SeaBIOS; the ISO from a CD and from a USB
  drive), and running on the owner's Proxmox VM (UEFI), where a kernel
  update through apt worked on 2026-12-14. Still to do:
  - memory: in 256 MB without swap a kernel update runs out of memory
    (on the owner's router on 2026-12-16). vsfw now sets up compressed swap
    in memory (zram), and the update completes in a 256 MB test VM; not yet
    on a real 256 MB firewall;
  - testing on real hardware, the ISO included;
  - a GRUB package update reinstalling the BIOS boot code (untested);
  - optional appliance-style updates (A/B root partitions, no apt).
- **Dynamic DNS (built in).** Only Namecheap has run against the real
  service; the other 45 are built from their documented APIs and tested
  against recorded replies. RFC 2136 is tested against BIND 9.20 (all six
  key algorithms, signed replies, source address). Not supported: services
  that have shut down (Google Domains, Yandex, DHS, DyNS, GratisDNS) and
  those with no update API, only a web login (Hover, one.com).
- **IPv6 against a real ISP.** Running on the owner's router since
  2026-12-14 (DHCPv6 prefix delegation, LAN SLAAC and DHCPv6) with no
  known problems; renumbering has not happened there yet. WAN DHCPv6 with
  prefix delegation, WAN router advertisements, LAN router advertisements
  (all modes, priority, interval, router lifetime, RDNSS and DNSSL) and
  renumbering are tested on an isolated network only. When the delegated
  prefix changes, the old prefix is advertised as deprecated (preferred
  lifetime 0) for two hours; its valid lifetime stays as dnsmasq sends it
  (infinite), so hosts drop the old addresses only when they expire on
  their own or the host reconnects.
- **WiFi.** Access points and WiFi as a WAN are tested with simulated
  radios (mac80211_hwsim) in a VM; an access point, firmware detection and
  installation, WiFi 6 and the connected-clients list also on one real card
  (MediaTek MT7925, PCI, on the dev VM). Still to do:
  - WiFi as a WAN on a real card;
  - other cards, USB cards included (only the MT7925 is tested; its driver
    picked up the installed firmware without a restart);
  - channels 52-144 and 160 MHz need a card with radar detection (DFS),
    which the MT7925 lacks: untested;
  - WiFi 7 (802.11be): Debian's hostapd 2.10 does not have it;
  - WPA2/WPA3-Personal only: no WPA-Enterprise (802.1X, RADIUS).
- **Multi-WAN gateways.** The default gateway can be chosen per IP version,
  and the other WANs' default routes are backups by metric; tested with
  generated files only (fwdev has one WAN).

## Useful soon

- **Users extras.** WebAuthn/passkeys.
- **Firewall log: IPv4/IPv6 choice.** Status > Logs > Firewall can filter
  by action and text, not by IP version. IPv4 entries far outnumber IPv6
  ones (about 30 to 1 on the owner's router), so the default 100 lines
  seldom shows any IPv6; for now, more lines or the text `86:dd` (the
  IPv6 type in the logged MAC field).
- **Devices page (host inventory).** One table of every device seen on the
  local networks: icon, name, IPv4 and IPv6 addresses, MAC, vendor, last
  seen; a row opens the detail. Feasible from what vsfw already has:
  - addresses and MACs: DHCP leases, static mappings, ARP/NDP, WiFi
    stations, Client Usage;
  - the detail is Diagnostics > MAC Lookup's (vendor from the IEEE
    registry, address facts, interfaces, lease start and expiry, static
    mapping, WiFi signal and rates, traffic) plus the device's sparkline;
  - names, in order: the owner's name, the static mapping, the DHCP host
    name, then a reverse DNS lookup (local zone first). mDNS and NetBIOS
    names, as Fing shows, would need more (Avahi, or vsfw's own queries).
  New pieces:
  - a saved per-MAC record in the configuration, so it goes into backups:
    name, icon, device type, manufacturer, model, operating system and
    version, notes. The manufacturer defaults to the registry's vendor
    and the type to the icon's; the owner's values replace any guess. A
    name given there also goes into local DNS, as a static mapping's
    does;
  - a device history (first seen, last seen, addresses over time) in
    /var/lib/vsfw; Client Usage keeps devices for 31 days only and has no
    first-seen time;
  - an icon set drawn for vsfw as inline SVG (computer, laptop, phone,
    tablet, TV, media player, game console, printer, camera, speaker,
    smart plug, light, thermostat, access point, switch, NAS, server,
    virtual machine, watch, car, appliance, unknown), chosen from a menu;
    a default guessed from the vendor and host name;
  - devices with random (private) MACs: a phone gets a new MAC per network
    or per day, so it shows as a new device; mark such MACs (the
    locally-administered bit) and say so.
- **Scripts on events.** Run the owner's own scripts when something happens,
  with the details in environment variables. Feasible with what is already
  there:
  - DHCP lease given, renewed or released (IPv4 and IPv6): dnsmasq's
    `dhcp-script` runs on add, old and del, with the MAC, address, host
    name, client ID and lease time. The host name enters local DNS
    (forward and reverse) at the same moment, so "add" with a name doubles
    as "DNS name registered";
  - DHCP request (DISCOVER, REQUEST, NAK) before any lease: only in
    dnsmasq's log, so from the journal, as System > Notifications does;
  - gateway down, degraded and back up: from the gateway monitor, as
    System > Notifications does;
  - WAN address or delegated IPv6 prefix changed (networkd, prefix
    renumbering);
  - WiFi client connected or disconnected (`hostapd_cli -a`);
  - link up or down on an interface;
  - Dynamic DNS update done or failed; configuration applied or rolled
    back; update installed; backup done or failed; Tailscale connected.
  To decide: scripts run as root, so only full administrators may set them,
  and they must have a time limit and run one at a time per event so a
  slow script cannot hold up dnsmasq or the journal follower (dnsmasq
  waits for its script; vsfw's script should queue the event and return).
- **Untested against the real thing.** ACME certificates (only failure
  paths tested; a run against Pebble or Let's Encrypt staging is still to
  do); the unbound resolver mode (unit tests only; unbound is not installed
  on the dev VM).

## Later or maybe never

- WireGuard VPN (most likely of the VPNs to be wanted), OpenVPN, IPsec.
  Tailscale is done (VPN > Tailscale).
- Multi-WAN: gateway groups for failover and load balancing.
- PPPoE WAN.
- mDNS repeater across VLANs (Avahi reflector), IGMP proxy (IPTV),
  Wake-on-LAN.
- SNMP.
- Captive portal.
- High availability (CARP / keepalived and config sync).
