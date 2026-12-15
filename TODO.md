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
  QEMU, and running on the owner's Proxmox VM (UEFI), where a kernel update
  through apt (kernel-install writing the new entry to the ESP) worked on
  2026-12-14. Still to do:
  - testing on real hardware (legacy BIOS boot exists since 2026-12-15:
    `build-image.sh --bios`, tested under SeaBIOS in QEMU only; a GRUB
    package update reinstalling the boot code is untested);
  - optional appliance-style updates (A/B root partitions, no apt).
- **Dynamic DNS (built in).** Only Namecheap has run against the real
  service; the other 45 are built from their documented APIs and tested
  against recorded replies. RFC 2136 is tested against BIND 9.20 (all six
  key algorithms, signed replies, source address). Not carried over from
  pfSense: services that have shut down (Google Domains, Yandex, DHS, DyNS,
  GratisDNS) and those pfSense drives through their web login (Hover,
  one.com).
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
- **Multi-WAN gateways.** The default gateway can be chosen per IP version,
  and the other WANs' default routes are backups by metric; tested with
  generated files only (fwdev has one WAN).

## Useful soon

- **Users extras.** WebAuthn/passkeys.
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
