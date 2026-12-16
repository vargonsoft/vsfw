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
  - testing on real hardware, the ISO included;
  - a GRUB package update reinstalling the BIOS boot code (untested);
  - the images are 330 MB, so a VM imported from one must have its disk
    grown before updates fit; the image could grow itself, or ship larger;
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
