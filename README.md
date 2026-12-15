# vsfw

A pfSense-style web UI and config manager for a Debian 13 firewall.

vsfw keeps one config file (`/etc/vsfw/config.toml`) and generates the system
files that implement it: nftables (firewall and NAT), systemd-networkd
(interfaces, DHCP client, IPv6 prefix delegation), dnsmasq (DNS, DHCP, DHCPv6,
router advertisements), chrony (NTP) and miniupnpd (UPnP/NAT-PMP). Dynamic
DNS is built in (46 services, including Namecheap, Cloudflare, Route 53,
Azure DNS, Duck DNS, No-IP, the dyndns2 protocol and a custom URL), as are
RFC 2136 updates signed with a TSIG key to an own DNS server. DNS over TLS
is built in as well; an optional resolver mode uses unbound.
It can import a pfSense `config.xml` and reports anything it can't carry over.

## Status

- Working: importer, generators, web UI; any number of WAN/LAN interfaces,
  VLANs; host, network, port, URL table and GeoIP aliases; live apply with
  automatic rollback.
- Firewall: rules with schedules, separators, floating rules and connection
  limits; port forwards, 1:1 NAT and automatic, hybrid or manual outbound
  NAT; CAKE traffic shaping (SQM).
- DNS: host and domain overrides; upstream over plain DNS, DNS over TLS, or
  unbound resolving with DNSSEC.
- System: users who are administrators or limited to chosen sections, with
  optional two-factor login (TOTP) and SSH keys; web certificate uploaded or
  from ACME; Debian updates (check, install, automatic); email and webhook
  notifications; NTS for time servers; static routes through a DHCP gateway
  and a chosen default WAN.
- Status and logs: firewall, service and login logs, and remote syslog (UDP,
  TCP or TLS, RFC 3164 or 5424, chosen source address); traffic graphs (last
  hour, day and 30 days); Status > Services (start, stop, restart).
- Diagnostics: ARP and NDP tables, ping, traceroute, DNS lookup, TCP port
  test, packet capture (pcap download) and the connection states (view,
  reset).
- Not yet: see [TODO.md](TODO.md).

## Install

Build the package on Debian 13 (Rust needed only for building) and install it:

```sh
sh packaging/build-deb.sh                    # target/vsfw_<version>_<arch>.deb
sudo apt install ./target/vsfw_*.deb
```

The package adds a `vsfw` system user and the `vsfw` service (the web
interface, HTTPS on the configured port, 443 by default). The web interface
runs unprivileged and changes the system only through `sudo vsfw
apply|confirm|rollback|logs` (see `/etc/sudoers.d/vsfw`); the apply engine
generates the system files itself from `/etc/vsfw/config.toml`. Then:

```sh
sudo -u vsfw vsfw import config.xml --map vtnet1=ens18 --map vtnet0=ens19 -o /etc/vsfw/config.toml
sudo vsfw passwd admin                         # asks twice; restarts the web interface
sudo systemctl restart vsfw
```

Nothing on the network changes until Apply is selected. dnsmasq, chrony
and nftables are installed as dependencies; install `miniupnpd` for UPnP,
and `unbound` with `dns-root-data` for the resolver mode.
vsfw runs these under its own `vsfw-*` units and disables the
distribution's.

On the first Apply, vsfw takes the devices it configures over from the
other network managers: their stanzas in `/etc/network/interfaces` are
commented out, NetworkManager gets an unmanaged-devices drop-in, a
standalone `dhcpcd.service` is stopped and disabled, and generated
`.network` files for the same devices (netplan's `10-netplan-*`) are masked
in `/etc/systemd/network`. A rollback puts all of it back.

### Releases and the apt repository

```sh
sh packaging/release.sh --image --sign <gpg key>   # target/release/<version>/ and target/apt/
```

builds the package, the disk image, `SHA256SUMS` and an apt repository
(`target/apt`, kept between releases so it holds every version). Publish
that directory with any web server; firewalls then install and upgrade with
apt (the `.sources` stanza is in the script's header).

## Disk image

`packaging/image/build-image.sh` builds a minimal Debian 13 system with vsfw
preinstalled, x86-64, in two forms: UEFI (systemd-boot) and legacy BIOS
such as SeaBIOS (`--bios`: GRUB). No documentation,
translations or drivers a firewall does not use (graphics, sound, wireless,
cameras, most file systems).

```sh
sh packaging/build-deb.sh
sudo sh packaging/image/build-image.sh         # target/image/vsfw-<version>-x86_64-uefi.raw and .qcow2
sudo sh packaging/image/build-image.sh --bios  # target/image/vsfw-<version>-x86_64-bios.raw and .qcow2
python3 -I packaging/image/smoke-test.py target/image/vsfw-<version>-x86_64-uefi.qcow2
python3 -I packaging/image/smoke-test.py --bios target/image/vsfw-<version>-x86_64-bios.qcow2
```

Write the .raw file to a disk, or import the .qcow2 into a virtual machine:
the uefi image with UEFI firmware (Proxmox: BIOS "OVMF (UEFI)", with an EFI
disk without pre-enrolled keys), the bios image with legacy BIOS (Proxmox's
default, SeaBIOS). The root partition grows
to the size of the disk at first boot. The console (screen and serial port)
opens the vsfw menu: assign the network ports, set the admin password, apply,
then continue in the web interface. Root has no password; the menu has a
shell. SSH accepts keys only. Kernel and security updates install with apt
as on any Debian system.

## Console

`sudo vsfw console` opens a recovery menu for when the web interface is out
of reach: assign network ports, set an interface address (with a new DHCP
range when the subnet changes), reset a user's password, restore an earlier
configuration from the history, apply (with the same confirm-or-roll-back
window as the web interface), restart the web interface, reboot.
`sudo systemctl enable --now vsfw-console@tty1` (or `@ttyS0` for a serial
port) shows it in place of the login prompt, like pfSense. The menu asks for
no password and includes a root shell.

## Commands

```sh
vsfw import config.xml --map vtnet1=ens18 --map vtnet0=ens19 -o /etc/vsfw/config.toml
vsfw generate -c /etc/vsfw/config.toml -o /tmp/out   # write files under /tmp/out, apply nothing
vsfw passwd admin -c /etc/vsfw/config.toml            # set a password (hidden; or one line on stdin)
vsfw serve                                            # HTTPS on the configured web UI port
```

## Development

Build and test on the Debian dev VM (`cargo test`, `cargo build`). For local
testing, `vsfw serve --dev-http --listen 127.0.0.1:8443` serves plain HTTP on
loopback only; reach it through an SSH tunnel:

```sh
ssh -N -L 18443:127.0.0.1:8443 fwdev.example.net
```

Tests use `tests/fixtures/pfsense-sample.xml`, a synthetic config. Never commit
a real pfSense backup: it holds password hashes and keys.
