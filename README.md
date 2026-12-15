<p align="center"><img src="static/logo.svg" alt="vsfw logo" width="120"></p>

# vsfw

A firewall and router for Debian 13 with a web interface in the style of
pfSense.

vsfw keeps the whole configuration in one file, `/etc/vsfw/config.toml`, and
generates the system files that implement it:

- nftables: firewall and NAT;
- systemd-networkd: interfaces, VLANs, DHCP client, IPv6 prefix delegation;
- dnsmasq: DNS, DHCP, DHCPv6, router advertisements;
- chrony: NTP;
- miniupnpd: UPnP and NAT-PMP.

Other services are built into the one `vsfw` binary: dynamic DNS, DNS over
TLS, gateway monitoring, notifications, backups and remote syslog.

vsfw imports a pfSense `config.xml` and reports anything it cannot carry over.

> **Status:** young software, under active development. It runs a home
> router on fiber (IPv4 and IPv6) every day. Read [TODO.md](TODO.md)
> before relying on it.

## Features

**Firewall and NAT**
- Rules per interface, with:
  - floating rules, separators and schedules;
  - connection limits and logging.
- Aliases: hosts, networks, ports, URL tables and GeoIP.
- Port forwards, with NAT reflection.
- 1:1 NAT.
- Outbound NAT: automatic, hybrid or manual.
- CAKE traffic shaping (SQM).
- Connection states: view and reset.

**Interfaces and routing**
- Any number of WAN and LAN interfaces, and VLANs.
- WAN addresses: DHCP or static.
- IPv6: DHCPv6 prefix delegation, with LAN SLAAC, DHCPv6 and router
  advertisements.
- Static routes, and a choice of default WAN.
- Gateway monitoring: latency and loss, judged against thresholds.

**DNS and DHCP**
- DHCP and DHCPv6 servers, with static mappings.
- DNS forwarder:
  - host and domain overrides;
  - upstream over plain DNS, DNS over TLS, or unbound resolving with DNSSEC.
- Dynamic DNS:
  - 46 services, including Cloudflare, Route 53, Namecheap, Duck DNS, No-IP,
    dyndns2 and custom URLs;
  - RFC 2136 updates signed with TSIG.

**Services**
- UPnP and NAT-PMP.
- NTP server, with NTS for upstream time servers.
- Tailscale.

**System**
- Users:
  - administrators, or users limited to chosen sections;
  - two-factor login (TOTP), and SSH keys.
- Web certificate: uploaded, or from ACME (Let's Encrypt and others).
- Debian updates: check, install, and automatic updates.
- Email and webhook notifications.
- Remote syslog over UDP, TCP or TLS.
- Configuration history: see every change and restore any version.
- Full encrypted backups (AES-256-GCM, from a passphrase):
  - kept locally, and copied to SFTP, SMB, WebDAV or S3-compatible storage;
  - on a schedule or on demand;
  - restored from the web interface or the console.

**Status and diagnostics**
- Dashboard.
- Traffic graphs: last hour, day and 30 days.
- Client usage: the devices that used the most internet traffic in the last
  hour, day, week or month.
- DHCP leases, UPnP mappings, routes and logs.
- Services: start, stop, restart.
- ARP and NDP tables.
- Ping and traceroute, with output as it arrives.
- DNS lookup and TCP port test.
- Packet capture, downloaded as pcap.

## How it works

- **The web interface runs unprivileged**, as the `vsfw` user. It changes
  the system only through a few `sudo vsfw ...` commands (see
  `packaging/sudoers`), and those commands generate the system files from
  the configuration themselves.
- **Changes take effect only on Apply.** Each apply starts a rollback
  timer. If the change is not confirmed in time (say it cut off the browser),
  vsfw puts the previous files back and restores the network.
- **Nothing is left behind.** vsfw runs the services under its own `vsfw-*`
  units and disables the distribution's copies. On the first apply, it takes
  the devices it configures over from ifupdown, NetworkManager, dhcpcd and
  netplan. A rollback undoes all of it.
- **Every saved configuration is kept in a history**, with who changed it
  and when.

## Requirements

vsfw is small:
- **Memory:** 256 MB of RAM.
- **Disk:** 512 MB. 1 GB is recommended:
  - a kernel update keeps two kernels for a while;
  - installing Tailscale needs 200 MB free.
- **CPU:** x86-64 for the disk images. The package builds anywhere Debian 13
  and Rust run.
- **Network:** two network ports, or one with VLANs.
- **Hardware:** physical or virtual, such as Proxmox or another KVM host.

## Install

### Disk image

`packaging/image/build-image.sh` builds a minimal Debian 13 system for
x86-64 with vsfw preinstalled. It comes in two forms: UEFI (systemd-boot), or
legacy BIOS (`--bios`, GRUB).

```sh
sh packaging/build-deb.sh
sudo sh packaging/image/build-image.sh          # target/image/vsfw-<version>-x86_64-uefi.raw and .qcow2
sudo sh packaging/image/build-image.sh --bios   # ...-bios.raw and .qcow2
```

Write the `.raw` file to a disk, or import the `.qcow2` into a virtual
machine. In Proxmox, use OVMF (UEFI) for the UEFI image, with an EFI disk
without pre-enrolled keys, or the default SeaBIOS for the BIOS image.

At first boot:
- The root partition grows to fill the disk.
- The console (screen and serial port) opens the vsfw menu: assign the
  network ports, set the admin password, apply, then continue in the web
  interface.

Root has no password; the menu includes a shell. SSH accepts keys only.

### Package on an existing Debian 13 system

```sh
sh packaging/build-deb.sh                       # needs Rust; target/vsfw_<version>_<arch>.deb
sudo apt install ./target/vsfw_*.deb
sudo vsfw passwd admin                          # asks twice; restarts the web interface
```

The web interface listens on HTTPS, port 443 by default. To start from a
pfSense backup:

```sh
sudo -u vsfw vsfw import config.xml --map vtnet1=ens18 --map vtnet0=ens19 -o /etc/vsfw/config.toml
sudo systemctl restart vsfw
```

dnsmasq, chrony and nftables are installed as dependencies. The optional
features need their own packages:
- `miniupnpd` for UPnP;
- `unbound` and `dns-root-data` for resolver mode;
- `tailscale` for Tailscale.

### Versions

Versions are dates: **`YYYY.MM.DD.N`**.
- The date is the date of the last commit.
- `N` is the number of commits in the history.

So every commit has its own version, and versions only go up.
`packaging/version.sh` prints the version of the checkout. A build with
uncommitted changes adds `+dirty`. Ready-made packages, disk images and
checksums are on the
[releases page](https://github.com/vargonsoft/vsfw/releases).

### Releases and an apt repository

```sh
sh packaging/release.sh --image --sign <gpg key>
```

This builds the package, the disk images, `SHA256SUMS` and a signed apt
repository in `target/apt`. Publish that directory with any web server, and
firewalls can then install and upgrade vsfw with apt. The `.sources` stanza
is in the script's header.

## Console

`sudo vsfw console` opens a recovery menu for when the web interface is out
of reach. From it you can:
- assign network ports;
- set an interface address (with a new DHCP range when the subnet changes);
- reset a user's password;
- restore an earlier configuration or a backup;
- apply;
- restart the web interface, or reboot.

`sudo systemctl enable --now vsfw-console@tty1` (or `@ttyS0`) shows the menu
in place of the login prompt. The menu asks for no password.

## Commands

```sh
vsfw import config.xml --map vtnet1=ens18 -o config.toml   # convert a pfSense backup
vsfw generate -c /etc/vsfw/config.toml -o /tmp/out         # write the files under /tmp/out; apply nothing
vsfw passwd admin                                          # set a password (hidden, or one line on stdin)
vsfw serve                                                 # the web interface
vsfw --help                                                # everything else
```

## Development

vsfw is written in Rust (axum and maud), with no JavaScript framework. Build
and test on Debian 13:

```sh
cargo test
cargo build
vsfw serve --dev-http --listen 127.0.0.1:8443   # plain HTTP, loopback only
```

Tests use `tests/fixtures/pfsense-sample.xml`, a synthetic configuration.
Never commit a real pfSense backup: it holds password hashes and keys.

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
