<p align="center"><img src="static/logo.svg" alt="vsfw logo" width="120"></p>

# vsfw

A firewall and router for Debian 13, managed from a web interface.

vsfw keeps the whole configuration in one file, `/etc/vsfw/config.toml`, and
generates the system files that implement it:

- nftables: firewall and NAT;
- systemd-networkd: interfaces, VLANs, bridges, DHCP client, IPv6 prefix delegation;
- dnsmasq: DNS, DHCP, DHCPv6, router advertisements;
- chrony: NTP;
- miniupnpd: UPnP and NAT-PMP.

Other services are built into the one `vsfw` binary: dynamic DNS, DNS over
TLS, gateway monitoring, notifications, backups and remote syslog.

vsfw imports a pfSense `config.xml` and reports anything it cannot carry over.

> **Status:** young software, under active development. It runs a home
> router on fiber (IPv4 and IPv6) every day. Read [TODO.md](TODO.md)
> before relying on it.

![The dashboard](docs/screenshots/web-dashboard.png)

## Features

**Firewall and NAT**
- Rules per interface, with:
  - floating rules, separators and schedules;
  - connection limits and logging.
- Aliases: hosts, networks, ports, URL tables and GeoIP.
- Port forwards, with NAT reflection.
- 1:1 NAT.
- Outbound NAT: automatic, hybrid or manual.
- Traffic shaping and QoS:
  - CAKE smart queue management per WAN (no bufferbloat, fair between hosts);
  - priority rules (Highest, High, Normal, Low) by host, network, alias,
    protocol and port, in both directions;
  - bandwidth limits for a host, network, alias or a whole LAN: each host
    on its own or shared;
  - a status page: rate, queueing delay and drops per priority.
- Connection states: view and reset.

**Interfaces and routing**
- Any number of WAN and LAN interfaces, VLANs, and bridges that join
  network ports into one LAN.
- WiFi access points (hostapd, an optional package): several networks
  (SSIDs) per card, WPA2 and WPA3, each network its own subnet or part of a
  LAN through a bridge.
- WiFi as a WAN (wpa_supplicant, an optional package): a WiFi card joins
  another network (WPA2 or WPA3) and works as any other WAN.
- WiFi firmware: cards whose driver lacks its firmware are detected and the
  Debian firmware package is offered (adding the non-free-firmware component
  when needed); access points list their connected clients.
- WAN addresses: DHCP or static.
- IPv6: DHCPv6 prefix delegation, with LAN SLAAC, DHCPv6 and router
  advertisements; one /64 per network for ISPs that delegate /64s one at a
  time ([AT&T Fiber](docs/ATTFiberIPv6.md)).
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
- Optional packages, from a fixed list of ones safe on a firewall: guest
  agents for Proxmox/QEMU, VMware and Hyper-V, and mtr, iperf3 and ethtool.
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
- Devices: every device on the local networks and the firewall itself, online or
  not, with vendor, addresses, DHCP lease and when it was first and last seen. Each
  can be given a name (which goes into local DNS), an icon, type, manufacturer,
  model, operating system and notes, and old ones can be deleted.
- DHCP leases, UPnP mappings, routes and logs.
- Services: start, stop, restart.
- ARP and NDP tables.
- Ping and traceroute, with output as it arrives.
- DNS lookup and TCP port test.
- MAC lookup: the vendor (IEEE registry, offline), what the address itself says
  (random or assigned, multicast ranges), and everything the firewall knows about
  it (DHCP, ARP and NDP, WiFi, client usage). MAC addresses on other pages link to it.
- Packet capture, downloaded as pcap.
- Network ports: link, speed, duplex, driver and error counters; with
  ethtool, firmware, link modes and driver statistics.
- With the optional packages: mtr reports, and throughput tests with iperf3
  (against a server, or the firewall as the server for a LAN machine).

## Screenshots

From a test install of the 2026.12.15.108 release, with the synthetic sample
configuration from `tests/fixtures` imported.

| | |
|---|---|
| ![Firewall rules](docs/screenshots/web-rules.png) | ![Interface assignments](docs/screenshots/web-interfaces.png) |
| Firewall rules, per interface | Interface assignments, with VLANs |
| ![Traffic graphs](docs/screenshots/web-traffic.png) | ![DHCP server](docs/screenshots/web-dhcp.png) |
| Traffic graphs | DHCP server |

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
- **Memory:** 256 MB of RAM at least; 512 MB is recommended. Below 512 MB,
  a kernel update needs the compressed swap in memory (zram) that vsfw sets
  up at start-up: half the RAM, used only when memory runs short.
- **Disk:** 512 MB. 1 GB is recommended:
  - a kernel update keeps two kernels for a while;
  - installing Tailscale needs 200 MB free.
- **CPU:** x86-64 for the disk images. The package builds anywhere Debian 13
  and Rust run.
- **Network:** two network ports, or one with VLANs.
- **Hardware:** physical or virtual, such as Proxmox or another KVM host.

## Install

Download a release from the
[releases page](https://github.com/vargonsoft/vsfw/releases). Each one has:

| File | Use |
|---|---|
| `vsfw-<version>-x86_64.iso` | The installer: boot it from a CD, a USB drive or a VM's CD drive, and it installs vsfw on a disk |
| `vsfw-<version>-x86_64-bios.qcow2` | Virtual machines with legacy BIOS (SeaBIOS); the one to use on Proxmox |
| `vsfw-<version>-x86_64-uefi.qcow2` | Virtual machines with UEFI firmware (OVMF) |
| `vsfw-<version>-x86_64-uefi.raw.zst` | A disk or USB drive, for a PC that boots with UEFI |
| `vsfw-<version>-x86_64-bios.raw.zst` | A disk or USB drive, for a PC with legacy BIOS |
| `vsfw_<version>_amd64.deb` | An existing Debian 13 system |
| `SHA256SUMS` | Checksums of the files above |

The installer ISO is the simplest way in, on a PC or in a virtual machine.
The disk images are the same systems, ready to import or write directly:
on Proxmox, use the BIOS image (see below); on a PC, pick UEFI unless the
machine only has legacy BIOS. Every image is a minimal Debian 13 with vsfw
preinstalled.

```sh
V=2026.12.15.101          # the release to install
U=https://github.com/vargonsoft/vsfw/releases/download/v$V
curl -LO $U/vsfw-$V-x86_64-bios.qcow2 -LO $U/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

### The installer ISO

The ISO boots from a CD, a USB drive or a virtual machine's CD drive, with
legacy BIOS or UEFI. It holds both disk images, and writes the one that
matches the firmware it booted with:
1. Choose **Install vsfw** in the boot menu, or the serial console entry to
   install over a serial port (115200 baud).
2. Pick the target disk. The list shows each disk's size, model and any
   existing partitions, and leaves out the installation media.
3. Type `yes` to erase that disk. The installer writes the image, reads it
   back and checks it against the image's checksum.
4. Remove the ISO, or make the disk the first boot device, and restart.

| | |
|---|---|
| ![Installer boot menu](docs/screenshots/installer-1-boot-menu.png) | ![Installation finished](docs/screenshots/installer-5-done.png) |

The target disk needs at least 512 MB. The installer runs in 256 MB of RAM.

For a USB drive, write the ISO itself to the drive, the same way as the
raw images below: `sudo dd if=vsfw-$V-x86_64.iso of=/dev/sdX bs=4M
conv=fsync status=progress`, or balenaEtcher or Rufus (DD mode). Then pick
the USB drive in the PC's boot menu: with legacy BIOS, a PC boots only the
first hard disk unless told otherwise, and a USB drive counts as one.

### Proxmox VE

Use the **BIOS image** on Proxmox. Proxmox's UEFI firmware reserves the top
64 MB of the VM's memory before Linux starts. In a 256 MB VM, that leaves
the system about 145 MB under UEFI, against about 210 MB under SeaBIOS
(Proxmox's default).

Run these on the Proxmox host as root. Replace the parts that differ on
your host:
- `100`: a free VM ID;
- `local-lvm`: the storage to use;
- `vmbr0` and `vmbr1`: the bridges for WAN (towards the modem) and LAN.

```sh
cd /root && curl -LO $U/vsfw-$V-x86_64-bios.qcow2   # with V and U set as above
qm create 100 --name vsfw --ostype l26 --machine q35 --cpu host --cores 1 --memory 512 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:0,import-from=/root/vsfw-$V-x86_64-bios.qcow2 \
  --boot order=scsi0 --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr1 \
  --serial0 socket --onboot 1
qm start 100
```

Then open the VM's console in the Proxmox web interface, or the serial
console with `qm terminal 100` (Ctrl-O to leave).

**With the installer ISO instead:** upload `vsfw-$V-x86_64.iso` to an ISO
storage (here `local`), then create the VM with an empty 1 GB disk and the
ISO in its CD drive:

```sh
qm create 100 --name vsfw --ostype l26 --machine q35 --cpu host --cores 1 --memory 512 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:1 --ide2 local:iso/vsfw-$V-x86_64.iso,media=cdrom \
  --boot 'order=scsi0;ide2' --net0 virtio,bridge=vmbr0 --net1 virtio,bridge=vmbr1 \
  --serial0 socket --onboot 1
qm start 100
```

The empty disk is first in the boot order, so the VM starts from the ISO
until vsfw is installed, and from the disk after that.

Notes:
- **Memory:** 256 MB runs the firewall: measured in a 256 MB SeaBIOS VM
  after setup, about 115 MB is still available. A kernel update needs more
  while it unpacks the kernel; in 256 MB it completes with the compressed
  swap (about 25 MB of it used), and runs out of memory without it.
  512 MB leaves room to spare.
- **UEFI instead:** use the `uefi` image and add `--bios ovmf --efidisk0
  local-lvm:1,efitype=4m,pre-enrolled-keys=0`. Give the VM 64 MB more
  (576 MB) to make up for the reserved block. The EFI disk must be made
  without pre-enrolled keys: the UEFI image does not boot with Secure Boot
  on.
- **Kernel updates:** these are tested through apt on a UEFI Proxmox VM.
  On the BIOS image, a GRUB package update has not been tested yet (see
  [TODO.md](TODO.md)).
- **Network:** with PCI passthrough, the VM can use real network cards in
  place of the bridges.
- **Guest agent:** install `qemu-guest-agent` under System > Packages, then
  turn the agent on with `qm set 100 --agent enabled=1` (or Options > QEMU
  Guest Agent) and shut the VM down and start it again. Proxmox then shows
  the firewall's addresses and shuts it down cleanly. Turn the option on
  only with the package installed: Proxmox otherwise waits for an agent that
  never answers when shutting the VM down.

### A PC, from a USB drive or its own disk

Write the raw image to the disk the firewall will boot from. That can be:
- a USB drive, to try vsfw or to run it from the drive;
- the PC's internal disk, written from a live USB system or by moving the
  disk to another computer for a moment.

On Linux:

```sh
curl -LO $U/vsfw-$V-x86_64-uefi.raw.zst -LO $U/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
lsblk                                   # find the target disk, e.g. /dev/sdb
zstd -dc vsfw-$V-x86_64-uefi.raw.zst | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

**`dd` overwrites the whole target disk without asking. Check the device
name twice.**

On Windows or macOS, decompress the `.raw.zst` file first (`zstd -d`, or
7-Zip with zstd support). Then write the `.raw` file with a disk image
writer such as balenaEtcher or Rufus (DD mode).

Then boot the PC from that disk:
- **UEFI image:** turn Secure Boot off in the firmware settings.
- **BIOS image:** use legacy or CSM boot.
- The disk can be as small as 512 MB (the raw images are 512 MB); the root
  partition grows to fill it at first boot.

### First boot

The console, both screen and serial port (115200 baud), opens the vsfw
menu. From there:
1. assign the network ports to WAN and LAN;
2. set the admin password;
3. apply.

Then carry on in the web interface: `https://<LAN address>/`, port 443.

![The console menu](docs/screenshots/console-menu.png)

Root has no password; the menu includes a shell. SSH accepts keys only.
Kernel and security updates install with apt, as on any Debian system.
vsfw itself updates from this project's GitHub releases. System > Updates
shows the latest release, and installing all updates includes it. The
package is checked against the release's `SHA256SUMS` first.

### On an existing Debian 13 system

```sh
curl -LO $U/vsfw_${V}_amd64.deb -LO $U/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./vsfw_${V}_amd64.deb
sudo vsfw passwd admin                          # asks twice; restarts the web interface
```

The web interface listens on HTTPS, port 443 by default. To start from a
pfSense backup:

```sh
sudo -u vsfw vsfw import config.xml --map vtnet1=ens18 --map vtnet0=ens19 -o /etc/vsfw/config.toml
sudo systemctl restart vsfw
```

Nothing on the network changes until Apply is selected.
- dnsmasq, chrony and nftables are installed as dependencies.
- The optional features need their own packages: `miniupnpd` for UPnP,
  `unbound` and `dns-root-data` for resolver mode, and `tailscale` for
  Tailscale.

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

## Building from source

Build on Debian 13 with Rust installed.

### Versions

Versions are dates: **`YYYY.MM.DD.N`**.
- The date is the date of the last commit.
- `N` is the number of commits in the history.

So every commit has its own version, and versions only go up.
`packaging/version.sh` prints the version of the checkout. A build with
uncommitted changes adds `+dirty`.

### The package

```sh
sh packaging/build-deb.sh                       # target/vsfw_<version>_amd64.deb
```

### The disk images

`packaging/image/build-image.sh` builds the images: UEFI (systemd-boot), or
legacy BIOS with `--bios` (GRUB). They leave out documentation, translations,
and drivers a firewall does not use (graphics, sound, Bluetooth, cameras,
most file systems). The raw images are 512 MB, the smallest supported disk;
the qcow2 images 1 GB, the recommended size (their unused space is not
stored). The build needs root.

The smoke test boots an image in QEMU with 256 MB of RAM. It sets the image
up from the console, applies, and logs in to the web interface.

```sh
sudo sh packaging/image/build-image.sh          # target/image/vsfw-<version>-x86_64-uefi.raw and .qcow2
sudo sh packaging/image/build-image.sh --bios   # ...-bios.raw and .qcow2
python3 -I packaging/image/smoke-test.py target/image/vsfw-<version>-x86_64-uefi.qcow2
python3 -I packaging/image/smoke-test.py --bios target/image/vsfw-<version>-x86_64-bios.qcow2
```

### The installer ISO

```sh
sudo sh packaging/iso/build-iso.sh target/release/<version>   # needs the two .raw.zst images there
python3 -I packaging/iso/install-test.py target/release/<version>/vsfw-<version>-x86_64.iso
python3 -I packaging/iso/install-test.py --bios target/release/<version>/vsfw-<version>-x86_64.iso
```

The installer is a small initramfs: busybox, zstd, the disk, USB and CD
drivers of the build machine's Debian kernel, and `packaging/iso/init`.
`grub-mkrescue` makes the ISO bootable under BIOS and UEFI. The install test
boots the ISO in QEMU with a blank disk, installs through the serial menu,
then runs the image smoke test on the installed disk.

### Screenshots

```sh
python3 -I packaging/screenshots/capture.py target/release/<version>/vsfw-<version>-x86_64.iso shots
python3 -I packaging/screenshots/render.py shots shots   # needs google-chrome
```

`capture.py` installs the ISO in QEMU and saves the installer and console
screens. It then imports `tests/fixtures/pfsense-sample.xml`, applies it and
saves the web pages as HTML. `render.py` serves those pages with this
checkout's `static/` files and takes the screenshots with headless Chrome.
The README uses some of them, copied to `docs/screenshots/`.

### Releases and an apt repository

```sh
sh packaging/release.sh --image --sign <gpg key>
```

This builds the package, the disk images, the installer ISO, `SHA256SUMS` and a signed apt
repository in `target/apt`. Publish that directory with any web server, and
firewalls can then install and upgrade vsfw with apt. The `.sources` stanza
is in the script's header.

Releases are built, tested and published by GitHub Actions
(`.github/workflows/release.yml`). To publish one of the current commit:

```sh
sh packaging/publish-release.sh --notes release-notes.md   # or --dry-run: build and test only
```

It checks that the commit is on GitHub, pushes the tag `v<version>` with the
notes as its message, follows the workflow run, and checks the published
files. The workflow builds in a Debian 13 container
(`packaging/ci/build-and-test.sh`), runs the image and installer tests in
QEMU, and publishes the release. A run by hand from the Actions tab builds
and tests without publishing.

The same build and test runs locally with Docker:

```sh
sh packaging/ci/local.sh
```

Before publishing a release, also test the update path: a firewall on an older
build must find the latest published release and install it.

```sh
VSFW_VERSION=<older version> sh packaging/build-deb.sh
python3 -I packaging/image/update-test.py target/release/<version>/vsfw-<version>-x86_64-bios.qcow2 target/vsfw_<older version>_amd64.deb
```

The test runs in QEMU and needs internet access (GitHub).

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

Copyright (C) 2026 Ash Gandhi

vsfw is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License, version 3, as published by the Free
Software Foundation. It is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE)
for the full text.
