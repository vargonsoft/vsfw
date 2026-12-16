#!/bin/sh
# Build a minimal Debian 13 disk image running vsfw (x86-64).
#   sudo sh packaging/image/build-image.sh [--bios] [target/vsfw_<ver>_amd64.deb]
# Output: target/image/vsfw-<ver>-x86_64-uefi.raw and .qcow2 (systemd-boot), or with
# --bios vsfw-<ver>-x86_64-bios.raw and .qcow2 (legacy BIOS such as SeaBIOS: GRUB on
# a GPT disk with a BIOS boot partition). Needs: mmdebstrap, systemd-repart,
# dosfstools, mtools, e2fsprogs, qemu-utils, zstd.
set -eu
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
BOOT=uefi
if [ "${1:-}" = "--bios" ]; then BOOT=bios; shift; fi
DEB=$(realpath "${1:-$(ls -t target/vsfw_*_amd64.deb | head -1)}")
VERSION=$(dpkg-deb -f "$DEB" Version)
OUT=target/image
SUFFIX=-$BOOT
TREE=$OUT/tree$SUFFIX
IMG=$OUT/vsfw-$VERSION-x86_64-$BOOT
ROOT_UUID=3c9d7b52-6a41-4e0f-8b7d-2f1e9a6c5d02
ESP_UUID=7f2ac1d4-1e3b-4c6a-9d4f-0b5e6a2c7e01
rm -rf "$TREE" "$IMG.raw" "$IMG.qcow2"
mkdir -p "$OUT"

# Parts of packages a firewall does not need: documentation, translations, and
# kernel drivers for graphics, sound, Bluetooth, cameras and exotic file systems.
# (WiFi drivers stay: Interfaces > Wireless.)
EXCLUDE="/usr/share/doc/* /usr/lib/udev/hwdb.d/* /usr/lib/x86_64-linux-gnu/gconv/*.so /usr/share/man/* /usr/share/info/* /usr/share/locale/* /usr/share/lintian/*
 /usr/share/bash-completion/* /usr/share/zsh/* /usr/share/fish/* /usr/share/bug/* /usr/share/common-licenses/*
 /usr/lib/modules/*/kernel/sound/* /usr/lib/modules/*/kernel/drivers/gpu/* /usr/lib/modules/*/kernel/drivers/media/*
 /usr/lib/modules/*/kernel/drivers/bluetooth/* /usr/lib/modules/*/kernel/net/bluetooth/* /usr/lib/modules/*/kernel/drivers/staging/*
 /usr/lib/modules/*/kernel/drivers/infiniband/* /usr/lib/modules/*/kernel/drivers/isdn/* /usr/lib/modules/*/kernel/drivers/iio/*
 /usr/lib/modules/*/kernel/drivers/input/joystick/* /usr/lib/modules/*/kernel/drivers/input/touchscreen/*
 /usr/lib/modules/*/kernel/drivers/input/tablet/* /usr/lib/modules/*/kernel/drivers/nfc/* /usr/lib/modules/*/kernel/net/nfc/*
 /usr/lib/modules/*/kernel/drivers/mtd/* /usr/lib/modules/*/kernel/drivers/w1/* /usr/lib/modules/*/kernel/drivers/thunderbolt/*
 /usr/lib/modules/*/kernel/drivers/net/can/* /usr/lib/modules/*/kernel/net/can/* /usr/lib/modules/*/kernel/drivers/net/wwan/*
 /usr/lib/modules/*/kernel/drivers/usb/gadget/* /usr/lib/modules/*/kernel/drivers/usb/serial/* /usr/lib/modules/*/kernel/drivers/usb/misc/*
 /usr/lib/modules/*/kernel/fs/btrfs/* /usr/lib/modules/*/kernel/fs/xfs/* /usr/lib/modules/*/kernel/fs/ocfs2/* /usr/lib/modules/*/kernel/fs/gfs2/*
 /usr/lib/modules/*/kernel/fs/nfs/* /usr/lib/modules/*/kernel/fs/nfsd/* /usr/lib/modules/*/kernel/fs/ceph/* /usr/lib/modules/*/kernel/fs/smb/*
 /usr/lib/modules/*/kernel/fs/f2fs/* /usr/lib/modules/*/kernel/fs/jfs/* /usr/lib/modules/*/kernel/fs/nilfs2/* /usr/lib/modules/*/kernel/fs/ubifs/*
 /usr/lib/modules/*/kernel/fs/bcachefs/* /usr/lib/modules/*/kernel/fs/hfs/* /usr/lib/modules/*/kernel/fs/hfsplus/* /usr/lib/modules/*/kernel/fs/ntfs3/*
 /usr/lib/modules/*/kernel/fs/udf/* /usr/lib/modules/*/kernel/fs/isofs/* /usr/lib/modules/*/kernel/fs/dlm/* /usr/lib/modules/*/kernel/fs/orangefs/*"
set -f  # the patterns are for dpkg, not this shell
set --
for p in $EXCLUDE; do set -- "$@" --dpkgopt="path-exclude=$p"; done
set -- "$@" --dpkgopt="path-include=/usr/share/doc/*/copyright"
set +f

if [ $BOOT = uefi ]; then
  LOADER=systemd-boot
  set -- "$@" --essential-hook='mkdir -p "$1/boot/efi"'
else
  LOADER=grub-pc
  # No install device yet: the first boot records the disk (see customize.sh), so grub-pc's
  # postinst neither asks nor fails here.
  set -- "$@" --essential-hook='! chroot "$1" sh -c "command -v debconf-set-selections" >/dev/null ||
    printf "grub-pc grub-pc/install_devices multiselect\ngrub-pc grub-pc/install_devices_empty boolean true\n" | chroot "$1" debconf-set-selections'
fi

PACKAGES=systemd,systemd-sysv,udev,dbus,kmod,linux-image-amd64,initramfs-tools,zstd,$LOADER,systemd-repart,\
iproute2,iputils-ping,nftables,dnsmasq-base,chrony,miniupnpd-nftables,tcpdump,openssh-server,sudo,openssl,ca-certificates,tzdata,\
less,nano-tiny

mmdebstrap --variant=apt --mode=root --components=main --include="$PACKAGES" "$@" \
  --essential-hook='mkdir -p "$1/etc/initramfs-tools/conf.d" "$1/etc/kernel"' \
  --essential-hook='printf "MODULES=list\nCOMPRESS=zstd\n# /run: a limit, not a reservation; systemd needs 16 MiB free there.\nRUNSIZE=64M\n" > "$1/etc/initramfs-tools/conf.d/vsfw.conf"' \
  --essential-hook='cp packaging/image/initramfs-modules "$1/etc/initramfs-tools/modules"' \
  --essential-hook="echo 'root=PARTUUID=$ROOT_UUID rw quiet loglevel=3 console=tty0 console=ttyS0,115200' > \"\$1/etc/kernel/cmdline\"" \
  --essential-hook='echo debian > "$1/etc/kernel/entry-token"' \
  --customize-hook="copy-in $DEB /tmp" \
  --customize-hook='chroot "$1" sh -c "DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends /tmp/vsfw_*.deb && rm /tmp/vsfw_*.deb"' \
  --customize-hook="sh packaging/image/customize.sh \"\$1\" $ROOT_UUID $ESP_UUID $BOOT" \
  trixie "$TREE" \
  "deb http://deb.debian.org/debian trixie main" \
  "deb http://deb.debian.org/debian trixie-updates main" \
  "deb http://security.debian.org/debian-security trixie-security main"

# Root partition: the files plus 20% and 48 MiB for the file system and first boot.
DEFS=$OUT/repart$SUFFIX
if [ $BOOT = uefi ]; then SRC=packaging/image/repart; else SRC=packaging/image/repart-bios; fi
rm -rf "$DEFS" && cp -r "$SRC" "$DEFS"
USED_MB=$(du -sxm --exclude=boot/efi "$TREE" | cut -f1)
ROOT_MB=$((USED_MB * 120 / 100 + 48))
printf "SizeMinBytes=%dM\nSizeMaxBytes=%dM\n" $ROOT_MB $ROOT_MB >> "$DEFS/10-root.conf"
# The disk: 512 MiB, the smallest supported, so a raw image (and the ISO, which writes
# one) fits any disk vsfw supports; the root partition grows to fill the disk at first
# boot. The qcow2 images are 1 GiB, the recommended size: their unused space is not
# stored, so the download is the same.
systemd-repart --empty=create --size=512M --offline=yes --dry-run=no --sector-size=512 \
  --root="$TREE" --definitions="$DEFS" "$IMG.raw" >/dev/null

if [ $BOOT = bios ]; then
  # GRUB goes onto the finished disk: boot code in the first sector, its core image in
  # the BIOS boot partition, modules and grub.cfg on the root file system. Through a
  # loop device, as on a real disk (grub-install and update-grub probe the devices).
  LOOP=$(losetup -fP --show "$IMG.raw")
  MNT=$(mktemp -d)
  cleanup() { umount -R "$MNT" 2>/dev/null || true; losetup -d "$LOOP" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; }
  trap cleanup EXIT
  udevadm settle 2>/dev/null || true
  mount "${LOOP}p2" "$MNT"
  for d in dev proc sys; do mount --bind "/$d" "$MNT/$d"; done
  chroot "$MNT" grub-install --target=i386-pc --no-floppy "$LOOP"
  chroot "$MNT" update-grub 2>&1 | grep -v "^Warning: os-prober" || true
  grep -q "root=PARTUUID=$ROOT_UUID" "$MNT/boot/grub/grub.cfg" || { echo "grub.cfg does not boot the root partition by PARTUUID" >&2; exit 1; }
  cleanup
  trap - EXIT
fi

qemu-img convert -c -O qcow2 "$IMG.raw" "$IMG.qcow2"
qemu-img resize -q "$IMG.qcow2" 1G
if [ $BOOT = uefi ]; then
  echo "Root file system: $(du -sh --exclude=boot/efi "$TREE" | cut -f1); ESP: $(du -sh "$TREE/boot/efi" | cut -f1)"
else
  echo "Root file system: $(du -sh "$TREE" | cut -f1)"
fi
ls -lh "$IMG.raw" "$IMG.qcow2"
