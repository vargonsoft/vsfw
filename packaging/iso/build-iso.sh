#!/bin/sh
# Build the vsfw installer ISO (x86-64): a hybrid image that boots from a CD or a USB
# drive, with legacy BIOS or UEFI, and writes the disk image matching the firmware it
# booted with (uefi or bios) to a disk the user picks.
#   sudo sh packaging/iso/build-iso.sh <dir>
# <dir> holds vsfw-<ver>-x86_64-uefi.raw.zst and vsfw-<ver>-x86_64-bios.raw.zst (as
# release.sh writes them in target/release/<ver>). Output: <dir>/vsfw-<ver>-x86_64.iso
#
# The installer is a small initramfs: busybox, zstd, the storage, USB and CD drivers,
# and packaging/iso/init. Kernel and drivers come from this machine's newest installed
# Debian kernel. Needs root (device nodes in the initramfs), grub-mkrescue with
# grub-pc-bin and grub-efi-amd64-bin, xorriso, mtools, busybox, zstd, kmod, cpio, xz.
set -eu
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
DIR=${1:?usage: build-iso.sh <dir with the .raw.zst images>}
for t in grub-mkrescue xorriso mformat busybox zstd cpio xz; do
    command -v $t >/dev/null || { echo "$t is missing" >&2; exit 1; }
done
[ -d /usr/lib/grub/i386-pc ] || { echo "grub-pc-bin is missing (BIOS boot)" >&2; exit 1; }
[ -d /usr/lib/grub/x86_64-efi ] || { echo "grub-efi-amd64-bin is missing (UEFI boot)" >&2; exit 1; }
UEFI=$(ls "$DIR"/vsfw-*-x86_64-uefi.raw.zst | head -1)
BIOS=$(ls "$DIR"/vsfw-*-x86_64-bios.raw.zst | head -1)
VERSION=$(basename "$UEFI" | sed 's/^vsfw-\(.*\)-x86_64-uefi\.raw\.zst$/\1/')
[ "$BIOS" = "$DIR/vsfw-$VERSION-x86_64-bios.raw.zst" ] || { echo "the uefi and bios images differ in version" >&2; exit 1; }
KVER=$(ls /usr/lib/modules | sort -V | tail -1)
[ -f "/boot/vmlinuz-$KVER" ] || { echo "/boot/vmlinuz-$KVER is missing" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ISO=$WORK/iso
RD=$WORK/initrd
mkdir -p "$ISO/boot/grub" "$ISO/vsfw" "$RD"

# The images, with the size and checksum of the raw disk each one writes (the
# installer reads the disk back and compares).
: > "$ISO/vsfw/images"
for fw in uefi bios; do
    f=vsfw-$VERSION-x86_64-$fw.raw.zst
    cp "$DIR/$f" "$ISO/vsfw/"
    size=$(zstd -dc "$DIR/$f" | wc -c)
    sum=$(zstd -dc "$DIR/$f" | sha256sum | cut -d' ' -f1)
    echo "$fw $f $size $sum" >> "$ISO/vsfw/images"
done
echo "$VERSION" > "$ISO/vsfw/version"

# The initramfs.
mkdir -p "$RD/bin" "$RD/dev" "$RD/proc" "$RD/sys" "$RD/media" "$RD/tmp" "$RD/etc" "$RD/lib/modules"
mknod -m 600 "$RD/dev/console" c 5 1
mknod -m 666 "$RD/dev/null" c 1 3
copy_bin() {  # a program and the libraries it links
    cp -L "$1" "$RD/bin/"
    ldd "$1" | grep -o '/[^ ]*' | while read -r lib; do
        mkdir -p "$RD$(dirname "$lib")"
        cp -L "$lib" "$RD$lib"
    done
}
copy_bin "$(command -v busybox)"
copy_bin "$(command -v zstd)"
install -m 0755 packaging/iso/init "$RD/init"
echo "$VERSION" > "$RD/etc/vsfw-version"
# Drivers: disks (virtual machines, SATA, NVMe, SCSI, SD/eMMC), USB drives and
# keyboards, CD drives and their file system. In dependency order, decompressed (for
# busybox insmod).
MODS="virtio_blk virtio_scsi scsi_mod sd_mod sr_mod cdrom isofs ahci ata_piix ata_generic nvme
 hv_vmbus hv_storvsc vmw_pvscsi mmc_block sdhci_pci sdhci_acpi
 xhci_pci ehci_pci uhci_hcd ohci_pci usb_storage uas usbhid hid_generic"
: > "$RD/lib/modules/load"
for m in $MODS; do
    /usr/sbin/modprobe -S "$KVER" --show-depends "$m" | awk '$1 == "insmod" {print $2}'
done | awk '!seen[$0]++' | while read -r ko; do
    name=$(basename "$ko" | sed 's/\.ko\(\.xz\|\.zst\|\.gz\)\?$//')
    case "$ko" in
        *.xz) xz -dc "$ko" ;;
        *.zst) zstd -dc "$ko" ;;
        *) cat "$ko" ;;
    esac > "$RD/lib/modules/$name.ko"
    echo "$name.ko" >> "$RD/lib/modules/load"
done
(cd "$RD" && find . | cpio -o -H newc --quiet) | zstd -q -19 > "$ISO/boot/initrd.img"
cp "/boot/vmlinuz-$KVER" "$ISO/boot/vmlinuz"

# Boot menu on screen and serial port. The last console= is the one the installer
# talks to: the screen, or the serial port in the second entry.
cat > "$ISO/boot/grub/grub.cfg" <<EOF
serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=10
set default=0
menuentry "Install vsfw $VERSION" {
    linux /boot/vmlinuz console=ttyS0,115200 console=tty0 quiet loglevel=3
    initrd /boot/initrd.img
}
menuentry "Install vsfw $VERSION (serial console)" {
    linux /boot/vmlinuz console=tty0 console=ttyS0,115200 quiet loglevel=3
    initrd /boot/initrd.img
}
EOF

OUT=$DIR/vsfw-$VERSION-x86_64.iso
grub-mkrescue -o "$OUT" "$ISO" -- -volid VSFW_INSTALL >/dev/null 2>&1 || {
    grub-mkrescue -o "$OUT" "$ISO" -- -volid VSFW_INSTALL; exit 1; }
echo "Kernel $KVER, initramfs $(du -k "$ISO/boot/initrd.img" | cut -f1) KB"
ls -l "$OUT"
