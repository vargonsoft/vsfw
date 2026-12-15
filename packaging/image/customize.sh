#!/bin/sh
# Final touches to the image tree: boot loader, first-boot setup, cleanup.
set -eu
T=$1 ROOT_UUID=$2 ESP_UUID=$3

# Boot: systemd-boot on the ESP; the kernel and initrd as a boot loader entry.
# Kernel updates through apt go through the same hooks (ESP at /boot/efi).
KVER=$(ls "$T/usr/lib/modules" | sort -V | tail -1)
# bootctl and kernel-install want the ESP to be a mount point.
mount --bind "$T/boot/efi" "$T/boot/efi"
trap 'umount "$T/boot/efi"' EXIT
chroot "$T" env SYSTEMD_RELAX_ESP_CHECKS=1 bootctl install --esp-path=/boot/efi --no-variables --graceful >/dev/null
chroot "$T" env SYSTEMD_RELAX_ESP_CHECKS=1 \
  kernel-install --esp-path=/boot/efi add "$KVER" "/boot/vmlinuz-$KVER" "/boot/initrd.img-$KVER"
# In the build tree the ESP is only a bind mount, so kernel-install writes paths from
# the tree's root; on the ESP they start at its root. (On the running system the ESP
# is a real FAT mount and kernel updates write correct entries.)
sed -i 's#^\(linux\|initrd\)\( *\)/boot/efi/#\1\2/#' "$T"/boot/efi/loader/entries/*.conf
grep -Eq "^linux[[:space:]]+/debian/" "$T"/boot/efi/loader/entries/*.conf || { echo "boot entry paths not fixed" >&2; exit 1; }
printf "timeout 0\nconsole-mode keep\n" > "$T/boot/efi/loader/loader.conf"

cat > "$T/etc/fstab" <<FSTAB
PARTUUID=$ROOT_UUID / ext4 rw,noatime,x-systemd.growfs 0 1
PARTUUID=$ESP_UUID /boot/efi vfat umask=0077,noauto,x-systemd.automount,x-systemd.idle-timeout=60 0 2
FSTAB
# Grow the root partition to the disk at first boot (x-systemd.growfs grows the file system).
mkdir -p "$T/etc/repart.d"
printf "[Partition]\nType=root\n" > "$T/etc/repart.d/50-root.conf"

echo vsfw > "$T/etc/hostname"
# apt on a small disk: compressed package lists, no translations, no source cache
# (about 64 MB after an update instead of 183 MB).
printf '%s\n' '// vsfw: small disk. Package lists stay compressed, no translations, no source cache.' \
  'Acquire::GzipIndexes "true";' 'Acquire::CompressionTypes::Order:: "gz";' \
  'Acquire::Languages "none";' 'Dir::Cache::srcpkgcache "";' > "$T/etc/apt/apt.conf.d/90vsfw-small-disk"
# Debian links /etc/default/locale to /etc/locale.conf but ships no such file: without
# it, every SSH login logs "pam_env: Unable to open env file". C.UTF-8 is built in.
printf "LANG=C.UTF-8\n" > "$T/etc/locale.conf"
printf "127.0.0.1 localhost\n127.0.1.1 vsfw\n::1 localhost ip6-localhost ip6-loopback\n" > "$T/etc/hosts"
# Persistent journal (its size is set in System > Logging).
mkdir -p "$T/var/log/journal"

# The console menu on screen and serial port in place of a login prompt; root has
# no password (the menu has a shell). SSH: keys only, host keys made at first boot.
chroot "$T" systemctl enable vsfw-console@tty1.service vsfw-console@ttyS0.service >/dev/null 2>&1
rm -f "$T"/etc/ssh/ssh_host_*
mkdir -p "$T/etc/systemd/system/ssh.service.d"
printf "[Service]\nExecStartPre=\nExecStartPre=/usr/bin/ssh-keygen -A\nExecStartPre=/usr/sbin/sshd -t\n" > "$T/etc/systemd/system/ssh.service.d/vsfw-keygen.conf"
printf "PermitRootLogin prohibit-password\nPasswordAuthentication no\n" > "$T/etc/ssh/sshd_config.d/vsfw.conf"
# systemd's SSH-over-VSOCK generator (for VMs managed by systemd) is not used here.
mkdir -p "$T/etc/systemd/system-generators"
ln -sf /dev/null "$T/etc/systemd/system-generators/systemd-ssh-generator"
# Distribution services that vsfw runs under its own units, or that are not needed.
chroot "$T" systemctl disable chrony.service systemd-timesyncd.service miniupnpd.service >/dev/null 2>&1 || true
chroot "$T" systemctl mask apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer e2scrub_reap.service >/dev/null 2>&1 || true

# A unique system on first boot: machine id, SSH keys, web interface certificate.
: > "$T/etc/machine-id"
rm -f "$T/var/lib/dbus/machine-id"
rm -rf "$T"/var/cache/apt/archives/*.deb "$T"/var/lib/apt/lists/* "$T"/var/lib/vsfw/*.pem "$T/var/cache/apt/"*.bin "$T/var/cache/debconf/"*-old "$T/var/log/"*.log "$T/var/log/apt" "$T/tmp/"* "$T/root/.bash_history"
