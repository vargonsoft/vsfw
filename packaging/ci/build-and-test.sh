#!/bin/sh
# Build a release and test it, as root in a Debian 13 container: what the release
# workflow (.github/workflows/release.yml) runs. The container must be privileged,
# with the host's /dev (loop devices for the disk images; KVM for fast tests):
#
#   docker run --rm --privileged -v /dev:/dev -v "$PWD:/src" -w /src \
#     -e VSFW_VERSION=<version> public.ecr.aws/docker/library/debian:trixie sh packaging/ci/build-and-test.sh
#
# Output: target/release/<version>/ (packaging/release.sh --image), and the tests'
# serial logs in target/ci-logs/. Any failure stops the script with a non-zero status.
set -eu
: "${VSFW_VERSION:?set VSFW_VERSION}"
V=$VSFW_VERSION
export DEBIAN_FRONTEND=noninteractive

echo "== Tools"
apt-get update -q
# Build: Rust's needs, the package (dpkg-deb, apt-ftparchive), the disk images
# (packaging/image/build-image.sh), the installer ISO (packaging/iso/build-iso.sh, with
# a Debian kernel to take the installer's kernel and drivers from), and the tests (QEMU).
apt-get install -y -q --no-install-recommends \
    ca-certificates curl git build-essential pkg-config sudo apt-utils \
    mmdebstrap systemd-repart dosfstools mtools e2fsprogs fdisk qemu-utils zstd udev \
    grub-common grub-pc-bin grub-efi-amd64-bin xorriso busybox kmod cpio xz-utils linux-image-amd64 \
    qemu-system-x86 ovmf python3 >/dev/null
if ! command -v cargo >/dev/null && [ ! -x "${CARGO_HOME:-$HOME/.cargo}/bin/cargo" ]; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal
fi
PATH=${CARGO_HOME:-$HOME/.cargo}/bin:$PATH
cargo --version
# The checkout belongs to the runner's user, not root.
git config --global --add safe.directory "$PWD"

echo "== Build $V"
sh packaging/release.sh --image
R=target/release/$V
ls -l "$R"

echo "== Tests"
[ -w /dev/kvm ] && echo "KVM: yes" || echo "KVM: no (the tests run emulated, several minutes each)"
mkdir -p target/ci-logs
fail=0
t() {
    name=$1; shift
    printf -- '-- %s: ' "$name"
    log=target/ci-logs/$(echo "$name" | tr -c 'a-zA-Z0-9\n' '-').log
    if python3 -I "$@" >"$log" 2>&1; then
        echo passed
    else
        echo FAILED; tail -30 "$log"; fail=1
    fi
    # Keep the serial logs; the test disks are already gone.
    for d in /tmp/vsfw-smoke-* /tmp/vsfw-install-*; do
        [ -d "$d" ] && cp -r "$d" target/ci-logs/ && rm -rf "$d"
    done
    return 0
}
t "image, UEFI" packaging/image/smoke-test.py "$R/vsfw-$V-x86_64-uefi.qcow2"
t "image, SeaBIOS" packaging/image/smoke-test.py --bios "$R/vsfw-$V-x86_64-bios.qcow2"
t "ISO as a CD, UEFI" packaging/iso/install-test.py "$R/vsfw-$V-x86_64.iso"
t "ISO as a CD, SeaBIOS" packaging/iso/install-test.py --bios "$R/vsfw-$V-x86_64.iso"
t "ISO as a USB drive, SeaBIOS" packaging/iso/install-test.py --usb --bios "$R/vsfw-$V-x86_64.iso"
[ "$fail" = 0 ] || { echo "Tests failed"; exit 1; }
(cd "$R" && sha256sum -c --quiet SHA256SUMS)
echo "All tests passed."
