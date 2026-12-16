#!/bin/sh
# Build vsfw_<version>_<arch>.deb in target/. Run on Debian 13 with Rust installed.
set -eu
cd "$(dirname "$0")/.."
# The version is YYYY.MM.DD.N (packaging/version.sh); VSFW_VERSION overrides it,
# e.g. when building from a copy without .git.
VERSION=$(sh packaging/version.sh)
export VSFW_VERSION=$VERSION
ARCH=$(dpkg --print-architecture)
cargo build --release --locked
ROOT=target/deb/vsfw_${VERSION}_${ARCH}
rm -rf "$ROOT"
install -D -m 0755 target/release/vsfw "$ROOT/usr/sbin/vsfw"
install -D -m 0644 packaging/vsfw.service "$ROOT/usr/lib/systemd/system/vsfw.service"
install -D -m 0644 packaging/vsfw-console@.service "$ROOT/usr/lib/systemd/system/vsfw-console@.service"
install -D -m 0644 packaging/vsfw-splash@.service "$ROOT/usr/lib/systemd/system/vsfw-splash@.service"
install -D -m 0644 packaging/vsfw-swap.service "$ROOT/usr/lib/systemd/system/vsfw-swap.service"
install -D -m 0440 packaging/sudoers "$ROOT/etc/sudoers.d/vsfw"
install -D -m 0644 packaging/modules-load.conf "$ROOT/usr/lib/modules-load.d/vsfw.conf"
install -D -m 0644 README.md "$ROOT/usr/share/doc/vsfw/README.md"
install -D -m 0644 TODO.md "$ROOT/usr/share/doc/vsfw/TODO.md"
install -D -m 0644 packaging/debian/copyright "$ROOT/usr/share/doc/vsfw/copyright"
install -d "$ROOT/DEBIAN"
sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" packaging/debian/control.in > "$ROOT/DEBIAN/control"
echo "Installed-Size: $(du -sk "$ROOT" --exclude=DEBIAN | cut -f1)" >> "$ROOT/DEBIAN/control"
echo /etc/sudoers.d/vsfw > "$ROOT/DEBIAN/conffiles"
for s in postinst prerm postrm; do install -m 0755 "packaging/debian/$s" "$ROOT/DEBIAN/$s"; done
if command -v visudo >/dev/null || [ -x /usr/sbin/visudo ]; then
    PATH="$PATH:/usr/sbin" visudo -c -f "$ROOT/etc/sudoers.d/vsfw" >/dev/null
fi
dpkg-deb --root-owner-group --build "$ROOT" target/ >/dev/null
ls -l "target/vsfw_${VERSION}_${ARCH}.deb"
