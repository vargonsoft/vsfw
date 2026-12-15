#!/bin/sh
# Build a release: the .deb, optionally the disk image, checksums, and the apt repository.
#   sh packaging/release.sh [--image] [--sign KEY] [--repo DIR]
#
# Output:
#   target/release/<version>/  vsfw_<version>_<arch>.deb, with --image also the disk
#                              images vsfw-<version>-x86_64-{uefi,bios}.qcow2 and .raw.zst
#                              and the installer ISO vsfw-<version>-x86_64.iso;
#                              SHA256SUMS (and SHA256SUMS.asc with --sign)
#   DIR (default target/apt)   an apt repository; publish it as is with any web server.
#                              Each release's package is added to pool/, so the
#                              repository keeps earlier versions; keep DIR between releases.
#
# --sign KEY signs the repository (InRelease, Release.gpg) and the checksums with that
# gpg key, and writes the public key to DIR/vsfw-archive-keyring.gpg. Firewalls then use:
#   /etc/apt/keyrings/vsfw.gpg            (that keyring file)
#   /etc/apt/sources.list.d/vsfw.sources:
#     Types: deb
#     URIs: https://<server>/<path to DIR>
#     Suites: stable
#     Components: main
#     Signed-By: /etc/apt/keyrings/vsfw.gpg
# Without --sign the repository is unsigned, and apt accepts it only with
# "Trusted: yes" in the .sources file: for testing only.
#
# The images need root (sudo is used) and the tools listed in packaging/image/build-image.sh
# and packaging/iso/build-iso.sh;
# the repository needs apt-ftparchive (apt-utils).
set -eu
cd "$(dirname "$0")/.."
IMAGE=0
KEY=
REPO=target/apt
while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE=1 ;;
        --sign) KEY=$2; shift ;;
        --repo) REPO=$2; shift ;;
        *) echo "usage: $0 [--image] [--sign KEY] [--repo DIR]" >&2; exit 2 ;;
    esac
    shift
done
command -v apt-ftparchive >/dev/null || { echo "apt-ftparchive is missing (apt-get install apt-utils)" >&2; exit 1; }
[ -z "$KEY" ] || command -v gpg >/dev/null || { echo "gpg is missing" >&2; exit 1; }

VERSION=$(sh packaging/version.sh)
export VSFW_VERSION=$VERSION
case "$VERSION" in
    *+dirty|*~dev) echo "Version $VERSION: commit first (or build from a git checkout, or set VSFW_VERSION)" >&2; exit 1 ;;
esac
ARCH=$(dpkg --print-architecture)
DEB=target/vsfw_${VERSION}_${ARCH}.deb
sh packaging/build-deb.sh >/dev/null
OUT=target/release/$VERSION
rm -rf "$OUT"
mkdir -p "$OUT"
cp "$DEB" "$OUT/"
if [ $IMAGE = 1 ]; then
    for boot in uefi bios; do
        sudo sh packaging/image/build-image.sh $( [ $boot = bios ] && echo --bios ) "$DEB" >/dev/null
        img=vsfw-$VERSION-x86_64-$boot
        cp "target/image/$img.qcow2" "$OUT/"
        zstd -q -T0 -19 -f "target/image/$img.raw" -o "$OUT/$img.raw.zst"
    done
    # The installer ISO holds both .raw.zst images (packaging/iso).
    sudo sh packaging/iso/build-iso.sh "$OUT" >/dev/null
fi
(cd "$OUT" && sha256sum -- * > SHA256SUMS)
if [ -n "$KEY" ]; then
    gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS"
fi

# The repository: pool/ holds every release's package; the index is rebuilt over all of them.
POOL=pool/main/v/vsfw
mkdir -p "$REPO/$POOL"
cp "$DEB" "$REPO/$POOL/"
DIST=dists/stable
ARCHES=$(ls "$REPO/$POOL" | sed -n 's/^vsfw_.*_\([a-z0-9]*\)\.deb$/\1/p' | grep -v '^all$' | sort -u | tr '\n' ' ' | sed 's/ $//')
for a in $ARCHES; do
    mkdir -p "$REPO/$DIST/main/binary-$a"
    (cd "$REPO" && apt-ftparchive --arch "$a" packages pool) > "$REPO/$DIST/main/binary-$a/Packages"
    gzip -9nkf "$REPO/$DIST/main/binary-$a/Packages"
done
# apt-ftparchive lists every file in the directory it is given, so Release is written outside it first.
(cd "$REPO" && apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=vsfw \
    -o APT::FTPArchive::Release::Label=vsfw \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o "APT::FTPArchive::Release::Architectures=$ARCHES" \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Description="vsfw firewall" \
    release "$DIST") > "$REPO/Release.new"
mv "$REPO/Release.new" "$REPO/$DIST/Release"
rm -f "$REPO/$DIST/InRelease" "$REPO/$DIST/Release.gpg"
if [ -n "$KEY" ]; then
    gpg --batch --yes --local-user "$KEY" --clearsign -o "$REPO/$DIST/InRelease" "$REPO/$DIST/Release"
    gpg --batch --yes --local-user "$KEY" --armor --detach-sign -o "$REPO/$DIST/Release.gpg" "$REPO/$DIST/Release"
    gpg --batch --yes --export "$KEY" > "$REPO/vsfw-archive-keyring.gpg"
fi

echo "Release $VERSION:"
ls -l "$OUT"
echo "Repository $REPO: $(ls "$REPO/$POOL" | wc -l) package(s), architectures $ARCHES${KEY:+, signed by $KEY}"
