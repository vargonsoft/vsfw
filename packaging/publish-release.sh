#!/bin/sh
# Build, test and publish a GitHub release of the current commit, in one go.
#
#   sh packaging/publish-release.sh --host USER@HOST --notes FILE [--dry-run]
#
# Run it on the machine with this checkout and an authenticated `gh` (GitHub CLI).
#   --host     a Debian 13 machine reachable with ssh, where the release is built and
#              tested: Rust (~/.cargo/bin), sudo, QEMU, OVMF and the tools listed in
#              packaging/release.sh. The work happens in ~/vsfw-release there (its
#              target/ is kept between runs, for faster builds).
#   --notes    the release notes, Markdown; @V@ becomes the version.
#   --dry-run  build and test only: nothing is tagged or published.
#   VSFW_SSH   extra ssh options, e.g. VSFW_SSH="-i ~/.ssh/key" (BatchMode is always on).
#
# Steps:
#   1. checks: no uncommitted changes to tracked files, HEAD is on GitHub's main, and
#      the tag v<version> does not exist yet;
#   2. on the host: packaging/release.sh --image (package, disk images, installer ISO,
#      SHA256SUMS), then the tests: packaging/image/smoke-test.py on both images, and
#      packaging/iso/install-test.py from the ISO as a CD (UEFI and SeaBIOS) and as a
#      USB drive (SeaBIOS). Any failure stops here;
#   3. the files are copied to target/release/<version>/ and checked against SHA256SUMS;
#   4. the annotated tag v<version> is pushed to every remote, and the GitHub release
#      is created with the files;
#   5. SHA256SUMS and the package are downloaded back from the release and checked.
set -eu
cd "$(dirname "$0")/.."

HOST= NOTES= DRY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --host) HOST=$2; shift ;;
        --notes) NOTES=$2; shift ;;
        --dry-run) DRY=1 ;;
        *) echo "usage: $0 --host USER@HOST --notes FILE [--dry-run]" >&2; exit 2 ;;
    esac
    shift
done
[ -n "$HOST" ] && [ -n "$NOTES" ] || { echo "usage: $0 --host USER@HOST --notes FILE [--dry-run]" >&2; exit 2; }
[ -f "$NOTES" ] || { echo "no such notes file: $NOTES" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
die() { printf 'publish-release: %s\n' "$*" >&2; exit 1; }
SSH="ssh -o BatchMode=yes ${VSFW_SSH:-}"
SCP="scp -q -o BatchMode=yes ${VSFW_SSH:-}"

# The GitHub repository, from the remote that points at github.com.
URL=$(git remote -v | awk '$2 ~ /github\.com/ { print $2; exit }')
[ -n "$URL" ] || die "no remote points at github.com"
SLUG=$(printf '%s\n' "$URL" | sed -E 's#^.*github\.com[:/]##; s#\.git$##')
HTTPS=https://github.com/$SLUG.git
# Push over HTTPS with gh's credentials (works where ssh to github.com does not).
gitgh() { git -c credential.helper= -c 'credential.helper=!gh auth git-credential' "$@"; }

# 1. Checks.
say "Checks"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "uncommitted changes to tracked files"
V=$(sh packaging/version.sh)
case "$V" in *+dirty|*~dev) die "version $V is not a release version" ;; esac
HEAD=$(git rev-parse HEAD)
REMOTE=$(git ls-remote "$HTTPS" refs/heads/main | cut -f1)
[ "$REMOTE" = "$HEAD" ] || die "HEAD ($HEAD) is not GitHub's main ($REMOTE): push first"
git rev-parse -q --verify "refs/tags/v$V" >/dev/null && die "tag v$V exists already"
[ -z "$(git ls-remote "$HTTPS" "refs/tags/v$V")" ] || die "tag v$V exists on GitHub already"
gh auth status >/dev/null 2>&1 || die "gh is not signed in"
echo "vsfw $V ($HEAD), $SLUG, built on $HOST"

# 2. Build and test on the host.
say "Build on $HOST"
git archive HEAD | $SSH "$HOST" 'set -e; mkdir -p ~/vsfw-release; cd ~/vsfw-release
    find . -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +; tar xf -'
$SSH "$HOST" "cd ~/vsfw-release && PATH=\$HOME/.cargo/bin:\$PATH VSFW_VERSION=$V sh packaging/release.sh --image > /tmp/vsfw-release-$V.log 2>&1" \
    || die "the build failed; see /tmp/vsfw-release-$V.log on $HOST"
R=target/release/$V
FILES="vsfw_${V}_amd64.deb vsfw-$V-x86_64.iso vsfw-$V-x86_64-bios.qcow2 vsfw-$V-x86_64-bios.raw.zst vsfw-$V-x86_64-uefi.qcow2 vsfw-$V-x86_64-uefi.raw.zst SHA256SUMS"
for f in $FILES; do
    $SSH "$HOST" "test -s ~/vsfw-release/$R/$f" || die "the build made no $f"
done

say "Tests on $HOST"
# Each test prints its steps; only a failure prints everything.
runtest() {
    name=$1; shift
    printf -- '-- %s: ' "$name"
    if out=$($SSH "$HOST" "cd ~/vsfw-release && $*" 2>&1); then
        echo passed
    else
        echo FAILED; printf '%s\n' "$out" | tail -25; die "test failed: $name"
    fi
}
runtest "image, UEFI" "python3 -I packaging/image/smoke-test.py $R/vsfw-$V-x86_64-uefi.qcow2"
runtest "image, SeaBIOS" "python3 -I packaging/image/smoke-test.py --bios $R/vsfw-$V-x86_64-bios.qcow2"
runtest "ISO as a CD, UEFI" "python3 -I packaging/iso/install-test.py $R/vsfw-$V-x86_64.iso"
runtest "ISO as a CD, SeaBIOS" "python3 -I packaging/iso/install-test.py --bios $R/vsfw-$V-x86_64.iso"
runtest "ISO as a USB drive, SeaBIOS" "python3 -I packaging/iso/install-test.py --usb --bios $R/vsfw-$V-x86_64.iso"
# The tests leave their serial logs; on a tmpfs /tmp, keep it small.
$SSH "$HOST" 'rm -rf /tmp/vsfw-install-* /tmp/vsfw-smoke-*' || true

# 3. The files, here.
say "Copy to $R"
mkdir -p "$R"
for f in $FILES; do
    $SCP "$HOST:vsfw-release/$R/$f" "$R/"
done
(cd "$R" && sha256sum -c --quiet SHA256SUMS) || die "the copied files do not match SHA256SUMS"
ls -l "$R"

if [ "$DRY" = 1 ]; then
    say "Dry run: built and tested; nothing tagged or published"
    exit 0
fi

# 4. Tag and publish.
say "Publish v$V"
git tag -a "v$V" -m "vsfw $V"
for r in $(git remote); do
    case "$(git remote get-url "$r")" in
        *github.com*) gitgh push -q "$HTTPS" "v$V" ;;
        *) git push -q "$r" "v$V" ;;
    esac
done
BODY=$(mktemp)
trap 'rm -f "$BODY"' EXIT
sed "s/@V@/$V/g" "$NOTES" > "$BODY"
(cd "$R" && gh release create "v$V" --repo "$SLUG" --verify-tag --title "vsfw $V" --notes-file "$BODY" $FILES)

# 5. Check what GitHub serves.
say "Check the release"
CHECK=$(mktemp -d)
gh release download "v$V" --repo "$SLUG" --dir "$CHECK" --pattern SHA256SUMS --pattern "vsfw_${V}_amd64.deb"
(cd "$CHECK" && sha256sum -c --ignore-missing SHA256SUMS)
cmp -s "$CHECK/SHA256SUMS" "$R/SHA256SUMS" || die "the published SHA256SUMS differs from the built one"
rm -rf "$CHECK"
gh release view "v$V" --repo "$SLUG" --json url,assets --jq '.url, (.assets[] | "  \(.name)  \(.size)")'
