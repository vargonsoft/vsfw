#!/bin/sh
# Publish a release of the current commit: GitHub Actions builds, tests and publishes it
# (.github/workflows/release.yml); this script starts it and follows it.
#
#   sh packaging/publish-release.sh --notes FILE
#   sh packaging/publish-release.sh --dry-run
#
# Run it in this checkout, with `gh` (GitHub CLI) signed in.
#   --notes    the release notes, Markdown; @V@ becomes the version. They become the
#              tag's message, which the workflow publishes.
#   --dry-run  build and test the current main on GitHub without publishing (the files
#              are kept as the run's artifact for a week).
#
# Steps:
#   1. checks: no uncommitted changes to tracked files, HEAD is GitHub's main, and the
#      tag v<version> does not exist yet;
#   2. the annotated tag v<version> is pushed to every remote: the workflow starts;
#   3. the workflow run is followed until it ends (about 20-30 minutes);
#   4. SHA256SUMS and the package are downloaded from the release and checked.
set -eu
cd "$(dirname "$0")/.."

NOTES= DRY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --notes) NOTES=$2; shift ;;
        --dry-run) DRY=1 ;;
        *) echo "usage: $0 --notes FILE | --dry-run" >&2; exit 2 ;;
    esac
    shift
done
[ "$DRY" = 1 ] || [ -f "$NOTES" ] || { echo "usage: $0 --notes FILE | --dry-run" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
die() { printf 'publish-release: %s\n' "$*" >&2; exit 1; }

# The GitHub repository, from the remote that points at github.com.
URL=$(git remote -v | awk '$2 ~ /github\.com/ { print $2; exit }')
[ -n "$URL" ] || die "no remote points at github.com"
SLUG=$(printf '%s\n' "$URL" | sed -E 's#^.*github\.com[:/]##; s#\.git$##')
HTTPS=https://github.com/$SLUG.git
# Push over HTTPS with gh's credentials (works where ssh to github.com does not).
gitgh() { git -c credential.helper= -c 'credential.helper=!gh auth git-credential' "$@"; }

# Wait for the newest run of the release workflow for $1 (a tag or branch) started after
# $2 (RFC 3339), and follow it.
follow() {
    say "Workflow"
    id=
    for _ in $(seq 60); do
        id=$(gh run list --repo "$SLUG" --workflow release.yml --limit 10 \
            --json databaseId,headBranch,createdAt \
            --jq "[.[] | select(.headBranch == \"$1\" and .createdAt >= \"$2\")][0].databaseId // empty")
        [ -n "$id" ] && break
        sleep 5
    done
    [ -n "$id" ] || die "no workflow run started for $1"
    echo "https://github.com/$SLUG/actions/runs/$id"
    gh run watch "$id" --repo "$SLUG" --interval 30 --exit-status >/dev/null \
        || { gh run view "$id" --repo "$SLUG" --log-failed | tail -60; die "the workflow run failed: https://github.com/$SLUG/actions/runs/$id"; }
    gh run view "$id" --repo "$SLUG" --log | grep -E -- '-- .*: (passed|FAILED)|All tests passed|KVM:' | sed 's/^.*Z //' || true
}

# 1. Checks.
say "Checks"
gh auth status >/dev/null 2>&1 || die "gh is not signed in"
[ -z "$(git status --porcelain --untracked-files=no)" ] || die "uncommitted changes to tracked files"
V=$(sh packaging/version.sh)
case "$V" in *+dirty|*~dev) die "version $V is not a release version" ;; esac
HEAD=$(git rev-parse HEAD)
REMOTE=$(git ls-remote "$HTTPS" refs/heads/main | cut -f1)
[ "$REMOTE" = "$HEAD" ] || die "HEAD ($HEAD) is not GitHub's main ($REMOTE): push first"
echo "vsfw $V ($HEAD), $SLUG"
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)

if [ "$DRY" = 1 ]; then
    gh workflow run release.yml --repo "$SLUG" --ref main
    follow main "$START"
    say "Dry run: built and tested on GitHub; nothing published"
    exit 0
fi

git rev-parse -q --verify "refs/tags/v$V" >/dev/null && die "tag v$V exists already"
[ -z "$(git ls-remote "$HTTPS" "refs/tags/v$V")" ] || die "tag v$V exists on GitHub already"

# 2. The tag, with the notes as its message (verbatim: Markdown headings start with #).
say "Tag v$V"
BODY=$(mktemp)
trap 'rm -f "$BODY"' EXIT
sed "s/@V@/$V/g" "$NOTES" > "$BODY"
git tag -a "v$V" --cleanup=verbatim -F "$BODY"
for r in $(git remote); do
    case "$(git remote get-url "$r")" in
        *github.com*) gitgh push -q "$HTTPS" "v$V" ;;
        *) git push -q "$r" "v$V" ;;
    esac
done

# 3. The workflow builds, tests and publishes.
follow "v$V" "$START"

# 4. Check what GitHub serves.
say "Check the release"
CHECK=$(mktemp -d)
gh release download "v$V" --repo "$SLUG" --dir "$CHECK" --pattern SHA256SUMS --pattern "vsfw_${V}_amd64.deb"
(cd "$CHECK" && sha256sum -c --ignore-missing SHA256SUMS)
rm -rf "$CHECK"
gh release view "v$V" --repo "$SLUG" --json url,assets --jq '.url, (.assets[] | "  \(.name)  \(.size)")'
