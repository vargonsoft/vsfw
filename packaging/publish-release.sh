#!/bin/sh
# Publish a release of the current commit: GitHub Actions builds, tests and publishes it
# (.github/workflows/release.yml); this script starts it and follows it.
#
#   sh packaging/publish-release.sh [--yes]
#   sh packaging/publish-release.sh --notes FILE
#   sh packaging/publish-release.sh --dry-run
#
# Run it in this checkout, with `gh` (GitHub CLI) signed in.
#   (no --notes) the notes come from the commits since the last release (tag v*): in
#              each commit message, a line that starts with "- " is a release note;
#              further "- " lines right after it continue the same note, and any other
#              line ends it. For example:
#                  - Client Usage: each device has a graph in its row.
#                  - Selecting the row opens a larger one under it.
#                  Tested: ... (not in the notes)
#              becomes the note "Client Usage: each device has a graph in its row.
#              Selecting the row opens a larger one under it." The notes are listed
#              under "What is new", then packaging/release-notes-footer.md (downloads,
#              requirements, tests). They are shown first; publishing waits for "y"
#              (in a terminal) or --yes.
#   --notes    the release notes instead, Markdown; @V@ becomes the version. They become
#              the tag's message, which the workflow publishes.
#   --yes      publish the generated notes without asking.
#   --dry-run  build and test the current main on GitHub without publishing (the files
#              are kept as the run's artifact for a week).
#
# Steps:
#   1. checks: no uncommitted changes to tracked files, HEAD is GitHub's main, and the
#      tag v<version> does not exist yet; without --notes, the notes are made and shown;
#   2. the annotated tag v<version> is pushed to every remote: the workflow starts;
#   3. the workflow run is followed until it ends (about 7-9 minutes);
#   4. SHA256SUMS and the package are downloaded from the release and checked.
set -eu
cd "$(dirname "$0")/.."

NOTES= DRY=0 YES=0
usage() { echo "usage: $0 [--yes] | --notes FILE | --dry-run" >&2; exit 2; }
while [ $# -gt 0 ]; do
    case "$1" in
        --notes) [ $# -ge 2 ] || usage; NOTES=$2; shift ;;
        --yes) YES=1 ;;
        --dry-run) DRY=1 ;;
        *) usage ;;
    esac
    shift
done
[ -z "$NOTES" ] || [ -f "$NOTES" ] || { echo "publish-release: no file $NOTES" >&2; exit 2; }

# The release notes from the commits since tag $1 (see the top of this file), on
# standard output: one "- " item per note.
notes_from_commits() {
    git log --reverse --format='%B%n@@vsfw-commit-end@@' "$1..HEAD" | awk '
        function flush() { if (note != "") print "- " note; note = "" }
        /^@@vsfw-commit-end@@$/ { flush(); next }
        /^- / { sub(/^- +/, ""); sub(/[ \t]+$/, ""); note = (note == "" ? $0 : note " " $0); next }
        { flush() }
        END { flush() }'
}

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

# Notes from the commits, unless given: shown, then publishing waits for a yes.
GEN=
if [ -z "$NOTES" ]; then
    PREV=$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null) || die "no earlier release tag (v*): use --notes FILE"
    ITEMS=$(notes_from_commits "$PREV")
    [ -n "$ITEMS" ] || die "no release notes (lines that start with \"- \") in the commits since $PREV: add some, or use --notes FILE"
    GEN=$(mktemp)
    { printf 'vsfw @V@\n\n## What is new\n\n%s\n\n' "$ITEMS"; cat packaging/release-notes-footer.md; } > "$GEN"
    NOTES=$GEN
    say "Release notes (from the commits since $PREV)"
    sed "s/@V@/$V/g" "$GEN"
    if [ "$YES" != 1 ]; then
        [ -t 0 ] || { rm -f "$GEN"; die "not a terminal: run with --yes to publish these notes"; }
        printf '\nPublish vsfw %s with these notes? [y/N] ' "$V"
        read -r a
        case "$a" in y|Y|yes) ;; *) rm -f "$GEN"; die "not published" ;; esac
    fi
fi

# 2. The tag, with the notes as its message (verbatim: Markdown headings start with #).
say "Tag v$V"
BODY=$(mktemp)
trap 'rm -f "$BODY" ${GEN:+"$GEN"}' EXIT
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
