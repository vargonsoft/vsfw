#!/bin/sh
# Print the vsfw version: YYYY.MM.DD.N
#   YYYY.MM.DD  the date of the last commit (in the time zone it was made in)
#   N           the number of commits in the history, so each commit has its own
#               version and versions only go up
# "+dirty" is added when tracked files have uncommitted changes. VSFW_VERSION, when
# set, is used as is (builds from a copy without .git). Without git: 0.0.0~dev.
set -eu
cd "$(dirname "$0")/.."
if [ -n "${VSFW_VERSION:-}" ]; then
    echo "$VSFW_VERSION"
elif git rev-parse --git-dir >/dev/null 2>&1; then
    v=$(git log -1 --format=%cd --date=format:%Y.%m.%d).$(git rev-list --count HEAD)
    git diff --quiet HEAD -- 2>/dev/null || v="$v+dirty"
    echo "$v"
else
    echo "0.0.0~dev"
fi
