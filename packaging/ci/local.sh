#!/bin/sh
# The release workflow's build and test, on this machine: build-and-test.sh in a
# Debian 13 container (needs Docker, and sudo for the ownership fix at the end).
#
#   sh packaging/ci/local.sh [version]
#
# The version defaults to packaging/version.sh's. Rust and the crates are kept in
# .ci/ (ignored by git), so only the first run downloads them. Output, as in the
# workflow: target/release/<version>/, and the tests' serial logs in target/ci-logs/.
set -eu
cd "$(dirname "$0")/../.."
V=${1:-$(sh packaging/version.sh)}
echo "Building and testing vsfw $V in a container"
rc=0
docker run --rm --privileged -v /dev:/dev -v "$PWD:/src" -w /src \
    -e VSFW_VERSION="$V" -e CARGO_HOME=/src/.ci/cargo -e RUSTUP_HOME=/src/.ci/rustup \
    debian:trixie sh packaging/ci/build-and-test.sh || rc=$?
# The container ran as root: give the files back.
sudo chown -R "$(id -u):$(id -g)" target .ci 2>/dev/null || true
exit $rc
