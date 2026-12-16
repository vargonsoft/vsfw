#!/bin/sh
# The release workflow's build and test, on this machine: build-and-test.sh in a
# Debian 13 container (needs Docker).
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
# The container runs as root: before it exits, it gives the files it wrote back to
# this user (also when the build fails; the build's exit status is kept).
exec docker run --rm --privileged -v /dev:/dev -v "$PWD:/src" -w /src \
    -e VSFW_VERSION="$V" -e CARGO_HOME=/src/.ci/cargo -e RUSTUP_HOME=/src/.ci/rustup \
    -e OWNER="$(id -u):$(id -g)" \
    public.ecr.aws/docker/library/debian:trixie sh -c 'rc=0; sh packaging/ci/build-and-test.sh || rc=$?; chown -R "$OWNER" target .ci 2>/dev/null; exit $rc'
