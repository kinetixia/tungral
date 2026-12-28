#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
: "${SIGNING_KEY:?specify the GPG key fingerprint}"
out=${1:?specify a new release directory}
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
cargo build --locked --release --workspace
make -C ebpf
mkdir "$out"
DESTDIR=$(realpath "$out")/root scripts/install.sh
syft dir:. -o "cyclonedx-json=$out/sources.cdx.json"
syft "dir:$out/root" -o "cyclonedx-json=$out/binaries.cdx.json"
(
    cd "$out"
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf tungral.tar -C root .
    sha256sum tungral.tar ./*.cdx.json > SHA256SUMS
    gpg --local-user "$SIGNING_KEY" --armor --detach-sign SHA256SUMS
    gpg --verify SHA256SUMS.asc SHA256SUMS
)
