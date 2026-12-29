#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
out=$(realpath -m "${1:?specify a CycloneDX output file}")
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
# The plugin writes alongside manifests. Keep those outputs outside the checkout.
if command -v cargo-cyclonedx >/dev/null; then
    cp -R Cargo.toml Cargo.lock crates profiles configs "$work/"
    if ! (cd "$work" && cargo cyclonedx --format json --spec-version 1.5); then
        echo 'cargo cyclonedx failed. Generating the inventory from the locked Cargo graph.' >&2
    fi
fi
cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu > "$work/metadata.json"
python3 scripts/sbom.py "$work" "$out"
