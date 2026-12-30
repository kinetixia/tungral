#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
out=$(realpath -m "${1:?specify a CycloneDX output file}")
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu > "$work/metadata.json"
python3 scripts/sbom.py "$work" "$out"
