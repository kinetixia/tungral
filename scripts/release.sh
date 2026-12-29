#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
dry=no
if [[ ${1:-} == --dry-run ]]; then dry=yes; shift; fi
out=$(realpath -m "${1:?specify a new release directory}")
cd "$(dirname "$0")/.."
if [[ $out == "$PWD" || $out == "$PWD/"* ]]; then echo 'Use a directory outside the checkout' >&2; exit 2; fi
if [[ $dry == no && -n $(git status --porcelain) ]]; then echo 'Release requires a clean checkout' >&2; exit 1; fi
mkdir -- "$out"
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
scripts/sbom.sh "$out/sources.cdx.json"
git archive --format=tar --prefix="tungral-$version/" HEAD | gzip -n > "$out/tungral-$version-source.tar.gz"
git rev-parse HEAD > "$out/REVISION"
if [[ $dry == yes ]]; then
    echo 'Dry run complete. The archive uses HEAD and the SBOM uses the working tree. No files were signed.'
    exit 0
fi
cargo build --locked --release --workspace
export BUILD=${BPF_BUILD:-$out/bpf}
make -C ebpf
BPF_BUILD="$BUILD" DESTDIR="$out/root" scripts/install.sh
if command -v syft >/dev/null; then
    syft "dir:$out/root" -o "cyclonedx-json=$out/binaries.cdx.json"
fi
cd "$out"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf tungral.tar -C root .
sha256sum REVISION tungral.tar ./*.tar.gz ./*.cdx.json > SHA256SUMS
if [[ -n ${SIGNING_KEY:-} ]] && command -v gpg >/dev/null && gpg --batch --list-secret-keys -- "$SIGNING_KEY" >/dev/null 2>&1; then
    gpg --local-user "$SIGNING_KEY" --armor --detach-sign SHA256SUMS
    gpg --verify SHA256SUMS.asc SHA256SUMS
else
    echo 'UNSIGNED by GPG. Set SIGNING_KEY to an available secret key fingerprint.' >&2
fi
if [[ -n ${COSIGN_KEY:-} ]]; then
    command -v cosign >/dev/null || { echo 'Missing cosign' >&2; exit 1; }
    cosign sign-blob --yes --tlog-upload=false --key "$COSIGN_KEY" --output-signature SHA256SUMS.sig SHA256SUMS
fi
