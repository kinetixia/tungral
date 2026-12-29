#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
dry=no
unsigned=no
while [[ ${1:-} == --* ]]; do
    case $1 in
        --dry-run) dry=yes ;;
        --unsigned) unsigned=yes ;;
        *) echo 'Usage: release.sh [--dry-run] [--unsigned] new-directory' >&2; exit 2 ;;
    esac
    shift
done
out=$(realpath -m "${1:?specify a new release directory}")
cd "$(dirname "$0")/.."
if [[ $out == "$PWD" || $out == "$PWD/"* ]]; then echo 'Use a directory outside the checkout' >&2; exit 2; fi
if [[ $dry == no && -n $(git status --porcelain) ]]; then echo 'Release requires a clean checkout' >&2; exit 1; fi
# A trial signature shows before the build that the key exists, has not expired and can be unlocked.
if [[ $dry == no && $unsigned == no ]]; then
    if [[ -z ${SIGNING_KEY:-} && -z ${COSIGN_KEY:-} ]]; then
        echo 'No signing key. Set SIGNING_KEY or COSIGN_KEY, or pass --unsigned.' >&2
        exit 1
    fi
    if [[ -n ${SIGNING_KEY:-} ]] &&
        ! { command -v gpg >/dev/null && gpg --local-user "$SIGNING_KEY" --detach-sign --output - </dev/null >/dev/null; }; then
        echo 'SIGNING_KEY cannot sign. Set it to a usable secret key fingerprint.' >&2
        exit 1
    fi
    if [[ -n ${COSIGN_KEY:-} ]] &&
        ! { command -v cosign >/dev/null && cosign public-key --key "$COSIGN_KEY" >/dev/null; }; then
        echo 'COSIGN_KEY cannot be used. Check the key and that cosign is installed.' >&2
        exit 1
    fi
fi
mkdir -- "$out"
if [[ $dry == no && $unsigned == yes ]]; then
    echo 'This release was built with --unsigned. It carries no signature and its origin cannot be verified.' > "$out/UNSIGNED"
fi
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
if [[ $unsigned == yes ]]; then
    echo "Unsigned release. See $out/UNSIGNED." >&2
    exit 0
fi
if [[ -n ${SIGNING_KEY:-} ]]; then
    gpg --local-user "$SIGNING_KEY" --armor --detach-sign SHA256SUMS
    gpg --verify SHA256SUMS.asc SHA256SUMS
fi
if [[ -n ${COSIGN_KEY:-} ]]; then
    cosign sign-blob --yes --tlog-upload=false --key "$COSIGN_KEY" --output-signature SHA256SUMS.sig SHA256SUMS
fi
