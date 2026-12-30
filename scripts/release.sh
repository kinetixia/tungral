#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Every file of the release directory comes from an export of HEAD.
set -euo pipefail
# Modes, ordering and messages must not depend on the account that builds.
umask 022
export LC_ALL=C TZ=UTC
dry=no
unsigned=no
trial=no
while [[ ${1:-} == --* ]]; do
    case $1 in
        --dry-run) dry=yes ;;
        --unsigned) unsigned=yes ;;
        --test) trial=yes ;;
        *) echo 'Usage: release.sh [--dry-run] [--unsigned] [--test] new-directory' >&2; exit 2 ;;
    esac
    shift
done
out=$(realpath -m "${1:?specify a new release directory}")
cd "$(dirname "$0")/.."
if [[ $out == "$PWD" || $out == "$PWD/"* ]]; then echo 'Use a directory outside the checkout' >&2; exit 2; fi
changes=$(git status --porcelain)
if [[ -n $changes ]]; then
    if [[ $dry == no ]]; then echo 'Release requires a clean checkout' >&2; exit 1; fi
    echo 'The checkout has changes. They are not included: the dry run uses HEAD.' >&2
fi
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
# verify-release.sh refuses a directory that holds one of these files.
if [[ $dry == yes ]]; then echo 'Dry run. Not a release.' > "$out/DRY-RUN"; fi
if [[ $trial == yes ]]; then echo 'Built for a test. Not a release.' > "$out/TEST-RELEASE"; fi
if [[ $dry == no && $unsigned == yes ]]; then
    echo 'This release was built with --unsigned. It carries no signature and its origin cannot be verified.' > "$out/UNSIGNED"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
git rev-parse HEAD > "$out/REVISION"
version=$(git show HEAD:Cargo.toml | python3 -I -c 'import sys, tomllib; print(tomllib.loads(sys.stdin.read())["workspace"]["package"]["version"])')
git -c tar.umask=0022 archive --format=tar --prefix="tungral-$version/" HEAD > "$work/source.tar"
tar -xf "$work/source.tar" -C "$work"
src=$work/tungral-$version
"$src/scripts/sbom.sh" "$out/sources.cdx.json"
gzip -n < "$work/source.tar" > "$out/tungral-$version-source.tar.gz"
tool() {
    local text
    if command -v "$1" >/dev/null; then
        text=$("$@" 2>&1) || text=unknown
        printf '%s: %s\n' "$1" "${text%%$'\n'*}"
    else
        printf '%s: absent\n' "$1"
    fi
}
{
    tool rustc --version
    tool cargo --version
    tool clang --version
    tool cc --version
    tool bpftool version
    printf 'libbpf-dev: %s\n' "$(dpkg-query -W -f='${Version}' libbpf-dev 2>/dev/null || echo unknown)"
    tool python3 --version
    tool gzip --version
    tool tar --version
    tool git --version
    tool syft --version
    # The first line that cosign prints is a drawing.
    found=$(command -v cosign >/dev/null && cosign version 2>&1 | sed -n 's/^GitVersion: *//p') || found=
    printf 'cosign: %s\n' "${found:-absent}"
} > "$out/BUILD-INFO"
if [[ $dry == no ]]; then
    # The build sees the export only, and no path of this machine enters the binaries.
    export CARGO_TARGET_DIR=$work/target BPF_BUILD=$work/bpf
    export RUSTFLAGS="--remap-path-prefix=$work=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
    (cd "$src" && cargo build --locked --release --workspace)
    make -C "$src/ebpf" BUILD="$BPF_BUILD" CPPFLAGS="-ffile-prefix-map=$work=/build"
    DESTDIR="$work/root" "$src/scripts/install.sh"
    if command -v syft >/dev/null; then
        syft "dir:$work/root" -o "cyclonedx-json=$work/binaries.json"
        python3 -I -c 'import json, sys
doc = json.load(open(sys.argv[1]))
doc.pop("serialNumber", None)
doc.get("metadata", {}).pop("timestamp", None)
json.dump(doc, open(sys.argv[2], "x"), indent=2, sort_keys=True)' "$work/binaries.json" "$out/binaries.cdx.json"
    fi
    tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf "$out/tungral.tar" -C "$work/root" .
fi
cd "$out"
find . -maxdepth 1 -type f ! -name 'SHA256SUMS*' -printf '%P\0' | sort -z | xargs -0 sha256sum > SHA256SUMS
if [[ $dry == yes ]]; then
    echo 'Dry run complete. The archive and the SBOM use HEAD. No files were signed.'
    exit 0
fi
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
