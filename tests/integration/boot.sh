#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
truncate -s 4M "$work/root.img"
scripts/build-verity.sh "$work/root.img" "$work/meta"
printf 'test' | dd of="$work/root.img" conv=notrunc status=none
if veritysetup verify --root-hash-file="$work/meta/roothash" "$work/root.img" "$work/meta/root.verity" 2>/dev/null; then
    echo 'Failed to detect modified data' >&2
    exit 1
fi
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Tungral Test/' \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log"
scripts/build-uki.sh "${1:?kernel}" "${2:?initrd}" "$work/meta/cmdline-root" "$work/key.pem" "$work/cert.pem" "$work/test.efi"
objcopy --dump-section .cmdline="$work/flags" "$work/test.efi" "$work/copy.efi"
grep -aFq "$(<"$work/meta/roothash")" "$work/flags"
baseline=$(paste -sd ' ' configs/kernel/cmdline-tungral.txt)
grep -aFq "$baseline" "$work/flags"
if grep -aq tungral.recovery= "$work/flags"; then exit 1; fi
scripts/build-uki.sh --recovery "$1" "$2" "$work/meta/cmdline-root" "$work/key.pem" "$work/cert.pem" "$work/recovery.efi"
objcopy --dump-section .cmdline="$work/recovery-flags" "$work/recovery.efi" "$work/recovery-copy.efi"
grep -aFq "$baseline tungral.recovery=1 systemd.unit=tungral-recovery.target" "$work/recovery-flags"
grep -aFq "$(<"$work/meta/roothash")" "$work/recovery-flags"
echo 'Normal and recovery UKIs and dm-verity OK (test images)'
