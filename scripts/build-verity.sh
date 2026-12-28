#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
umask 077
if [[ $# != 2 || ! -f $1 || -e $2 ]]; then
    echo "Usage: $0 root-image new-directory" >&2
    exit 2
fi
size=$(stat -Lc %s -- "$1")
(( size > 0 && size % 4096 == 0 )) || { echo 'Image size must be a multiple of 4096 bytes' >&2; exit 2; }
mkdir -- "$2"
veritysetup format --hash=sha256 --root-hash-file="$2/roothash" -- "$1" "$2/root.verity"
veritysetup verify --root-hash-file="$2/roothash" -- "$1" "$2/root.verity"
printf 'roothash=%s ro\n' "$(<"$2/roothash")" > "$2/cmdline-root"
