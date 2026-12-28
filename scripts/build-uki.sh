#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $# != 6 ]]; then
    echo "Usage: $0 kernel initrd cmdline-root key.pem certificate.pem output.efi" >&2
    exit 2
fi
[[ ! -e $6 ]] || { echo 'Output file already exists' >&2; exit 1; }
root=$(<"$3")
config=$(dirname "$0")/../configs/kernel/cmdline-tungral.txt
if [[ ! -f $config ]]; then config=/usr/local/share/tungral/configs/kernel/cmdline-tungral.txt; fi
flags=$(<"$config")
[[ " $root " =~ [[:space:]]roothash=[0-9a-fA-F]{64}[[:space:]] ]] || { echo 'A SHA-256 roothash is required' >&2; exit 2; }
[[ " $root " == *" ro "* && " $root " != *" rw "* ]] || exit 2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
ukify build --stub="${UKI_STUB:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}" --linux="$1" --initrd="$2" --cmdline="$root $flags" \
    --secureboot-private-key="$4" --secureboot-certificate="$5" --output="$work/uki.efi"
sbverify --cert "$5" "$work/uki.efi"
install -m644 "$work/uki.efi" "$6"
