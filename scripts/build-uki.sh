#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
umask 077
recovery=false
if [[ ${1:-} == --recovery ]]; then
    recovery=true
    shift
fi
if [[ $# != 6 ]]; then
    echo "Usage: $0 [--recovery] kernel initrd cmdline-root key.pem certificate.pem output.efi" >&2
    exit 2
fi
[[ ! -e $6 ]] || { echo 'Output file already exists' >&2; exit 1; }
root=$(<"$3")
config=$(dirname "$0")/../configs/kernel/cmdline-tungral.txt
if [[ ! -f $config ]]; then config=/usr/local/share/tungral/configs/kernel/cmdline-tungral.txt; fi
# Join the memory, isolation and CPU mitigation groups into one UKI command line.
flags=$(<"$config")
flags=${flags//$'\n'/ }
[[ " $root " =~ [[:space:]]roothash=[0-9a-fA-F]{64}[[:space:]] ]] || { echo 'A SHA-256 roothash is required' >&2; exit 2; }
[[ " $root " == *" ro "* && " $root " != *" rw "* ]] || exit 2
if [[ $recovery == true ]]; then
    if [[ $root =~ (^|[[:space:]])(systemd.unit|tungral.recovery|init|rd.systemd.unit)= ]]; then
        echo 'Conflicting recovery boot arguments' >&2
        exit 2
    fi
    flags+=" tungral.recovery=1 systemd.unit=tungral-recovery.target"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
ukify build --stub="${UKI_STUB:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}" --linux="$1" --initrd="$2" --cmdline="$root $flags" \
    --secureboot-private-key="$4" --secureboot-certificate="$5" --output="$work/uki.efi"
sbverify --cert "$5" "$work/uki.efi"
install -m644 "$work/uki.efi" "$6"
