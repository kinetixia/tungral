#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Use a private network namespace without host interfaces.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec unshare --user --map-root-user --net bash -eu -o pipefail -c '
    nft -c -f configs/nftables/tungral.nft
    nft -f configs/nftables/tungral.nft
    nft add element inet tungral offline_uids "{ 42424 }"
    nft -c -f configs/nftables/tunnel.nft
    nft -f configs/nftables/tunnel.nft
    nft list set inet tungral offline_uids | grep -qw 42424
    nft list chain inet tungral output | grep -q wg0
    nft -f configs/nftables/tungral.nft
    nft list set inet tungral offline_uids | grep -qw 42424
    echo "nftables OK"
'
