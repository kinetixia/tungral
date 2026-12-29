#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Three private network namespaces without host interfaces: a client behind the host and an
# outside peer. Needs nft, ip, setpriv, nsenter and python3. Unprivileged runs need subuid ranges.
set -euo pipefail
cd "$(dirname "$0")/../.."
if (( EUID == 0 )); then
    exec unshare --net bash tests/integration/firewall-net.sh "$@"
fi
exec unshare --user --map-auto --map-root-user --net bash tests/integration/firewall-net.sh "$@"
