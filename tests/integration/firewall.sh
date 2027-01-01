#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
if (( EUID == 0 )); then
    exec unshare --net bash tests/integration/firewall-net.sh "$@"
fi
exec unshare --user --map-auto --map-root-user --net bash tests/integration/firewall-net.sh "$@"
