#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
daemon=${1:?path to tungrald}
bus=io.github.kinetixia.Tungral1
"$daemon" --session &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
gdbus wait --session --timeout 5 "$bus"
call() {
    gdbus call --session --dest "$bus" --object-path /io/github/kinetixia/Tungral1 --method "$bus.$1" "${@:2}"
}
call Status | grep -q '"checks"'
call Profile balanced | grep -q '"native"'
if call Profile bogus 2>/dev/null; then exit 1; fi
if call Panic 2>/dev/null; then exit 1; fi
echo 'D-Bus OK'
