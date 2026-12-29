#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# Keep memory for PID 1 and shutdown helpers. Never access physical devices.
free=$(awk '/^MemFree:/ {print $2}' /proc/meminfo)
[[ $free =~ ^[0-9]+$ ]]
limit=$((free / 2))
if ((limit > 524288)); then limit=524288; fi
if ((limit < 16384)); then echo 'Skipping shutdown scrub because the memory budget is below 16 MiB' >&2; exit 1; fi
ulimit -v "$limit"
if [[ -x /usr/bin/sdmem ]]; then
    exec /usr/bin/sdmem -f -l -l
fi
exec /usr/local/bin/tungral ram-wipe "$((limit - 8192))"
