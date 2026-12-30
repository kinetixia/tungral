#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
# Keep memory for PID 1 and shutdown helpers. Never access physical devices.
# The record says what this run allocated and wrote, not that memory is clean. It is read after
# the next boot. Failing to write it must never stop the scrub.
record=/var/lib/tungral/scrub.record
previous=/run/tungral-scrub/previous
boot=$(< /proc/sys/kernel/random/boot_id)

if [[ ${1:-} == --keep-previous ]]; then
    [[ -e $record ]] || exit 0
    content=$(head -c 512 "$record")
    [[ $content != *"boot=$boot"* ]] || exit 0
    # Removed before it is shown: a record that stays could later pass for the previous boot's.
    rm -f "$record"
    printf '%s\n' "$content" > "$previous"
    exit 0
fi

tool=none
limit=0
# State, then the bytes written if they are known.
note() {
    { printf 'boot=%s\nstate=%s\ntool=%s\nbytes=%s\nlimit=%s\n' \
        "$boot" "$1" "$tool" "${2:-unknown}" "$((limit * 1024))" > "$record.new" &&
        chmod 644 "$record.new" && mv -f "$record.new" "$record" && sync "$record" "${record%/*}"; } 2>/dev/null ||
        echo "Cannot record the scrub outcome in $record" >&2
}
note started 0
final=failed
trap 'note "$final"' EXIT
trap 'final=interrupted; exit 143' HUP INT TERM

free=$(awk '/^MemFree:/ {print $2}' /proc/meminfo)
[[ $free =~ ^[0-9]+$ ]]
limit=$((free / 2))
if ((limit > 524288)); then limit=524288; fi
if ((limit < 16384)); then
    trap - EXIT
    note skipped 0
    echo 'Skipping shutdown scrub because the memory budget is below 16 MiB' >&2
    exit 1
fi
if [[ -x /usr/bin/sdmem ]]; then
    tool=sdmem
    command=(/usr/bin/sdmem -f -l -l)
else
    tool=built-in
    command=(/usr/local/bin/tungral ram-wipe "$((limit - 8192))")
fi
note started 0
# Shorter than TimeoutStopSec, so that a scrub that hangs is still recorded.
rc=0
(ulimit -v "$limit" && exec timeout --signal=KILL 30 "${command[@]}") || rc=$?
trap - EXIT
if ((rc == 0)); then
    if [[ $tool == built-in ]]; then note completed "$(((limit - 8192) * 1024))"; else note completed; fi
elif ((rc > 128)); then
    note interrupted
else
    note failed
fi
exit "$rc"
