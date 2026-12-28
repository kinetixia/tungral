#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
daemon=$1
work=$(mktemp -d)
export DBUS_SESSION_BUS_ADDRESS="unix:path=$work/bus"
cleanup() {
    if [[ -n $service ]]; then kill "$service" 2>/dev/null || true; fi
    if [[ -n $broker ]]; then kill "$broker" 2>/dev/null || true; fi
    wait || true
    rm -rf -- "$work"
}
broker=
service=
trap cleanup EXIT
start_bus() {
    dbus-daemon --session --nofork --address="$DBUS_SESSION_BUS_ADDRESS" &
    broker=$!
    for _ in {1..100}; do
        if [[ -S $work/bus ]]; then return; fi
        sleep 0.05
    done
    exit 1
}
check_service() {
    local bus=io.github.kinetixia.Tungral1
    gdbus wait --session --timeout 12 "$bus"
    gdbus call --session --dest "$bus" --object-path /io/github/kinetixia/Tungral1 \
        --method "$bus.Status" | grep -q '"checks"'
    kill -0 "$service"
}
start_bus
"$daemon" --session 2>"$work/daemon.log" &
service=$!
check_service
kill "$broker"
wait "$broker" || true
broker=
start_bus
check_service
grep -q 'Retrying in' "$work/daemon.log"
echo 'D-Bus reconnect OK'
