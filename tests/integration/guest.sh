#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run only in a clean disposable guest with the test kernel flag.
set -euo pipefail
grep -qw 'tungral.test=1' /proc/cmdline || exit 77
export PATH=/usr/local/bin:/usr/bin:/usr/sbin
case ${1:-} in
    audit)
        old=$(cat /proc/sys/kernel/kptr_restrict)
        trap 'echo "$old" > /proc/sys/kernel/kptr_restrict' EXIT
        echo 0 > /proc/sys/kernel/kptr_restrict
        tungral audit --cis --stig --markdown > /run/audit-before
        grep 'TG-kernel.kptr_restrict .* fail ' /run/audit-before
        grep -q 'TG-AA-01 .* fail ' /run/audit-before
        echo 2 > /proc/sys/kernel/kptr_restrict
        "$0" profiles
        tungral audit --cis --stig --markdown > /run/audit-after
        grep 'TG-kernel.kptr_restrict .* pass ' /run/audit-after
        grep -q 'TG-AA-01 .* pass ' /run/audit-after
        tungral doctor > /run/diagnostics
        grep 'HIGH: read-only dm-verity root not confirmed' /run/diagnostics
        echo AUDIT_OK ;;
    session)
        tungral session-harden --commit
        systemctl start user@1000.service
        manager=$(systemctl show -p MainPID --value user@1000.service)
        grep -E '^NoNewPrivs:[[:space:]]+1$' "/proc/$manager/status"
        grep -E '^Max core file size +0 +0 ' "/proc/$manager/limits"
        tungral session-harden --rollback
        [[ ! -e /etc/systemd/system/user@.service.d/60-tungral.conf ]]
        grep -q '"operation":"session-harden"' /var/lib/tungral/audit.jsonl
        echo SESSION_OK ;;
    mounts)
        tungral amnesia status
        for path in /tmp /var/tmp /run/user; do
            [[ $(findmnt -rn -o FSTYPE --mountpoint "$path") == tmpfs ]]
        done
        systemctl is-active tungral-memory-wipe.service
        [[ ! -e /tmp/tungral-before-reboot ]]
        if grep -qw 'tungral.pass=1' /proc/cmdline; then
            echo ephemeral > /tmp/tungral-before-reboot
            grep -q ephemeral /tmp/tungral-before-reboot
            echo AMNESIA_WRITE_OK
        else
            echo AMNESIA_REBOOT_OK
        fi ;;
    shutdown)
        # Reboot only a dedicated test guest after the marker has been written.
        grep -qw 'tungral.pass=1' /proc/cmdline
        grep -qw 'tungral.test_reboot=1' /proc/cmdline
        grep -q ephemeral /tmp/tungral-before-reboot
        tungral panic --full-wipe ;;
    gvisor)
        tungral sandbox runtimes
        tungral sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/guest-probe
        tungral-isolated /usr/bin/echo AUTO_OK ;;
    profiles)
        tungral apparmor reload
        for label in tungrald tungral-{wids,panel,NetworkManager,Xorg,bluetoothd,pipewire,weston}; do
            grep -Fx "$label (enforce)" /sys/kernel/security/apparmor/profiles
        done
        echo PROFILES_OK ;;
    lsm)
        # Each run needs a fresh loader in the given mode.
        mode=$2
        # The service start must wait for the hooks and their first report.
        grep -Fq "\"mode\":\"$mode\"" status.json
        /usr/bin/probe "$mode"
        setpriv --reuid=1000 --regid=1000 --clear-groups /usr/bin/probe "$mode"
        sleep 6
        count=0
        if [[ $mode == enforce ]]; then count=1; fi
        grep -F "\"mode\":\"$mode\",\"denied_bpf_load\":$count,\"denied_ptrace_attach\":$count" status.json
        echo "LSM_OK $mode" ;;
    *)
        echo 'Expected audit, session, mounts, shutdown, gvisor, profiles or lsm MODE' >&2
        exit 2 ;;
esac
