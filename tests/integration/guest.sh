#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run only in a clean disposable guest with the test kernel flag.
set -euo pipefail
grep -qw 'tungral.test=1' /proc/cmdline || exit 77
export PATH=/usr/local/bin:/usr/bin:/usr/sbin
control=/var/lib/tungral-test/control
manifest=/var/lib/tungral-test/home.sha256
marker=tungral-volatile-marker
fail() { echo "FAIL: $*" >&2; exit 1; }
# One explicit pass number. A missing or repeated flag must not count as a later boot.
boot_pass() {
    local found
    found=$(grep -ow 'tungral\.pass=[^ ]*' /proc/cmdline) || true
    [[ $found =~ ^tungral\.pass=([123])$ ]] || fail 'expected exactly one tungral.pass=1, 2 or 3'
    pass=${BASH_REMATCH[1]}
}
read_status() {
    local rc=0
    status=$(tungral amnesia status) || rc=$?
    echo "$status"
    [[ $rc == 0 ]] || fail "amnesia status exited $rc"
    home=
    if [[ $status =~ \"home\":\"([a-zA-Z0-9_]+)\" ]]; then home=/home/${BASH_REMATCH[1]}; fi
}
# The same flags from the status report and, independently, from the kernel mount table.
check_volatile() {
    local path=$1 entry options flag
    entry=$(grep -o "\"$path\":{[^{}]*}" <<< "$status") || fail "status does not report $path as a mount"
    for flag in '"fstype":"tmpfs"' '"nosuid":true' '"nodev":true' '"noswap":true' '"protected":true'; do
        [[ $entry == *"$flag"* ]] || fail "status for $path lacks $flag"
    done
    [[ $(findmnt -rn -o FSTYPE --mountpoint "$path" | tail -n 1) == tmpfs ]] || fail "$path is not a tmpfs mount"
    options=,$(findmnt -rn -o VFS-OPTIONS --mountpoint "$path" | tail -n 1),$(findmnt -rn -o FS-OPTIONS --mountpoint "$path" | tail -n 1),
    for flag in nosuid nodev noswap; do
        [[ $options == *",$flag,"* ]] || fail "$path is mounted without $flag"
    done
    [[ $options == *,size=* ]] || fail "$path has no size limit"
}
# A graphical login of the UID 1000 test user with no screen locker, running the given command.
test_login() {
    systemd-run --quiet --collect --unit=tungral-test-login -p User="$(id -nu 1000)" -p PAMName=login \
        -p TTYPath=/dev/tty9 -p StandardInput=tty -E XDG_SEAT=seat0 -E XDG_VTNR=9 \
        -E XDG_SESSION_TYPE=wayland -E XDG_SESSION_CLASS=user "$@"
}
wait_for() {
    for _ in $(seq 120); do
        if "$@"; then return; fi
        sleep 1
    done
    fail "timed out waiting for: $*"
}
logged_in() { loginctl list-sessions --no-legend | awk '$2 == 1000 { found = 1 } END { exit !found }' && [[ -S /run/user/1000/bus ]]; }
inhibited() { systemd-inhibit --list --no-legend --no-pager | grep -q tungral-test; }
# The test user without a session of its own.
as_user() { setpriv --reuid=1000 --regid=1000 --init-groups env -i PATH="$PATH" XDG_RUNTIME_DIR=/run/user/1000 "$@"; }
case ${1:-} in
    audit)
        old=$(cat /proc/sys/kernel/kptr_restrict)
        trap 'echo "$old" > /proc/sys/kernel/kptr_restrict' EXIT
        echo 0 > /proc/sys/kernel/kptr_restrict
        # A daemon that starts before its profile is loaded stays unconfined.
        if grep -q '^tungrald (' /sys/kernel/security/apparmor/profiles; then
            apparmor_parser -R /etc/apparmor.d/tungral.tungrald
        fi
        systemctl restart tungrald.service
        tungral audit --cis --stig --markdown > /run/audit-before
        grep 'TG-kernel.kptr_restrict .* fail ' /run/audit-before
        grep -q 'TG-AA-01 .* fail ' /run/audit-before
        echo 2 > /proc/sys/kernel/kptr_restrict
        "$0" profiles
        daemon=$(systemctl show -p MainPID --value tungrald.service)
        tungral apparmor status | tr -d ' \n' > /run/apparmor-status
        grep -q "\"unconfined\":\[$daemon\]" /run/apparmor-status
        tungral audit --cis --stig --markdown > /run/audit-loaded
        grep -q 'TG-AA-01 .* fail ' /run/audit-loaded
        systemctl try-restart NetworkManager.service bluetooth.service tungrald.service
        tungral audit --cis --stig --markdown > /run/audit-after
        grep 'TG-kernel.kptr_restrict .* pass ' /run/audit-after
        grep -q 'TG-AA-01 .* pass ' /run/audit-after
        tungral doctor > /run/diagnostics
        grep 'HIGH: read-only dm-verity root not confirmed' /run/diagnostics
        echo AUDIT_OK ;;
    session)
        files=(/etc/systemd/system/user@.service.d/60-tungral.conf /etc/security/limits.d/60-tungral.conf)
        user=$(id -nu 1000) || fail 'a local account with UID 1000 is required'
        tungral session-harden --commit
        for file in "${files[@]}"; do [[ -f $file ]] || fail "$file was not written"; done
        systemctl start user@1000.service
        manager=$(systemctl show -p MainPID --value user@1000.service)
        grep -E '^NoNewPrivs:[[:space:]]+1$' "/proc/$manager/status"
        grep -E '^Max core file size +0 +0 ' "/proc/$manager/limits"
        # Soft and hard limit, then an attempt to raise both.
        probe='ulimit -S -c; ulimit -H -c; if ulimit -c unlimited 2>/dev/null; then echo raised; fi; ulimit -H -c'
        out=$(su -l "$user" -c "$probe")
        [[ $out == $'0\n0\n0' ]] || fail "PAM login of $user has the core limits: $out"
        out=$(su -l root -c 'ulimit -S -c; ulimit -H -c')
        [[ $out == $'0\n0' ]] || fail "PAM login of root has the core limits: $out"
        # A unit of the user manager, also when it asks for a higher limit.
        for property in LimitNOFILE=1024 LimitCORE=infinity; do
            out=$(su -l "$user" -c "systemd-run --user --quiet --wait --pipe -p $property sh -c '$probe'")
            [[ $out == $'0\n0\n0' ]] || fail "a user unit with $property has the core limits: $out"
        done
        tungral session-harden --rollback
        for file in "${files[@]}"; do [[ ! -e $file ]] || fail "$file was not removed"; done
        grep -q '"operation":"session-harden"' /var/lib/tungral/audit.jsonl
        echo SESSION_OK ;;
    mounts)
        boot_pass
        [[ $pass != 3 ]] || exec bash "$0" restored
        grep -qw 'init_on_free=1' /proc/cmdline || fail 'mounts needs init_on_free=1 on the command line'
        read_status
        [[ $status == *'"init_on_free":true'* ]] || fail 'status does not report init_on_free'
        [[ $status == *'"state":"active"'* ]] || fail 'state is not active'
        paths=(/tmp /var/tmp /run/user)
        [[ -z $home ]] || paths+=("$home")
        for path in "${paths[@]}"; do check_volatile "$path"; done
        [[ $status == *'"scrub_unit":"active"'* ]] || fail 'status does not report an active scrub unit'
        systemctl is-active tungral-memory-wipe.service
        volatile=(/tmp /var/tmp)
        [[ -z $home ]] || volatile+=("$home")
        boot=$(< /proc/sys/kernel/random/boot_id)
        if [[ $pass == 1 ]]; then
            install -d -m 700 "${control%/*}"
            : > "$manifest"
            if [[ -n $home ]]; then
                # A private namespace shows the persistent home under the volatile mount.
                # shellcheck disable=SC2016
                unshare --mount --propagation private bash -euo pipefail -c \
                    'umount -l "$1"; cd "$1"; find . -xdev -type f -print0 | sort -z | xargs -0 -r sha256sum' \
                    _ "$home" > "$manifest"
                [[ -s $manifest ]] || fail "the persistent $home has no file to compare after restore"
            fi
            for path in "${volatile[@]}"; do echo "$boot" > "$path/$marker"; done
            printf '%s\n' "$boot" "${home:-none}" > "$control"
            sync
            echo AMNESIA_WRITE_OK
        else
            [[ -f $control ]] || fail 'the persistent control file is missing'
            mapfile -t saved < "$control"
            [[ ${saved[0]:-} =~ ^[0-9a-f-]{36}$ && ${saved[0]} != "$boot" ]] || fail 'no new boot since pass 1'
            [[ ${saved[1]:-} == "${home:-none}" ]] || fail 'the volatile home differs from pass 1'
            for path in "${volatile[@]}"; do
                [[ ! -e $path/$marker ]] || fail "$path/$marker survived the reboot"
            done
            echo AMNESIA_REBOOT_OK
        fi ;;
    restored)
        # Run after "tungral amnesia off" and another reboot of the same disk.
        boot_pass
        [[ $pass == 3 ]] || fail 'restored needs tungral.pass=3'
        read_status
        [[ $status == *'"state":"off"'* ]] || fail 'state is not off'
        [[ $status == *'"configured":false'* ]] || fail 'a policy is still configured'
        [[ $status != *'"noswap":true'* ]] || fail 'status still reports a noswap tmpfs'
        [[ -f $control ]] || fail 'the persistent control file is missing'
        mapfile -t saved < "$control"
        boot=$(< /proc/sys/kernel/random/boot_id)
        [[ ${saved[0]:-} =~ ^[0-9a-f-]{36}$ && ${saved[0]} != "$boot" ]] || fail 'no new boot since pass 1'
        left=$(findmnt -rn -t tmpfs -o TARGET,FS-OPTIONS |
            awk '$1 ~ "^/(tmp|var/tmp|run/user|home)(/|$)" && "," $2 "," ~ /,noswap,/')
        [[ -z $left ]] || fail "noswap tmpfs left: $left"
        volatile=(/tmp /var/tmp)
        if [[ ${saved[1]:-} != none ]]; then
            [[ -s $manifest ]] || fail 'the home manifest from pass 1 is missing'
            (cd "${saved[1]}" && sha256sum --check --quiet "$manifest") || fail "${saved[1]} lost its original content"
            volatile+=("${saved[1]}")
        fi
        for path in "${volatile[@]}"; do
            [[ ! -e $path/$marker ]] || fail "$path/$marker survived the reboot"
        done
        if systemctl is-active --quiet tungral-memory-wipe.service; then fail 'the scrub unit is still active'; fi
        echo AMNESIA_RESTORED_OK ;;
    panic)
        # An ordinary user locks their own sessions and cannot shut down. Nothing reboots.
        test_login sleep 600
        wait_for logged_in
        for caller in '' 'systemd-run --user --quiet --pipe --wait'; do
            rc=0
            # shellcheck disable=SC2086
            report=$(as_user $caller tungral panic) || rc=$?
            echo "$report"
            [[ $rc == 0 && $report == *'"lock_accepted":true'* ]] || fail 'the lock of an ordinary user was not accepted'
            [[ $report == *'"lock_confirmed":false'* ]] || fail 'a lock without a locker must stay unconfirmed'
        done
        rc=0
        report=$(as_user tungral panic --full-wipe) || rc=$?
        echo "$report"
        [[ $rc != 0 && $report == *'"shutdown_requested":false'* && $report == *'"shutdown_queued":false'* ]] ||
            fail 'an unauthorized shutdown must fail'
        [[ -z $(systemctl list-jobs --no-legend reboot.target poweroff.target) ]] || fail 'a shutdown is queued'
        systemctl start tungral-panic.service
        journalctl -b -u tungral-panic.service -o cat | grep '"lock_accepted":true' || fail 'the system service did not lock'
        systemctl stop tungral-test-login.service
        echo PANIC_OK ;;
    shutdown)
        # Shut down only a dedicated test guest after the marker has been written. An ordinary user
        # holds a shutdown block lock and runs no screen locker. "shutdown poweroff" powers off.
        case ${2:-reboot} in
            reboot) option=() ;;
            poweroff) option=(--power-off) ;;
            *) fail 'expected shutdown [reboot|poweroff]' ;;
        esac
        boot_pass
        [[ $pass == 1 ]] || fail 'shutdown needs tungral.pass=1'
        grep -qw 'tungral.test_reboot=1' /proc/cmdline || fail 'tungral.test_reboot=1 is not set'
        grep -qxF "$(< /proc/sys/kernel/random/boot_id)" "/tmp/$marker" || fail 'run mounts in this boot first'
        test_login systemd-inhibit --what=shutdown --mode=block --who=tungral-test --why=test sleep 600
        wait_for inhibited
        tungral panic --full-wipe "${option[@]}" ;;
    gvisor)
        tungral sandbox runtimes
        tungral sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/guest-probe
        tungral-isolated /usr/bin/echo AUTO_OK ;;
    profiles)
        tungral apparmor reload
        for name in tungrald tungral-wids tungral-panel; do
            [[ -f /etc/apparmor.d/tungral.$name ]] || fail "tungral.$name is not installed"
        done
        for file in /etc/apparmor.d/tungral.*; do
            label=${file##*/tungral.}
            [[ $label == tungral* ]] || label=tungral-$label
            grep -Fx "$label (enforce)" /sys/kernel/security/apparmor/profiles
        done
        echo PROFILES_OK ;;
    lsm)
        mode=$2
        report=/run/tungral-lsm/status.json
        unit=tungral-lsm.service
        if [[ $mode == inactive ]]; then
            # Boot this case with an lsm= list that has no bpf.
            [[ ,$(< /sys/kernel/security/lsm), != *,bpf,* ]] || fail 'bpf is in the active LSM list'
            [[ $(systemctl show -p ActiveState --value "$unit") == failed ]] || fail "$unit is not failed"
            [[ $(systemctl show -p ExecMainStatus --value "$unit") == 78 ]] || fail 'the loader did not exit with 78'
            [[ ! -e $report ]] || fail 'there is a status report without hooks'
            tungral doctor > /run/diagnostics
            grep -q 'HIGH: bpf is not in the active LSM list' /run/diagnostics
            tungral audit --cis --stig --markdown > /run/audit-lsm
            grep -q 'TG-LSM-01 .* fail ' /run/audit-lsm
        else
            # Each run needs a fresh loader in the given mode.
            count=0
            if [[ $mode == enforce ]]; then count=1; fi
            probe_round() {
                # The service start must wait for the hooks and their first report.
                grep -Fq "\"mode\":\"$mode\"" "$report"
                /usr/bin/probe "$mode"
                setpriv --reuid=1000 --regid=1000 --clear-groups /usr/bin/probe "$mode"
                sleep 6
                grep -F "\"mode\":\"$mode\",\"denied_bpf_load\":$count,\"denied_ptrace_attach\":$count" "$report"
            }
            probe_round
            # A killed loader comes back and applies the same mode.
            first=$(systemctl show -p MainPID --value "$unit")
            systemctl kill --kill-whom=main --signal=KILL "$unit"
            for _ in {1..60}; do
                sleep 1
                second=$(systemctl show -p MainPID --value "$unit")
                if [[ $second != 0 && $second != "$first" ]] && systemctl is-active --quiet "$unit"; then break; fi
            done
            [[ $second != 0 && $second != "$first" ]] || fail 'the loader did not come back'
            systemctl is-active --quiet "$unit" || fail 'the restarted loader is not active'
            probe_round
        fi
        echo "LSM_OK $mode" ;;
    *)
        echo 'Expected audit, session, mounts, restored, panic, shutdown, gvisor, profiles or lsm monitor|enforce|inactive' >&2
        exit 2 ;;
esac
