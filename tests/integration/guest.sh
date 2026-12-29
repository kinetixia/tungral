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
        boot_pass
        [[ $pass != 3 ]] || exec bash "$0" restored
        read_status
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
    shutdown)
        # Reboot only a dedicated test guest after the marker has been written.
        boot_pass
        [[ $pass == 1 ]] || fail 'shutdown needs tungral.pass=1'
        grep -qw 'tungral.test_reboot=1' /proc/cmdline || fail 'tungral.test_reboot=1 is not set'
        grep -qxF "$(< /proc/sys/kernel/random/boot_id)" "/tmp/$marker" || fail 'run mounts in this boot first'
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
        echo 'Expected audit, session, mounts, restored, shutdown, gvisor, profiles or lsm MODE' >&2
        exit 2 ;;
esac
