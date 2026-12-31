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
inhibited() { local held; held=$(systemd-inhibit --list --no-legend --no-pager) && [[ $held == *tungral-test* ]]; }
# A Grid prompt of the test user on a terminal of its own. Sets prompt to its PID.
waiting_prompt() {
    systemd-run --quiet --collect --unit=tungral-test-prompt -p User="$(id -nu 1000)" \
        -E XDG_RUNTIME_DIR=/run/user/1000 -E TERM=xterm sh -c 'sleep 600 | script -qfc "tungral grid setup" /dev/null'
    wait_for compgen -G '/run/user/1000/tungral/grid-*.sock' >/dev/null
    prompt=$(compgen -G '/run/user/1000/tungral/grid-*.sock')
    prompt=${prompt##*/grid-}
    prompt=${prompt%.sock}
}
end_prompt() {
    systemctl kill --signal=KILL tungral-test-prompt.service 2>/dev/null || true
    systemctl stop tungral-test-prompt.service 2>/dev/null || true
    rm -f /run/user/1000/tungral/grid-*.sock
}
no_shutdown() {
    [[ -z $(systemctl list-jobs --no-legend reboot.target poweroff.target) ]] || fail 'a shutdown is queued'
}
previous_scrub() {
    local found
    found=$(tungral amnesia status | grep -o '"previous_scrub":{[^}]*}') || fail 'no previous_scrub in the status'
    [[ $found == *"\"state\":\"$1\""* ]] || fail "the scrub of the previous boot is not $1: $found"
}
# The test user without a session of its own.
as_user() { setpriv --reuid=1000 --regid=1000 --init-groups env -i PATH="$PATH" XDG_RUNTIME_DIR=/run/user/1000 "$@"; }
case ${1:-} in
    platform)
        tungral platform-check
        echo 'ID=other' >/run/other-release
        mount --bind /run/other-release /etc/os-release
        if tungral platform-check; then fail 'accepted a different distribution'; fi
        umount /etc/os-release
        tungral platform-check
        tungral doctor --account "$(id -nu 1000)" >/run/diagnostics || [[ $? == 3 ]]
        grep -F '"protections": {' /run/diagnostics
        grep -F '"state": "supported"' /run/diagnostics
        grep -F '"boot_requirements": {' /run/diagnostics
        grep -F '"egress": {' /run/diagnostics
        active=/etc/tungral/active
        if [[ -e $active ]]; then cp -a "$active" /run/previous-profile; fi
        for profile in balanced tinfoil-max; do
            printf '%s\n' "$profile" >"$active"
            tungral doctor >/run/diagnostics || [[ $? == 3 ]]
            grep -F "\"profile\": \"$profile\"" /run/diagnostics
            if [[ ! -e /sys/firmware/efi ]]; then
                if [[ $profile == balanced ]]; then expected=requirements_met; else expected=degraded; fi
                grep -A40 '"boot_requirements": {' /run/diagnostics | grep -F "\"state\": \"$expected\""
            fi
        done
        if [[ -e /run/previous-profile ]]; then mv /run/previous-profile "$active"; else rm "$active"; fi
        echo PLATFORM_OK ;;
    egress)
        nft -f /usr/local/share/tungral/configs/nftables/tungral.nft
        systemctl start user@1000.service
        # The guest is offline. Exercise the loopback resolver configuration without DNS traffic.
        rm -f /etc/resolv.conf
        echo 'nameserver 127.0.0.1' >/etc/resolv.conf
        if tungral firewall --egress 1000 --commit; then fail 'untimed activation'; fi
        coproc TRIAL { tungral firewall --egress 1000 --commit --trial 3; }
        trial_pid=$!
        read -r line <&"${TRIAL[0]}"
        [[ $line =~ Type[[:space:]]([^[:space:]]+) ]] || fail 'missing confirmation'
        echo "${BASH_REMATCH[1]}" >&"${TRIAL[1]}"
        wait "$trial_pid"
        tungral egress status | grep -q '"state":"loaded"'
        systemd-run --collect --unit=tungral-egress-probe /usr/bin/systemd-socket-activate --listen=127.0.0.1:443 --accept --inetd /usr/bin/cat
        sleep 1
        systemctl is-active tungral-egress-probe.service
        # A system service is admitted, even though its account cannot join the slice.
        web='echo probe >/dev/tcp/127.0.0.1/443'
        systemd-run --collect --pipe --wait --slice=tungralnet.slice --uid=1000 /usr/bin/timeout 4 /usr/bin/bash -c "$web"
        if as_user bash -c 'echo "$$" > /sys/fs/cgroup/tungralnet.slice/cgroup.procs'; then fail 'direct cgroup admission'; fi
        as_user systemd-run --user --pipe --collect --wait --slice=tungralnet.slice /usr/bin/cat /proc/self/cgroup >/run/user-net-group
        grep -q '^0::/user.slice/' /run/user-net-group
        if as_user systemd-run --user --pipe --collect --wait --slice=tungralnet.slice /usr/bin/timeout 3 /usr/bin/bash -c "$web"; then fail 'user service bypassed egress'; fi
        nft list table inet tungral_egress | grep -Eq 'counter packets [1-9]'
        systemctl stop tungralnet.slice
        systemctl start tungralnet.slice
        tungral egress status | grep -q '"state":"degraded"'
        if systemd-run --collect --pipe --wait --slice=tungralnet.slice --uid=1000 /usr/bin/timeout 3 /usr/bin/bash -c "$web"; then fail 'old binding admitted a replacement'; fi
        tungral egress refresh --commit
        systemd-run --collect --pipe --wait --slice=tungralnet.slice --uid=1000 /usr/bin/timeout 4 /usr/bin/bash -c "$web"
        tungral egress status | grep -q '"state":"loaded"'
        tungral egress rollback --commit
        tungral egress status | grep -q '"state":"off"'
        if tungral firewall --egress 1000 --commit --trial 3 </dev/null; then fail 'unconfirmed trial'; fi
        tungral egress status | grep -q '"state":"loaded"'
        tungral firewall --trial-restore
        tungral egress status | grep -q '"state":"off"'
        echo EGRESS_OK ;;
    root-guard)
        loader=/usr/local/libexec/tungral/tungral-monitor
        systemctl restart tungral-lsm.service
        /usr/bin/probe enforce
        check_caller() {
            local rc expected=$1 binary
            for binary in /usr/bin/cat /usr/lib/systemd/systemd "$loader"; do
                rc=0
                LD_PRELOAD=/usr/libexec/tgtest/caller.so "$binary" --version || rc=$?
                [[ $rc == "$expected" ]] || fail "$binary caller returned $rc instead of $expected"
            done
        }
        check_caller 78
        tungral root-guard --commit
        check_caller 77
        /usr/bin/probe root
        # A privileged process with the same basename has no exception.
        scratch=$(mktemp -d /usr/local/tungral-probe.XXXXXX)
        cp /usr/bin/probe "$scratch/tungral-monitor"
        "$scratch/tungral-monitor" root
        rm "$scratch/tungral-monitor"
        rmdir "$scratch"
        systemd-run --wait --collect --pipe -p IPAddressDeny=any /usr/bin/true
        cp "$loader" "$loader.new"
        mv "$loader.new" "$loader"
        sleep 7
        grep -Eq '"denied_root_trace":[1-9]' /run/tungral-lsm/status.json
        grep -Eq '"denied_root_load":[1-9]' /run/tungral-lsm/status.json
        systemctl restart tungral-lsm.service
        /usr/bin/probe root
        tungral root-guard --rollback
        /usr/bin/probe enforce
        echo ROOT_GUARD_OK ;;
    session-armor)
        managed_user() {
            as_user systemd-run --user --pipe --collect --wait --quiet "$@"
        }
        check_session() {
            local manager
            grep -Fx "$1" /run/tungral-session-mode
            manager=$(systemctl show -p MainPID --value user@1000.service)
            grep -Fx 'tungral-manager (enforce)' "/proc/$manager/attr/current"
            # Exercise the session bus after each restart, including kernels
            # that mediate D-Bus messages through AppArmor.
            managed_user /usr/bin/cat /proc/self/attr/current | grep -Fx 'tungral-manager (enforce)'
            managed_user /usr/bin/bwrap --ro-bind / / /usr/bin/true
            managed_user /usr/local/bin/tungral sandbox check | grep -F '"result":"ok"'
            managed_user /usr/local/bin/tungral sandbox run --profile balanced -- /usr/bin/true
            # Expand both paths inside the managed session.
            # shellcheck disable=SC2016
            managed_user /usr/bin/bash -ec '
                cd "$HOME"
                mkdir source
                echo visible >source/item
                [[ $XDG_RUNTIME_DIR == /run/user/1000 ]]
                for path in "$HOME/mounted" "$XDG_RUNTIME_DIR/mounted"; do
                    mkdir "$path"
                    bindfs --no-allow-other source "$path"
                    grep -F " $path " /proc/self/mountinfo | grep -E " - fuse([.][^ ]+)? "
                    grep -Fx visible "$path/item"
                    fusermount3 -u "$path"
                    rmdir "$path"
                done
                rm source/item
                rmdir source
            '
        }
        check_audio() {
            local unit pid
            grep -Fx 'tungral-pipewire (enforce)' /sys/kernel/security/apparmor/profiles
            as_user systemctl --user restart pipewire pipewire-pulse
            sleep 3
            for unit in pipewire pipewire-pulse; do
                as_user systemctl --user is-active "$unit"
                pid=$(as_user systemctl --user show -p MainPID --value "$unit")
                grep -Fx "tungral-manager//&tungral-pipewire ($1)" "/proc/$pid/attr/current"
                grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
            done
        }
        if tungral session-armor enforce --commit; then fail 'skipped complain trial'; fi
        tungral session-armor complain --commit
        systemctl start user@1000.service
        check_audio mixed
        cp /usr/bin/true /tmp/armor-probe
        as_user tungral session-armor desktop -- /tmp/armor-probe
        tungral session-armor enforce --commit
        as_user tungral session-armor desktop -- /usr/bin/cat /proc/self/attr/current | grep -Fx 'tungral-desktop (enforce)'
        if as_user tungral session-armor desktop -- /tmp/armor-probe; then fail 'unrestricted temporary execution'; fi
        check_session general
        check_audio enforce

        # Grant only id in this disposable guest. Use a throwaway account for passwd.
        account=$(id -nu 1000)
        [[ $account =~ ^[a-z][a-z0-9_]*$ ]] || fail 'unexpected login'
        echo "$account ALL=(root) NOPASSWD: /usr/bin/id -u" > /etc/sudoers.d/tungral-test
        chmod 440 /etc/sudoers.d/tungral-test
        managed_user /usr/bin/sudo -n /usr/bin/id -u | grep -Fx 0
        rm /etc/sudoers.d/tungral-test
        cat >/etc/polkit-1/rules.d/00-tungral-test.rules <<RULE
polkit.addRule(function(action, subject) {
    if (subject.user === "$account" && action.id === "org.freedesktop.policykit.exec" &&
        action.lookup("program") === "/usr/bin/id") return polkit.Result.YES;
});
RULE
        systemctl restart polkit.service
        managed_user /usr/bin/pkexec --disable-internal-agent /usr/bin/id -u | grep -Fx 0
        rm /etc/polkit-1/rules.d/00-tungral-test.rules
        # Expand the checks inside the target shell.
        # shellcheck disable=SC2016
        aa-exec -i -p tungral-manager -- /usr/bin/su -c \
            'test "$(id -u)" = 0 && ! grep -q tungral-manager /proc/self/attr/current' root
        useradd --no-create-home tg-password-test
        aa-exec -i -p tungral-manager -- /usr/bin/passwd -e tg-password-test
        grep -Eq '^tg-password-test:[^:]*:0:' /etc/shadow
        userdel tg-password-test
        page='data:text/html,<p>rendered</p>'
        managed_user /usr/bin/timeout 300 /usr/bin/firefox-esr --headless --screenshot "/home/$account/shot.png" "$page"
        [[ $(head -c 4 "/home/$account/shot.png" | od -An -c | tr -d ' ') == 211PNG ]]
        managed_user /usr/bin/timeout 300 /usr/bin/chromium --headless --disable-gpu --dump-dom "$page" |
            grep -F '<p>rendered</p>'
        # Simulate a profile cleanup that leaves the runtime unit behind.
        printf 'profile tungral-manager {\n}\n' >/run/removed-profile
        apparmor_parser -T -R /run/removed-profile
        tungral doctor >/run/diagnostics || [[ $? == 3 ]]
        grep -F '231/APPARMOR' /run/diagnostics
        tungral session-armor rollback --commit
        [[ ! -e /run/systemd/system/user@.service.d/65-tungral-armor.conf ]]
        if grep -q '^tungral-desktop (' /sys/kernel/security/apparmor/profiles; then fail 'profile still loaded'; fi
        # The file allowlist of the strictest profile must still let both sandboxes start.
        [[ ! -e /etc/tungral/active ]] || fail 'unexpected preset'
        echo tinfoil-max >/etc/tungral/active
        systemctl stop user@1000.service
        # A stop job can complete even if the manager timed out and was killed.
        systemctl show -p Result --value user@1000.service | grep -Fx success
        tungral session-armor complain --commit
        tungral session-armor enforce --commit
        systemctl start user@1000.service
        check_session strict
        tungral session-armor rollback --commit
        rm /etc/tungral/active
        echo SESSION_ARMOR_OK ;;
    wrappers)
        menu=/usr/local/share/applications
        tungral wrappers install
        [[ ! -e $menu/tungral-ollama.desktop ]] || fail 'preview installed a shortcut'
        tungral wrappers install --commit
        for gui in firefox firefox-esr chromium thunderbird; do
            [[ ! -e $menu/tungral-$gui.desktop ]] || fail 'GUI shortcut installed'
        done
        grep -Fx 'Exec=/usr/local/bin/tungral-wrap-agent ollama' "$menu/tungral-ollama.desktop"
        sed 's/ollama/firefox/g;s/wrap-agent/wrap-browser/g' "$menu/tungral-ollama.desktop" > "$menu/tungral-firefox.desktop"
        if tungral wrappers install --commit; then fail 'ignored legacy shortcut'; fi
        tungral wrappers remove --commit
        [[ ! -e $menu/tungral-firefox.desktop ]] || fail 'legacy shortcut remains'
        tungral wrappers install --commit
        echo 'Hidden=true' >> "$menu/tungral-ollama.desktop"
        if tungral wrappers install --commit; then fail 'overwrote a changed entry'; fi
        tungral wrappers remove --commit
        grep -Fx 'Hidden=true' "$menu/tungral-ollama.desktop"
        [[ ! -e $menu/tungral-codex.desktop ]] || fail 'entry was not removed'
        if tungral-wrap-mail /bin/true; then fail 'arbitrary program accepted'; fi
        echo WRAPPERS_OK ;;
    execution)
        report=/run/tungral-lsm/status.json
        systemctl restart tungral-lsm.service
        mkdir -p /home/test-exec/{Downloads,.config/autostart,.local/bin}
        # Deliberately use a UID other than the guest login account.
        outside=(setpriv --reuid=1036 --regid=1036 --clear-groups)
        printf -v part '%0200d' 0
        deep=/tmp/$part/$part
        mkdir -p "$deep"
        for dir in /home/test-exec/{Downloads,.config/autostart,.local/bin} /tmp "$deep"; do
            cp /usr/bin/true "$dir/probe"
            "${outside[@]}" "$dir/probe"
        done
        sleep 6
        for key in exec_tmp exec_downloads exec_startup exec_unresolved; do
            grep -Eq "\"$key\":[1-9]" "$report" || fail "missing $key"
        done
        grep -q '"exec_denied":0' "$report"
        tungral exec-policy --commit
        if "${outside[@]}" "$deep/probe"; then fail 'unresolved executable allowed'; fi
        if "${outside[@]}" /home/test-exec/Downloads/probe; then fail 'execution succeeded'; fi
        "${outside[@]}" /usr/bin/true
        /home/test-exec/Downloads/probe
        sleep 6
        grep -Eq '"exec_denied":[1-9]' "$report"
        grep -Eq '"exec_unresolved":[1-9]' "$report"
        tungral exec-policy --rollback
        "${outside[@]}" /home/test-exec/Downloads/probe
        echo EXECUTION_OK ;;
    temporary)
        before=$(tungral mount-policy --status)
        tungral mount-policy --commit
        for d in /tmp /var/tmp /dev/shm; do
            cp /usr/bin/true "$d/exec-test"
            if "$d/exec-test"; then fail "unexpected execution on $d"; fi
            rm "$d/exec-test"
        done
        tungral mount-policy --status | grep -q '"state":"active"'
        scratch=(systemd-run --wait --pipe --collect -p "TemporaryFileSystem=/var/tmp:rw,nosuid,nodev,mode=1777" -E TMPDIR=/var/tmp)
        "${scratch[@]}" /bin/sh -ec 'cp /usr/bin/true /var/tmp/probe && /var/tmp/probe'
        if [[ ${2:-} == maintenance ]]; then
            "${scratch[@]}" /usr/bin/apt-get --no-download -y upgrade
            "${scratch[@]}" /usr/sbin/update-initramfs -u -k "$(uname -r)"
            if command -v dkms; then
                "${scratch[@]}" /usr/sbin/dkms autoinstall -k "$(uname -r)"
            else
                echo 'SKIP DKMS is absent from the guest'
            fi
        fi
        tungral mount-policy --status | grep -q '"state":"active"'
        if [[ $before != *'"state":"active"'* ]]; then
            tungral mount-policy --rollback
            [[ $(tungral mount-policy --status) == "$before" ]] || fail 'mount flags changed'
        fi
        SUDO_UID=1000 tungral autostart baseline --commit
        SUDO_UID=1000 tungral autostart verify
        user_home=$(awk -F: '$3==1000{print $6}' /etc/passwd)
        echo '# change' >> "$user_home/.bashrc"
        if SUDO_UID=1000 tungral autostart verify; then fail 'missed startup change'; fi
        SUDO_UID=1000 tungral autostart rollback --commit
        echo TEMPORARY_OK ;;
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
        tungral doctor > /run/diagnostics || [[ $? == 3 ]]
        grep 'HIGH: read-only dm-verity root not confirmed' /run/diagnostics
        echo AUDIT_OK ;;
    session)
        files=(/etc/systemd/system/user@.service.d/60-tungral.conf /etc/security/limits.d/60-tungral.conf /etc/sysctl.d/50-coredump.conf)
        pattern=$(< /proc/sys/kernel/core_pattern)
        session_state() {
            # A report that is not confirmed exits nonzero. The text decides here.
            tungral session-harden --status > /run/session-status || true
            grep -q "^  \"state\": \"$1\"" /run/session-status ||
                fail "session status is not $1: $(< /run/session-status)"
        }
        user=$(id -nu 1000) || fail 'a local account with UID 1000 is required'
        ! systemctl is-active --quiet user@1000.service || fail 'the user manager of UID 1000 must not run yet'
        session_state off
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
        session_state active
        # No crash writes a core, also from a system service without a limit.
        out=$(systemd-run --wait --expand-environment=no -p LimitCORE=infinity -p WorkingDirectory=/var/tmp \
            sh -c 'kill -SEGV $$' 2>&1) || true
        grep -q 'code=killed' <<< "$out" || fail "a crash without a core limit ended as: $out"
        echo core > /proc/sys/kernel/core_pattern
        rc=0
        tungral session-harden --status > /run/session-status || rc=$?
        [[ $rc != 0 ]] || fail 'status exits zero with a changed core_pattern'
        grep -q '"state": "degraded"' /run/session-status || fail 'a changed core_pattern is not reported'
        tungral session-harden --commit
        session_state active
        tungral session-harden --rollback
        session_state off
        [[ $(< /proc/sys/kernel/core_pattern) == "$pattern" ]] || fail 'core_pattern was not restored'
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
    home)
        # The check that stops a boot without its volatile home.
        check=tungral-volatile-home.service
        case ${2:-} in
            writer)
                # A user service that would write to the home on disk as soon as the account may run anything.
                install -d -o 1000 -g 1000 /home/alice/.config{,/systemd{,/user{,/default.target.wants}}}
                printf '[Service]\nType=oneshot\nExecStart=/usr/bin/touch /home/alice/written\n' \
                    > /home/alice/.config/systemd/user/writer.service
                ln -sfn ../writer.service /home/alice/.config/systemd/user/default.target.wants/writer.service
                loginctl enable-linger alice
                wait_for test -e /home/alice/written ;;
            stopped)
                # At the emergency console: nothing that serves a user has run.
                for unit in sysinit.target basic.target systemd-user-sessions.service systemd-logind.service \
                    user@1000.service user-1000.slice tgagent.service; do
                    if systemctl is-active --quiet "$unit"; then fail "$unit is active"; fi
                done
                systemctl is-failed --quiet "$check" || fail "$check is not failed"
                [[ ! -e /home/alice/written && ! -e /home/kept/written ]] || fail 'the home on disk was written'
                rc=0
                status=$(tungral amnesia status 2>/dev/null) || rc=$?
                [[ $rc != 0 && $status == *'"state":"degraded"'* ]] || fail "status $rc: $status"
                echo HOME_STOPPED_OK ;;
            open)
                # After the repair the home on disk is used again, which also shows that the writer works.
                read_status
                [[ $status == *'"configured":false'* ]] || fail 'a policy is still configured'
                wait_for test -e /home/alice/written
                [[ $(< /home/alice/original.txt) == 'original home content' ]] || fail 'the home lost its content'
                systemctl is-active --quiet systemd-user-sessions.service || fail 'logins are not open'
                echo HOME_OPEN_OK ;;
            upgrade)
                # The check arrives in a running system whose request is from an earlier boot. It must not end it.
                printf '# Managed by Tungral amnesia\nalice 1000 1000\nboot 99999999-2222-4333-8444-555555555555\n' \
                    > /etc/tungral/amnesia.conf
                systemctl start "$check" || fail "$check failed in a running system"
                log=$(journalctl -b -u "$check" -o cat)
                [[ $log == *'The system is already up'* ]] || fail "the check does not say why it goes on: $log"
                systemctl is-active --quiet sysinit.target || fail 'the running system was stopped'
                if systemctl is-active --quiet emergency.target; then fail 'emergency mode in a running system'; fi
                tungral amnesia off
                systemctl stop "$check" ;;
            *) fail 'expected home writer, stopped, open or upgrade' ;;
        esac ;;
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
        # Without an argument nothing goes down. A named fault runs a real --full-wipe with that fault,
        # and "after" checks the boot that follows it.
        marker_file=/var/lib/tungral-test/panic-fault
        if [[ ${2:-} == after ]]; then
            read -r before fault < "$marker_file" || fail 'no full wipe with a fault was recorded'
            [[ $before != "$(< /proc/sys/kernel/random/boot_id)" ]] || fail 'the machine did not go down'
            previous_scrub completed
            echo "PANIC_FAULT_AFTER_OK $fault"
            exit 0
        fi
        if [[ -n ${2:-} ]]; then
            grep -qw 'tungral.test_reboot=1' /proc/cmdline || fail 'tungral.test_reboot=1 is not set'
            [[ $2 =~ ^(ack|quote-fails|quote-hangs|systemctl)$ ]] || fail 'expected ack, quote-fails, quote-hangs or systemctl'
            work=/var/lib/tungral-test/stubs
            rm -rf "$work"
            install -d -m 755 "$work" "$work/real"
            stub() { printf '#!/bin/sh\n%s\n' "$2" > "$work/$1"; chmod 755 "$work/$1"; }
            run=(env PATH="$work:$PATH" tungral panic --full-wipe)
            expected=0
            case $2 in
                ack)
                    test_login sleep 600
                    wait_for logged_in
                    waiting_prompt
                    kill -STOP "$prompt" ;;
                quote-*)
                    # A stand-in device node and an unsigned baseline bring the quote up to
                    # tpm2_quote. Both tools that would check it are replaced.
                    [[ -c /dev/tpmrm0 ]] || mknod -m 600 /dev/tpmrm0 c 1 3
                    trust=/etc/tungral/trust
                    [[ ! -e $trust ]] || fail "$trust exists, use a guest without a baseline"
                    install -d -m 755 "$trust"
                    echo key > "$trust/ak.pem"
                    head -c 192 /dev/zero > "$trust/pcr.bin"
                    (cd "$trust" && sha256sum ak.pem pcr.bin > manifest && : > manifest.sig && : > trusted.gpg)
                    stub gpgv 'exit 0'
                    if [[ $2 == quote-fails ]]; then stub tpm2_quote 'exit 1'; else stub tpm2_quote 'exec sleep 100'; fi ;;
                systemctl)
                    # Every call about the shutdown target hangs. The others reach the manager.
                    install -m 755 /usr/bin/systemctl "$work/real/systemctl"
                    stub systemctl "case \"\$*\" in *poweroff.target*) exec sleep 100 ;; *) exec $work/real/systemctl \"\$@\" ;; esac"
                    # shellcheck disable=SC2016
                    run=(unshare --mount --propagation private sh -c
                        'mount --bind "$1" /usr/bin/systemctl && exec tungral panic --full-wipe' sh "$work/systemctl")
                    expected=1 ;;
            esac
            # The shutdown ends this script's unit. It waits until the checks are done.
            trap '' HUP TERM PIPE
            begin=$SECONDS
            rc=0
            report=$("${run[@]}") || rc=$?
            took=$((SECONDS - begin))
            # The stand-in baseline is removed at once: it would stay on disk for later boots.
            [[ $2 != quote-* ]] || rm -rf -- /etc/tungral/trust
            echo "$report"
            [[ $rc == "$expected" ]] || fail "exit status $rc instead of $expected"
            ((took <= 90)) || fail "the request took ${took}s"
            [[ $report == *'"scrub_armed":true'* ]] || fail 'the scrub was not armed'
            [[ $report == *'"action":"poweroff"'* ]] || fail 'the default is not to power off'
            case $2 in
                ack)
                    [[ $report == *'"confirmed":[]'* && $report == *"\"ended\":[$prompt]"* && $report == *'"unconfirmed":[]'* ]] ||
                        fail 'the silent prompt was not ended and named'
                    [[ ! -e /proc/$prompt ]] || fail 'the silent prompt still runs' ;;
                quote-fails)
                    [[ $report == *'"tpm_quote":{"error":"tpm2_quote (exit status: 1)","state":"failed"}'* ]] ||
                        fail 'the failed quote is not reported' ;;
                quote-hangs)
                    [[ $report == *'"tpm_quote":{"error":"No TPM quote within the time limit","state":"failed"}'* ]] ||
                        fail 'the hanging quote is not reported' ;;
            esac
            if [[ $2 == systemctl ]]; then
                [[ $report == *'"shutdown_queued":null'* && $report == *'"shutdown_requested":false'* &&
                    $report == *'"shutdown_signalled":true'* ]] || fail 'the unconfirmed shutdown is not reported as signalled'
            else
                [[ $report == *'"shutdown_queued":true'* && $report == *'"shutdown_signalled":null'* ]] ||
                    fail 'the shutdown is not queued'
            fi
            echo "$(< /proc/sys/kernel/random/boot_id) $2" > "$marker_file"
            sync
            echo "PANIC_FAULT_OK $2 ${took}s"
            exit 0
        fi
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
        # A prompt that never acknowledges is named, and the request still ends.
        waiting_prompt
        kill -STOP "$prompt"
        begin=$SECONDS
        rc=0
        report=$(as_user timeout 30 tungral panic --wipe) || rc=$?
        echo "$report"
        [[ $rc == 1 && $report == *'"lock_accepted":true'* && $report == *"\"unconfirmed\":[$prompt]"* &&
            $report == *'"confirmed":[]'* ]] || fail 'a silent prompt must be unconfirmed'
        ((SECONDS - begin < 20)) || fail 'a silent prompt held the request back'
        end_prompt
        # Ten requests at once from the logged in user.
        waiting_prompt
        results=$(mktemp -d)
        chmod 777 "$results"
        begin=$SECONDS
        for i in $(seq 10); do
            { rc=0; as_user timeout 30 tungral panic --wipe > "$results/$i" 2>/dev/null || rc=$?; echo "$rc" > "$results/$i.rc"; } &
        done
        wait
        ((SECONDS - begin < 30)) || fail "ten requests took $((SECONDS - begin))s"
        for i in $(seq 10); do
            report=$(< "$results/$i")
            echo "$(< "$results/$i.rc") $report"
            [[ $report == *'"lock_accepted":true'* ]] || fail "request $i of ten did not have the lock accepted"
            # A run that reaches the prompt while it exits from another run's request gets no answer.
            [[ $(< "$results/$i.rc") == 0 && $report == *'"ok":true'* ||
                $(< "$results/$i.rc") == 1 && $report == *"\"unconfirmed\":[$prompt]"* ]] ||
                fail "request $i of ten failed for another reason than the ending prompt"
        done
        grep -l "\"confirmed\":\[$prompt\]" "$results"/* || fail 'no request had the prompt confirmed'
        rm -rf "$results"
        end_prompt
        no_shutdown
        systemctl stop tungral-test-login.service
        echo PANIC_OK ;;
    shutdown)
        # Shut down only a dedicated test guest after the marker has been written. An ordinary user
        # holds a shutdown block lock and runs no screen locker. Without an argument the command
        # gets no option and has to power off.
        case ${2:-default} in
            default) option=() ;;
            poweroff) option=(--power-off) ;;
            reboot) option=(--reboot) ;;
            *) fail 'expected shutdown [default|poweroff|reboot]' ;;
        esac
        boot_pass
        [[ $pass == 1 ]] || fail 'shutdown needs tungral.pass=1'
        grep -qw 'tungral.test_reboot=1' /proc/cmdline || fail 'tungral.test_reboot=1 is not set'
        grep -qxF "$(< /proc/sys/kernel/random/boot_id)" "/tmp/$marker" || fail 'run mounts in this boot first'
        test_login systemd-inhibit --what=shutdown --mode=block --who=tungral-test --why=test sleep 600
        wait_for inhibited
        tungral panic --full-wipe "${option[@]}" ;;
    scrub)
        # Every outcome of the shutdown scrub, produced by stopping the unit, and its time limit.
        # The unit is started again, so "scrub after" in the next boot expects a completed one.
        if [[ ${2:-} == after ]]; then
            previous_scrub completed
            echo SCRUB_AFTER_OK
            exit 0
        fi
        unit=tungral-memory-wipe.service record=/var/lib/tungral/scrub.record
        dropin=/run/systemd/system/$unit.d work=$(mktemp -d /run/scrub-test.XXXXXX)
        program=/usr/bin/sdmem
        [[ ! -e $program ]] || cp -a "$program" "$work/sdmem"
        restore_scrub() {
            rm -rf "$dropin"
            rm -f "$program"
            [[ ! -e $work/sdmem ]] || cp -a "$work/sdmem" "$program"
            rm -rf "$work"
            systemctl daemon-reload
            systemctl reset-failed "$unit" 2>/dev/null || true
            systemctl start "$unit"
        }
        trap restore_scrub EXIT
        expect() {
            systemctl reset-failed "$unit" 2>/dev/null || true
            systemctl start "$unit"
            rm -f "$record"
            local begin=$SECONDS
            systemctl stop "$unit" || true
            ((SECONDS - begin < 90)) || fail "the scrub took $((SECONDS - begin))s"
            grep -qx "state=$1" "$record" || fail "record is not $1: $(cat "$record")"
            grep -qx "tool=$2" "$record" || fail "record does not name $2: $(cat "$record")"
            echo "SCRUB $1 $2"
        }
        stub() { printf '#!/bin/sh\n%s\n' "$1" > "$program"; chmod 755 "$program"; }
        drop_in() {
            mkdir -p "$dropin"
            printf '[Service]\n%s\n' "$1" > "$dropin/test.conf"
            systemctl daemon-reload
        }
        rm -f "$program"
        expect completed built-in
        stub 'exit 0'
        expect completed sdmem
        stub 'exit 1'
        expect failed sdmem
        stub 'exec sleep 200'
        expect interrupted sdmem
        drop_in 'TimeoutStopSec=5'
        expect interrupted sdmem
        echo 'MemFree: 20000 kB' > "$work/meminfo"
        drop_in "BindReadOnlyPaths=$work/meminfo:/proc/meminfo"
        expect skipped none
        # A record that cannot be written leaves none, and the scrub still runs.
        stub 'exit 0'
        drop_in 'ReadWritePaths='
        systemctl reset-failed "$unit" 2>/dev/null || true
        systemctl start "$unit"
        rm -f "$record"
        systemctl stop "$unit"
        [[ ! -e $record && $(systemctl show -p Result --value "$unit") == success ]] ||
            fail 'a read-only record directory must leave no record and no failure'
        echo 'SCRUB no record'
        echo SCRUB_OK ;;
    gvisor)
        tungral sandbox runtimes
        tungral sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/guest-probe
        tungral-isolated /usr/bin/echo AUTO_OK ;;
    browsers)
        # Each installed browser through its wrapper, as the test user with access to /dev/kvm.
        page='data:text/html,<p id=m>static</p><script>m.textContent="script-ran"</script>'
        found=
        if [[ -x /usr/lib/chromium/chromium ]]; then
            found=1
            dom=$(as_user timeout 300 tungral-wrap-browser chromium --headless --disable-dev-shm-usage --disable-gpu --dump-dom "$page")
            [[ $dom == *'<p id="m">script-ran</p>'* ]] || fail "Chromium did not run the page: $dom"
            echo 'BROWSER chromium'
        fi
        if [[ -x /usr/bin/firefox-esr ]]; then
            found=1
            kind=$(as_user timeout 300 tungral-wrap-browser firefox-esr --headless --screenshot /dev/stdout "$page" |
                head -c 4 | od -An -c | tr -d ' ')
            [[ $kind == 211PNG ]] || fail 'Firefox wrote no picture'
            echo 'BROWSER firefox-esr'
        fi
        [[ -n $found ]] || exit 77
        echo BROWSERS_OK ;;
    gvisor-kvm)
        # KVM platform under the enforcing LSM, as the UID 1000 account. Needs /dev/kvm in the guest,
        # for example from an emulated CPU with SVM, and that account in the kvm group.
        grep -q '"mode":"enforce"' /run/tungral-lsm/status.json || fail 'the LSM is not enforcing'
        [[ -c /dev/kvm ]] || fail '/dev/kvm is missing'
        report=$(as_user tungral sandbox check --profile developer) || fail "check: $report"
        [[ $report == *'"platform":"kvm"'* && $report == *'"result":"ok"'* ]] || fail "check: $report"
        rc=0
        out=$(as_user tungral sandbox run --profile developer --vm gvisor -- /usr/bin/sh -c 'uname -r; exit 128' 2>&1) || rc=$?
        [[ $rc == 128 && $out == *gvisor* && $out == *'ran in the sandbox and ended with status 128'* ]] ||
            fail "run under KVM: $rc $out"
        echo GVISOR_KVM_OK ;;
    gvisor-refused)
        # As the UID 1000 account, with the enforcing LSM and no /dev/kvm in the guest.
        grep -q '"mode":"enforce"' /run/tungral-lsm/status.json || fail 'the LSM is not enforcing'
        [[ ! -e /dev/kvm ]] || fail '/dev/kvm exists'
        left=/run/tungral-test-left
        nothing_left() {
            as_user systemctl --user list-units --all --no-legend --plain 'tungral-sandbox-*' > "$left"
            [[ ! -d /run/user/1000/tungral-sandbox ]] || find /run/user/1000/tungral-sandbox -mindepth 1 >> "$left"
            pgrep -u 1000 -af 'runsc|gvisor|tungral-sandbox' >> "$left" || true
            [[ ! -s $left ]]
        }
        # Expects a refused check with the given result and cause, and a refused run that says why.
        refused() {
            local result=$1 cause=$2 reason=$3 rc=0 report out
            report=$(as_user tungral sandbox check) || rc=$?
            echo "$report"
            [[ $rc != 0 && $report == *"\"result\":\"$result\""* && $report == *"\"cause\":\"$cause\""* ]] ||
                fail "check: $rc"
            rc=0
            out=$(as_user tungral sandbox run --vm gvisor -- /usr/bin/echo started 2> /run/tungral-test-run) || rc=$?
            cat /run/tungral-test-run
            [[ $rc != 0 && -z $out ]] || fail "the run was not refused: $rc $out"
            grep -qF "$reason" /run/tungral-test-run || fail "the refusal does not say: $reason"
            wait_for nothing_left
        }
        refused failed attach_denied 'the program did not run'
        hidden=()
        trap 'for file in "${hidden[@]}"; do mv "$file.away" "$file"; done' EXIT
        for file in /usr/local/bin/runsc /usr/bin/runsc; do
            if [[ -e $file ]]; then
                mv "$file" "$file.away"
                hidden+=("$file")
            fi
        done
        [[ ${#hidden[@]} != 0 ]] || fail 'runsc is not installed'
        refused not_tested runsc_missing 'Native fallback is disabled'
        echo GVISOR_REFUSED_OK ;;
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
    rollback)
        # "rollback SOURCE", with CARGO_TARGET_DIR and BPF_BUILD naming a build of SOURCE. The kernel
        # refuses the load of the last profile of an upgrade. Nothing that was in place may change.
        source=${2:?source tree}
        work=$(mktemp -d)
        cp -a "$source" "$work/src"
        mkdir "$work/bin"
        # The real parser, without the capability to load policy for one profile.
        cat > "$work/bin/apparmor_parser" <<'WRAPPER'
#!/bin/sh
for word; do
    case $1$word in
        -r*/tungral.weston)
            # Once, so that loading the earlier profile again succeeds.
            if mkdir "$0.failed" 2>/dev/null; then
                exec setpriv --bounding-set=-mac_admin --inh-caps=-mac_admin /usr/sbin/apparmor_parser "$@"
            fi ;;
    esac
done
exec /usr/sbin/apparmor_parser "$@"
WRAPPER
        chmod 755 "$work/bin/apparmor_parser"
        loaded() {
            local dir
            for dir in /sys/kernel/security/apparmor/policy/profiles/*; do
                echo "$(< "$dir/name") $(< "$dir/mode") $(cat "$dir"/sha*)"
            done | LC_ALL=C sort
        }
        files() {
            # Units, programs and reference copies are not part of the profile step.
            grep -F ' /etc/apparmor.d/' /usr/local/share/tungral/install.manifest
            find /etc/apparmor.d \( -name 'tungral.*' -o -path '*/disable/*' \) -printf '%p %l\n' \
                -type f -exec sha256sum {} \; | LC_ALL=C sort
        }
        "$work/src/scripts/install.sh"
        systemctl restart tungrald.service
        daemon=$(systemctl show -p MainPID --value tungrald.service)
        confined() {
            [[ $(tr -d '\0' < "/proc/$daemon/attr/current") == 'tungrald (enforce)' ]] || fail 'the daemon lost its profile'
        }
        confined
        loaded > "$work/labels"
        files > "$work/files"
        for file in "$work"/src/configs/apparmor/tungral-profiles/*; do sed -i '$i\    /etc/hostname r,' "$file"; done
        if PATH="$work/bin:$PATH" "$work/src/scripts/install.sh" 2> "$work/error"; then fail 'the late failure went unnoticed'; fi
        cat "$work/error"
        grep -F 'failed while loading tungral.weston' "$work/error"
        grep -F 'in place again' "$work/error"
        diff "$work/labels" <(loaded) || fail 'the loaded profiles differ'
        diff "$work/files" <(files) || fail 'the files differ'
        confined
        systemctl is-enabled tungral-lsm.service
        # A complete upgrade, then the way back.
        "$work/src/scripts/install.sh"
        if diff -q "$work/labels" <(loaded) >/dev/null; then fail 'the upgrade loaded nothing new'; fi
        confined
        /usr/local/libexec/tungral/profile-set.sh restore
        diff "$work/labels" <(loaded) || fail 'the way back left other profiles loaded'
        diff "$work/files" <(files) || fail 'the way back left other files'
        confined
        rm -rf -- "$work"
        echo ROLLBACK_OK ;;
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
            tungral doctor > /run/diagnostics || [[ $? == 3 ]]
            grep -q 'HIGH: bpf is not in the active LSM list' /run/diagnostics
            tungral audit --cis --stig --markdown > /run/audit-lsm
            grep -q 'TG-LSM-01 .* fail ' /run/audit-lsm
        elif [[ $mode == failing ]]; then
            # Boot this case after damaging the object, with a copy of it in /var/lib/tungral-test.
            # The boot goes on without enforcement, and the loader is retried until the fault is gone.
            systemctl is-active --quiet sysinit.target || fail 'sysinit.target was not reached'
            # An attempt and the command after it take a moment, the wait for the next attempt is longer.
            waiting() { [[ $(systemctl show -p SubState --value "$unit") == auto-restart* ]]; }
            wait_for waiting
            [[ $(/usr/local/libexec/tungral/tungral-monitor --verify) == absent ]] || fail 'a set is pinned'
            tungral doctor > /run/diagnostics || [[ $? == 3 ]]
            grep -F 'HIGH: the LSM loader keeps failing' /run/diagnostics
            grep -F 'HIGH: no BPF LSM link is pinned' /run/diagnostics
            install -m644 /var/lib/tungral-test/lsm.o /usr/local/libexec/tungral/tungral_lsm.bpf.o
            wait_for systemctl is-active --quiet "$unit"
            [[ $(/usr/local/libexec/tungral/tungral-monitor --verify) == enforce ]] || fail 'not enforced'
        elif [[ $mode == missing || $mode == looping ]]; then
            # No bpf in the lsm= list, or a damaged object. The boot and user sessions go on.
            systemctl is-active --quiet sysinit.target || fail 'sysinit.target was not reached'
            [[ ! -e /run/nologin ]] || fail 'logins are refused'
            as_user systemctl --user list-units --no-legend > /dev/null || fail 'no user session'
            reason='the LSM loader keeps failing'
            if [[ $mode == missing ]]; then reason='bpf is not in the active LSM list'; fi
            degraded() {
                tungral "$@" > /run/report || [[ $? == 3 ]]
                cat /run/report
                grep -F '"lsm_state": "degraded"' /run/report
                grep -F "$reason" /run/report
            }
            degraded status --json
            degraded doctor
            # An ordinary user cannot read the pins and is told the same.
            as_user tungral status > /run/report || [[ $? == 3 ]]
            cat /run/report
            grep -E '^lsm_state +degraded$' /run/report
            grep -F "$reason" /run/report
            systemctl start tungrald.service
            wait_for busctl status io.github.kinetixia.Tungral1
            busctl call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 \
                io.github.kinetixia.Tungral1 Status > /run/report
            grep -F 'lsm_state\":\"degraded' /run/report || fail "the daemon does not say degraded: $(< /run/report)"
            # The panel's own call, as the user who runs it.
            as_user aa-exec -p tungral-panel -- /usr/local/bin/tungral status --json > /run/report || [[ $? == 3 ]]
            grep -F '"lsm_state": "degraded"' /run/report
            dmesg > /run/kernel-log
            if grep -E 'apparmor="DENIED".*profile="tungral' /run/kernel-log; then fail 'AppArmor denials above'; fi
        elif [[ $mode == present ]]; then
            [[ ! -e /run/tungral-lsm/failed ]] || fail 'a failure is noted on a boot that enforces'
            for action in 'status --json' doctor; do
                read -ra words <<< "$action"
                tungral "${words[@]}" > /run/report || [[ $? == 3 ]]
                grep -F '"lsm_state": "enforced"' /run/report
                grep -F '"lsm_issues": []' /run/report
            done
            as_user tungral status > /run/report || [[ $? == 3 ]]
            grep -E '^lsm_state +unknown \(root is needed' /run/report
        else
            # Each run needs a fresh loader in the given mode.
            count=0
            if [[ $mode == enforce ]]; then count=1; fi
            # With the sysctl set, the kernel would refuse the unprivileged load without the hook.
            unprivileged_bpf=$(< /proc/sys/kernel/unprivileged_bpf_disabled)
            # A failure must not leave the loop of watch_start behind, which would keep the output open.
            watcher=
            trap 'echo "$unprivileged_bpf" > /proc/sys/kernel/unprivileged_bpf_disabled || true
                [[ -z $watcher ]] || kill "$watcher" || true' EXIT
            echo 0 > /proc/sys/kernel/unprivileged_bpf_disabled
            denials() {
                sed -n 's/.*"denied_bpf_load":\([0-9]*\),"denied_ptrace_attach":\([0-9]*\).*/\1 \2/p' "$report"
            }
            probe_round() {
                local loads attaches
                # The service start must wait for the hooks and their first report.
                grep -Fq "\"mode\":\"$mode\"" "$report"
                # Earlier attempts are in the totals after one more report.
                sleep 6
                read -r loads attaches <<< "$(denials)"
                /usr/bin/probe "$mode"
                setpriv --reuid=1000 --regid=1000 --clear-groups /usr/bin/probe "$mode" > /run/lsm-probe
                cat /run/lsm-probe
                if [[ $mode == monitor ]]; then grep -F 'ptrace=allowed bpf_errno=0' /run/lsm-probe; fi
                sleep 6
                grep -F "\"mode\":\"$mode\",\"denied_bpf_load\":$((loads + count)),\"denied_ptrace_attach\":$((attaches + count))" "$report"
            }
            probe_round
            show() { systemctl show -p "$1" --value "$unit"; }
            replaced() {
                local now
                now=$(show MainPID)
                [[ $now != 0 && $now != "$1" ]] && systemctl is-active --quiet "$unit"
            }
            # UID 1000 keeps trying while the loader is disturbed. The pinned set must decide every
            # attempt the same way.
            watch_start() {
                : > /run/lsm-bad
                : > /run/lsm-tries
                (while sleep 0.2; do
                    setpriv --reuid=1000 --regid=1000 --clear-groups /usr/bin/probe "$mode" >/dev/null 2>&1 ||
                        echo "$EPOCHSECONDS" >> /run/lsm-bad
                    echo >> /run/lsm-tries
                done) &
                watcher=$!
            }
            watch_end() {
                kill "$watcher"
                wait "$watcher" || true
                watcher=
                [[ -s /run/lsm-tries && ! -s /run/lsm-bad ]] || fail "an unprivileged attempt changed during: $1"
                echo "$1: $(wc -l < /run/lsm-tries) attempts, all as expected for $mode"
            }
            report_now() { tungral status --json > /run/status || [[ $? == 3 ]]; }
            diagnose() { tungral doctor > /run/diagnostics || [[ $? == 3 ]]; }

            # A killed loader comes back and applies the same mode.
            watch_start
            first=$(show MainPID)
            systemctl kill --kill-whom=main --signal=KILL "$unit"
            wait_for replaced "$first"
            watch_end kill
            probe_round

            # A hung loader leaves the unit active with an old sample until the watchdog ends it.
            watch_start
            first=$(show MainPID)
            systemctl kill --kill-whom=main --signal=STOP "$unit"
            sleep 17
            report_now
            [[ $(show ActiveState) == active ]] || fail 'the hung loader left the active state early'
            grep -E '"lsm_sample_age_seconds": (1[6-9]|[2-9][0-9]),?$' /run/status
            grep -E '"lsm": null,?$' /run/status
            wait_for replaced "$first"
            journalctl -b -u "$unit" -o cat > /run/lsm-journal
            grep -i 'watchdog timeout' /run/lsm-journal
            watch_end hang
            probe_round

            # A clean stop keeps the pins. A start and a restart replace the set without a gap.
            watch_start
            systemctl stop "$unit"
            [[ $(/usr/local/libexec/tungral/tungral-monitor --verify) == "$mode" ]] || fail 'the pins did not stay'
            diagnose
            grep -F 'HIGH: tungral-lsm.service is not running' /run/diagnostics
            grep -E '"lsm_unit": "inactive"' /run/diagnostics
            grep -E '"lsm_sample_age_seconds": [0-9]+' /run/diagnostics
            systemctl start "$unit"
            systemctl restart "$unit"
            watch_end 'stop, start and restart'
            probe_round

            # Without BTF the loader ends with 78, and the unit is failed and listed as such.
            dropin=/run/systemd/system/$unit.d
            mkdir -p "$dropin"
            printf '[Service]\nInaccessiblePaths=/sys/kernel/btf\n' > "$dropin/test.conf"
            systemctl daemon-reload
            watch_start
            if systemctl restart "$unit"; then fail 'the start without BTF succeeded'; fi
            [[ $(show ActiveState) == failed && $(show ExecMainStatus) == 78 ]] || fail 'no failure without BTF'
            systemctl --failed --no-legend --plain > /run/lsm-failed
            grep -F "$unit" /run/lsm-failed
            journalctl -b -u "$unit" -o cat > /run/lsm-journal
            grep -F 'Cannot load the kernel types' /run/lsm-journal
            diagnose
            grep -F 'HIGH: tungral-lsm.service failed' /run/diagnostics
            watch_end 'missing BTF'
            rm "$dropin/test.conf"
            systemctl daemon-reload
            systemctl restart "$unit"
            probe_round

            # A damaged object is retried at growing intervals, and recovers when the fault is gone.
            object=/usr/local/libexec/tungral/tungral_lsm.bpf.o
            cp "$object" /run/lsm.o
            truncate -s 100 "$object"
            watch_start
            if systemctl restart "$unit"; then fail 'the start with a damaged object succeeded'; fi
            retried() { (( $(show NRestarts) >= 4 )) && [[ $(show SubState) == auto-restart* ]]; }
            wait_for retried
            systemctl show -p SubState -p Result -p NRestarts -p RestartUSecNext "$unit"
            systemctl --failed --no-legend --plain > /run/lsm-failed
            echo "listed by systemctl --failed: $(grep -cF "$unit" /run/lsm-failed || true)"
            systemctl list-units --state=activating --no-legend --plain > /run/lsm-activating
            grep -F "$unit" /run/lsm-activating
            journalctl -b -u "$unit" -o short-monotonic > /run/lsm-journal
            grep -E 'Scheduled restart job|Starting' /run/lsm-journal | tail -n 10
            diagnose
            grep -F 'HIGH: the LSM loader keeps failing' /run/diagnostics
            install -m644 /run/lsm.o "$object"
            wait_for systemctl is-active --quiet "$unit"
            watch_end 'damaged object'
            probe_round
        fi
        echo "LSM_OK $mode" ;;
    *)
        echo 'Expected audit, session, mounts, home writer|stopped|open|upgrade, restored, panic, scrub, shutdown, gvisor, gvisor-kvm, gvisor-refused,' >&2
        echo 'profiles, rollback SOURCE or lsm monitor|enforce|inactive|failing|missing|looping|present' >&2
        exit 2 ;;
esac
