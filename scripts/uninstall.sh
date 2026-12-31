#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Remove what install.sh wrote, as its manifest lists it.
set -euo pipefail
export LC_ALL=C
# shellcheck source-path=SCRIPTDIR source=record.sh
. "$(dirname "$0")/record.sh"
purge=no
case ${1:-} in
    --purge) purge=yes; shift ;;
esac
if (( $# )); then
    echo 'Usage: uninstall.sh [--purge]' >&2
    exit 2
fi
dest=${DESTDIR:-}
if [[ -n $dest && $(realpath -m "$dest") == / ]]; then dest=; fi
[[ -z $dest || $dest = /* ]] || { echo 'DESTDIR must be absolute' >&2; exit 2; }
dest=${dest%/}
[[ -n $dest || $EUID == 0 ]] || { echo 'Run as root' >&2; exit 1; }
if grep -q ' - tmpfs tungral-volatile ' /proc/self/mountinfo; then
    echo 'Volatile storage is active in this boot. Run "tungral amnesia off", save your work,' >&2
    echo 'reboot and run this script again. Nothing was changed.' >&2
    exit 1
fi
manifest=$dest/usr/local/share/tungral/install.manifest
if [[ ! -f $manifest ]]; then
    echo "No installation manifest at $manifest. Run the current install.sh once, then uninstall." >&2
    exit 1
fi
failed=no
kept=()
attempt() {
    "$@" || { echo "Failed: $*" >&2; failed=yes; }
}

# A step that leaves something enforcing ends the run before any file is removed, so that the
# tools to switch it off stay.
require() {
    "$@" && return
    echo "Failed: $*" >&2
    echo 'No file was removed. Correct the cause and run this script again, or run install.sh to restore.' >&2
    exit 1
}

# Every change that was made after installation is undone here, while its tools still exist.
undo_managed() {
    local cli=/usr/local/bin/tungral uid
    if [[ -e /run/tungral-mounts.json ]]; then
        require "$cli" mount-policy --rollback
    fi
    if [[ -x /usr/sbin/nft ]] && /usr/sbin/nft list table inet tungral_egress &>/dev/null; then
        require "$cli" egress rollback --commit
    fi
    # Offline accounts need the loaded and saved firewall policy, so they come first.
    if [[ -e /etc/tungral/offline ]]; then
        while read -r uid _; do
            [[ $uid == \#* || -z $uid ]] || require "$cli" firewall --online "$uid" </dev/null
        done < /etc/tungral/offline
    fi
    if [[ -e /run/systemd/system/user@.service.d/65-tungral-armor.conf ]]; then
        require "$cli" session-armor rollback --commit
    fi
    if compgen -G '/usr/local/share/applications/tungral-*.desktop' >/dev/null; then
        attempt "$cli" wrappers remove --commit
    fi
    # A refused file is plain configuration that stays and is named. Removal goes on.
    if [[ -e /etc/default/grub.d/60-tungral.cfg ]]; then attempt "$cli" kernel-args --rollback; fi
    if [[ -e /etc/systemd/system/user@.service.d/60-tungral.conf || -e /etc/security/limits.d/60-tungral.conf ]] ||
        grep -qs '^# Managed by Tungral session-harden$' /etc/sysctl.d/50-coredump.conf; then
        attempt "$cli" session-harden --rollback
    fi
    if [[ -e /etc/modprobe.d/60-tungral.conf ]]; then attempt "$cli" module-harden --rollback; fi
    if [[ -e /etc/sysctl.d/99-tungral.conf ]]; then attempt "$cli" sysctl-persist --rollback; fi
    if [[ -e /etc/tungral/amnesia.conf ]]; then attempt "$cli" amnesia off; fi
    # Needs NetworkManager. A profile that cannot be restored keeps its record.
    for uid in /var/lib/tungral/wifi/*.json; do
        [[ -e $uid ]] || continue
        uid=${uid##*/}
        attempt "$cli" wifi --uuid "${uid%.json}" --undo </dev/null
    done
    if [[ -e /run/tungral-firewall-trial/restore.nft ]]; then require systemctl start tungral-firewall-trial.service; fi
    if [[ -e /etc/tungral/firewall.nft ]]; then attempt "$cli" firewall --no-persist; fi
}

# Running user services and per account enablement. Both are changed as the account itself.
stop_user_units() {
    local name home rest
    while IFS=: read -r name _ _ _ _ home rest; do
        if [[ -d /run/user/$(id -u "$name") ]]; then
            systemctl --user --machine="$name@.host" stop tungral.slice tungral-panel.service \
                tungral-grid-decoy.service </dev/null 2>/dev/null || true
        fi
        [[ -d $home/.config/systemd/user ]] || continue
        attempt runuser -u "$name" -- find "$home/.config/systemd/user" -type l -name 'tungral*' \
            -lname '/usr/local/lib/systemd/user/*' -delete </dev/null
    done < <(getent passwd)
}

stop_units() {
    local kind value path unit
    while read -r kind value path; do
        unit=${path##*/}
        case $path in
            /usr/local/lib/systemd/system/*@.service)
                require systemctl stop "${unit%.service}*.service"
                require systemctl disable --no-warn "$unit" ;;
            # Stopping the recovery service would end the console that may be running this script.
            # The loader is stopped with its hooks, after everything else.
            /usr/local/lib/systemd/system/tungral-recovery.service | \
                /usr/local/lib/systemd/system/tungral-lsm.service) ;;
            /usr/local/lib/systemd/system/*)
                if systemctl is-active --quiet "$unit"; then require systemctl stop "$unit"; fi
                if systemctl is-enabled --quiet "$unit" 2>/dev/null; then require systemctl disable --no-warn "$unit"; fi ;;
            /usr/local/lib/systemd/user/*.service)
                require systemctl --global disable --no-warn "$unit" ;;
        esac </dev/null
    done < "$manifest"
}

# The pinned hooks stay attached without the loader, so they are detached while it still exists.
detach_lsm() {
    if [[ -d /run/systemd/system && -e /usr/local/lib/systemd/system/tungral-lsm.service ]]; then
        require systemctl stop tungral-lsm.service
        require systemctl disable --no-warn tungral-lsm.service
    fi
    if [[ -e /sys/fs/bpf/tungral ]]; then require /usr/local/libexec/tungral/tungral-monitor --detach; fi
}

unchanged() {
    local sum
    [[ -f $1 && ! -L $1 ]] || return 1
    sum=$(sha256sum < "$1")
    [[ ${sum%% *} == "$2" ]]
}

# Debian's Xorg profile comes back only after ours is gone, so that two never match at once.
restore_xorg() {
    local link=$dest/etc/apparmor.d/disable/Xorg record=$dest/etc/tungral/xorg-profile-disabled
    local ours=$dest/etc/apparmor.d/tungral.Xorg sum
    [[ -e $record ]] || return 0
    sum=$(awk '$3 == "/etc/apparmor.d/tungral.Xorg" { print $2 }' "$manifest")
    if [[ -e $ours ]] && ! unchanged "$ours" "$sum"; then
        echo "Debian's Xorg profile stays disabled, because the changed tungral.Xorg is kept."
        return 0
    fi
    if [[ -L $link && $(readlink "$link") == ../Xorg ]]; then
        rm -f -- "$link"
        if [[ -z $dest && -f /etc/apparmor.d/Xorg ]]; then attempt apparmor_parser -r /etc/apparmor.d/Xorg; fi
    fi
    rm -f -- "$record"
}

# Whether the programs are gone, apart from changed ones that stay.
uninstalled() {
    local item
    for item in tungral tungrald tungral-sandbox tungral-wids; do
        [[ ! -e /usr/local/bin/$item || " ${kept[*]} " == *" /usr/local/bin/$item "* ]] || return 1
    done
}
finish() {
    local status=$? readback=confirmed
    uninstalled || readback=mismatch
    record_end "$status" "$readback"
}
if [[ -z $dest ]]; then
    if record_begin uninstall /usr/local /etc/apparmor.d /etc/systemd/system; then
        trap finish EXIT
        trap 'exit 1' INT TERM HUP
    elif [[ $purge == no ]]; then
        echo 'Not started, because it cannot be recorded. Nothing was changed.' >&2
        exit 1
    else
        echo 'Warning: the removal cannot be recorded. --purge removes the log anyway.' >&2
    fi
    # The commands that undo changes record on their own.
    record_unlock
    undo_managed
    if [[ -d /run/systemd/system ]]; then
        stop_user_units
        stop_units
    fi
    if [[ -n $record_head ]]; then record_lock; fi
    while read -r kind value path; do
        [[ $path == /etc/apparmor.d/tungral.* ]] || continue
        name=${path#/etc/apparmor.d/tungral.}
        [[ $name == tungral* ]] || name=tungral-$name
        if unchanged "$path" "$value" && grep -qs "^$name (" /sys/kernel/security/apparmor/profiles; then
            attempt apparmor_parser -R "$path"
        fi
    done < "$manifest"
fi
restore_xorg
if [[ -z $dest ]]; then detach_lsm; fi

directories=() accounts=()
while read -r kind value path; do
    [[ $path == /* || $kind == u ]] || { echo "Unexpected manifest entry: $path" >&2; exit 1; }
    [[ /$path/ != */../* ]] || { echo "Unexpected manifest entry: $path" >&2; exit 1; }
    file=$dest$path
    case $kind in
        d) directories+=("$path") ;;
        u) accounts+=("$path") ;;
        f)
            if unchanged "$file" "$value"; then
                rm -f -- "$file"
            elif [[ -e $file || -L $file ]]; then
                kept+=("$path")
            fi ;;
        l)
            if [[ -L $file && $(readlink "$file") == "$value" ]]; then
                rm -f -- "$file"
            elif [[ -e $file || -L $file ]]; then
                kept+=("$path")
            fi ;;
        *) echo "Unexpected manifest entry: $kind $path" >&2; exit 1 ;;
    esac
done < "$manifest"

# The record of an installer run that did not finish is not in the manifest.
rm -rf -- "$dest/usr/local/share/tungral/profiles-previous.new"
# Links that `tungral apparmor activate` makes when it withdraws a profile.
rm -f -- "$dest"/etc/apparmor.d/disable/tungral.*
if [[ $purge == yes ]]; then
    for path in "$dest"/var/lib/tungral/wifi/*.json; do
        if [[ -f $path ]]; then
            echo "Removing the previous values of a Wi-Fi profile that was not restored, ${path##*/}: $(< "$path")"
        fi
    done
    rm -rf -- "$dest/etc/tungral" "$dest/var/lib/tungral"
    rm -f -- "$dest"/etc/apparmor.d/local/tungral*
fi
# An account that owns kept data stays, so that no later account inherits its files.
if [[ -z $dest ]]; then
    for name in "${accounts[@]}"; do
        getent passwd "$name" >/dev/null || continue
        owned=$(find /etc/tungral /var/lib/tungral -user "$name" -print -quit 2>/dev/null || true)
        if [[ -n $owned ]]; then
            echo "Kept the account $name, which owns $owned"
        else
            attempt userdel "$name"
        fi
    done
fi
if (( ${#kept[@]} == 0 )) && [[ $failed == no ]]; then rm -f -- "$manifest"; fi
# The manifest is sorted, so reverse order visits children before their parents.
for (( i = ${#directories[@]} - 1; i >= 0; i-- )); do
    rmdir -- "$dest${directories[i]}" 2>/dev/null || true
done
if [[ -z $dest && -d /run/systemd/system ]]; then
    attempt systemctl daemon-reload
    if systemctl is-active --quiet dbus.service; then attempt systemctl reload dbus.service; fi
fi
# The loaded firewall goes last, and only after a run without errors.
if [[ -z $dest ]] && /usr/sbin/nft list table inet tungral >/dev/null 2>&1; then
    if [[ $failed == no ]]; then
        attempt /usr/sbin/nft delete table inet tungral
        echo 'Removed the loaded firewall table inet tungral. The system has no Tungral filtering now.'
    else
        echo 'The loaded firewall table inet tungral stays. "nft delete table inet tungral" removes it.'
    fi
fi
for path in "${kept[@]}"; do
    echo "Kept a changed file: $path"
done
if [[ $purge == no ]]; then
    for path in "$dest"/etc/tungral/saved-profiles/*; do
        if [[ -f $path ]]; then echo "Kept a saved profile text: ${path#"$dest"}"; fi
    done
    echo 'Kept /etc/tungral, /var/lib/tungral and local AppArmor includes. --purge removes them.'
fi
[[ $failed == no ]] || { echo 'Some steps failed, see above.' >&2; exit 1; }
