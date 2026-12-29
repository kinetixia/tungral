#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
shopt -s nullglob
cd "$(dirname "$0")/.."
system_profiles=all
case ${1:-} in
    --system-profiles) system_profiles=all; shift ;;
    --no-system-profiles) system_profiles=none; shift ;;
esac
if (( $# )); then
    echo 'Usage: install.sh [--system-profiles | --no-system-profiles]' >&2
    echo 'Set DESTDIR to an absolute staging directory to inspect files before a live install.' >&2
    exit 2
fi
dest=${DESTDIR:-}
if [[ -n $dest && $(realpath -m "$dest") == / ]]; then dest=; fi
dest=${dest%/}
# uninstall.sh removes what the manifest lists, so every file is written through this function
# or added to `written`.
written=() made=() accounts=()
missing() {
    local dir=$1
    while [[ -n $dir && $dir != / && $dir != . && $dir != "$dest" && ! -d $dir ]]; do
        made+=("$dir")
        dir=$(dirname "$dir")
    done
}
install() {
    local args=() directories=no item target
    local -a all=("$@")
    while (( $# )); do
        case $1 in
            -d) directories=yes; shift ;;
            -m) shift 2 ;;
            -*) shift ;;
            *) args+=("$1"); shift ;;
        esac
    done
    target=${args[-1]}
    if [[ $directories == yes ]]; then
        for item in "${args[@]}"; do missing "$item"; done
    else
        if [[ $target == */ || -d $target ]]; then missing "${target%/}"; else missing "$(dirname "$target")"; fi
    fi
    command install "${all[@]}"
    [[ $directories == no ]] || return 0
    for item in "${args[@]:0:${#args[@]}-1}"; do
        if [[ -d $target ]]; then written+=("${target%/}/${item##*/}"); else written+=("$target"); fi
    done
}
# Entries of an earlier installation stay listed while their file exists.
write_manifest() {
    local manifest=$dest/usr/local/share/tungral/install.manifest item kind value path
    local -A entries=()
    missing "${manifest%/*}"
    command install -d "${manifest%/*}"
    if [[ -f $manifest ]]; then
        while read -r kind value path; do
            if [[ $kind == u || -e $dest$path || -L $dest$path ]]; then entries[$path]="$kind $value"; fi
        done < "$manifest"
    fi
    for item in "${made[@]}"; do entries[${item#"$dest"}]='d -'; done
    for item in "${written[@]}"; do
        if [[ -L $item ]]; then
            entries[${item#"$dest"}]="l $(readlink "$item")"
        elif [[ -f $item ]]; then
            value=$(sha256sum < "$item")
            entries[${item#"$dest"}]="f ${value%% *}"
        fi
    done
    for item in "${accounts[@]}"; do entries[$item]='u -'; done
    for item in "${!entries[@]}"; do printf '%s %s\n' "${entries[$item]}" "$item"; done |
        LC_ALL=C sort -k3 > "$manifest"
    chmod 644 "$manifest"
}
bin=${CARGO_TARGET_DIR:-target}/release
bpf=${BPF_BUILD:-ebpf/build}
[[ -z $dest || $dest = /* ]] || { echo 'DESTDIR must be absolute' >&2; exit 2; }
if [[ -z $dest && ( ! -x $bpf/tungral-monitor || ! -f $bpf/tungral_lsm.bpf.o ) ]]; then
    echo 'Build the LSM loader and object with make -C ebpf before live installation' >&2
    exit 1
fi
for item in tungral tungrald tungral-sandbox tungral-wids; do
    [[ -x $bin/$item ]] || { echo "Missing $bin/$item" >&2; exit 1; }
done
# Profiles are chosen before anything is written, so a failed check changes nothing.
label() { if [[ $1 == tungral* ]]; then echo "$1"; else echo "tungral-$1"; fi; }
present() {
    [[ -e $dest/etc/apparmor.d/tungral.$1 ]] && return 0
    [[ -z $dest ]] && grep -qs "^$(label "$1") (" /sys/kernel/security/apparmor/profiles
}
profiles=(tungrald tungral-panel tungral-wids)
remove=()
for name in NetworkManager Xorg bluetoothd pipewire weston; do
    if [[ $system_profiles == all ]]; then
        profiles+=("$name")
    elif present "$name"; then
        remove+=("$name")
    fi
done
if [[ -n $dest ]]; then command install -d "$dest"; fi
# Debian's Xorg profile only logs. If it is the unchanged package file it is disabled in favor of
# tungral.Xorg, and --no-system-profiles brings it back.
xorg=$dest/etc/apparmor.d/Xorg
xorg_link=$dest/etc/apparmor.d/disable/Xorg
xorg_record=$dest/etc/tungral/xorg-profile-disabled
stock_xorg() {
    local known
    [[ -f $xorg && ! -L $xorg && ! -e $xorg_link && ! -L $xorg_link ]] || return 1
    known=$(dpkg-query --admindir="$dest/var/lib/dpkg" -W -f='${Conffiles}\n' apparmor 2>/dev/null |
        awk '$1 == "/etc/apparmor.d/Xorg" { print $2 }') || return 1
    [[ -n $known && $(md5sum <"$xorg") == "$known  -" ]] &&
        grep -Eq '^profile Xorg [^{]*flags=\([^)]*complain' "$xorg"
}
# The NetworkManager profile does not let it execute VPN plugin services or pppd.
helper_rules() {
    [[ " ${selected[*]} " == *" NetworkManager "* ]] || return 0
    local rules rule
    if ! rules=$("$bin/tungral" apparmor helpers --root "${dest:-/}"); then
        echo 'Installed VPN plugins could not be checked: tungral apparmor helpers' >&2
    elif [[ -n $rules ]]; then
        echo 'The NetworkManager profile refuses an installed VPN plugin or pppd. To allow them, add to' >&2
        echo '/etc/apparmor.d/local/tungral-NetworkManager and run: sudo tungral apparmor reload' >&2
        while read -r rule; do echo "  $rule"; done <<<"$rules" >&2
    fi
}
disable_xorg=
conflicts=$("$bin/tungral" apparmor conflicts --root "${dest:-/}")
selected=()
for name in "${profiles[@]}"; do
    src=configs/apparmor/tungral-profiles/$name
    if [[ ! -f $src ]]; then
        if [[ -z $dest ]]; then echo "Missing profile $src" >&2; exit 1; fi
        continue
    fi
    line=$(grep "^$name"$'\t' <<<"$conflicts") || { echo "No conflict check for the $name profile" >&2; exit 1; }
    if [[ $name == Xorg && ${line#*$'\t'} == conflict$'\t'*/etc/apparmor.d/Xorg && ${line##*$'\t'} != *,* ]] &&
        stock_xorg; then
        disable_xorg=1
        line=Xorg$'\tfree'
    fi
    case ${line#*$'\t'} in
        free)
            # By file name the parser would skip a source that shares its name with a disabled profile.
            if [[ -z $dest ]] && command -v apparmor_parser >/dev/null; then apparmor_parser -Q -T <"$src"; fi
            selected+=("$name") ;;
        conflict$'\t'*)
            echo "Skipping the $name profile: ${line##*$'\t'} attaches to the same program, and two matching profiles leave it unconfined." >&2
            if present "$name"; then remove+=("$name"); fi ;;
        *) echo "Unexpected conflict check result: $line" >&2; exit 1 ;;
    esac
done
install -d "$dest/etc/tungral" "$dest/usr/local/bin" "$dest/usr/local/libexec/tungral"
# The tungral commands write here later. Listing missing ones now lets uninstall.sh remove them.
install -d "$dest/etc/sysctl.d" "$dest/etc/modprobe.d" "$dest/etc/security/limits.d" \
    "$dest/etc/systemd/system/user@.service.d"
for item in systemd-resolved avahi-daemon nscd cups; do
    install -d "$dest/etc/systemd/system/$item.service.d"
done
install -m 755 "$bin"/{tungral,tungrald,tungral-sandbox,tungral-wids} "$dest/usr/local/bin/"
install -m 755 scripts/{ram-wipe.sh,recovery-login.sh,recovery-session.sh,build-uki.sh,wids.sh,audit.sh,backtrack.py,integrity.sh,user-runtime.sh,uninstall.sh} "$dest/usr/local/libexec/tungral/"
# /etc is available when generators run even if /usr/local is a separate file system.
install -Dm755 scripts/tungral-amnesia-generator.sh "$dest/etc/systemd/system-generators/tungral-amnesia"
rm -f "$dest/usr/local/lib/systemd/system-generators/tungral-amnesia"
install -Dm755 scripts/tungral-isolated.sh "$dest/usr/local/bin/tungral-isolated"
for kind in browser agent; do
    install -Dm755 scripts/tungral-wrap.sh "$dest/usr/local/bin/tungral-wrap-$kind"
done
for item in LICENSE TRADEMARK.md; do
    install -Dm644 "$item" "$dest/usr/local/share/doc/tungral/$item"
done
install -Dm755 ui/tungral-panel.py "$dest/usr/local/bin/tungral-panel"
install -Dm644 ui/assets/obsidian.css "$dest/usr/local/share/tungral/obsidian.css"
install -Dm644 ui/tungral.desktop "$dest/usr/local/share/applications/tungral.desktop"
if [[ -d configs/dbus ]]; then
    for item in configs/dbus/*.conf; do
        [[ -f $item ]] || continue
        install -Dm644 "$item" "$dest/etc/dbus-1/system.d/${item##*/}"
    done
fi
install -Dm644 configs/sysusers/tungral.conf "$dest/usr/lib/sysusers.d/tungral.conf"
# The attestation and monitor units name these accounts. The result directory left by a dynamic
# user is a link, and after the change of account `nobody` could write to it. The next run recreates it.
if [[ -z $dest ]]; then
    for name in tungral tungral-attest; do
        getent passwd "$name" >/dev/null || accounts+=("$name")
    done
    systemd-sysusers /usr/lib/sysusers.d/tungral.conf
    if [[ -L /run/tungral-attest ]]; then rm -rf /run/tungral-attest /run/private/tungral-attest; fi
fi
if [[ -d systemd/user ]]; then
    for unit in systemd/user/*.service systemd/user/*.slice; do
        [[ -f $unit ]] || continue
        install -Dm644 "$unit" "$dest/usr/local/lib/systemd/user/${unit##*/}"
    done
fi
if [[ -d systemd ]]; then
    for unit in systemd/*.service systemd/*.timer systemd/*.target; do
        [[ -f $unit ]] || continue
        if [[ $unit = systemd/tungral-lsm.service ]]; then
            [[ -x $bpf/tungral-monitor ]] || continue
            install -m755 "$bpf/tungral-monitor" "$dest/usr/local/libexec/tungral/"
            install -m644 "$bpf/tungral_lsm.bpf.o" "$dest/usr/local/libexec/tungral/"
        fi
        install -Dm644 "$unit" "$dest/usr/local/lib/systemd/system/${unit##*/}"
    done
fi
# Keep a reference copy separate from the active policy.
for tree in configs profiles; do
    [[ -d $tree ]] || continue
    while IFS= read -r -d '' item; do
        install -Dm644 "$item" "$dest/usr/local/share/tungral/$item"
    done < <(find "$tree" -type f -print0)
done
for name in "${remove[@]}"; do
    file=$dest/etc/apparmor.d/tungral.$name
    if [[ -z $dest ]] && grep -qs "^$(label "$name") (" /sys/kernel/security/apparmor/profiles; then
        if [[ -f $file ]]; then apparmor_parser -R "$file"; else apparmor_parser -R "configs/apparmor/tungral-profiles/$name"; fi
    fi
    rm -f "$file" "$dest/etc/apparmor.d/disable/tungral.$name"
    echo "Removed the tungral.$name profile."
done
if [[ $system_profiles == none && -e $xorg_record ]]; then
    if [[ -L $xorg_link && $(readlink "$xorg_link") == ../Xorg ]]; then
        rm -f "$xorg_link"
        if [[ -z $dest && -f $xorg ]]; then apparmor_parser -r "$xorg"; fi
        echo "Restored Debian's Xorg profile."
    fi
    rm -f "$xorg_record"
fi
# Debian's profile is unloaded before ours is loaded, so two never match at once.
if [[ -n $disable_xorg ]]; then
    install -d "${xorg_link%/*}"
    ln -s ../Xorg "$xorg_link"
    echo 'Disabled by install.sh in favor of tungral.Xorg' >"$xorg_record"
    if [[ -z $dest ]] && grep -qs '^Xorg (' /sys/kernel/security/apparmor/profiles; then
        apparmor_parser -R "$xorg"
    fi
    echo "Disabled Debian's Xorg profile, which only logs, in favor of tungral.Xorg. --no-system-profiles restores it."
fi
for name in "${selected[@]}"; do
    install -Dm644 "configs/apparmor/tungral-profiles/$name" "$dest/etc/apparmor.d/tungral.$name"
    # A withdrawal by `apparmor activate` applied to the earlier text.
    rm -f "$dest/etc/apparmor.d/disable/tungral.$name"
done
if [[ -n $dest ]]; then
    if [[ -f $dest/usr/local/lib/systemd/system/tungral-lsm.service ]]; then
        install -d "$dest/etc/systemd/system/sysinit.target.wants"
        ln -sfn /usr/local/lib/systemd/system/tungral-lsm.service "$dest/etc/systemd/system/sysinit.target.wants/"
        written+=("$dest/etc/systemd/system/sysinit.target.wants/tungral-lsm.service")
    fi
    write_manifest
    helper_rules
    echo "Staged ${#selected[@]} AppArmor profiles. The host was not changed."
    exit 0
fi
write_manifest
if command -v apparmor_parser >/dev/null; then
    for name in "${selected[@]}"; do
        apparmor_parser -r -T "/etc/apparmor.d/tungral.$name"
    done
    echo "Loaded ${#selected[@]} AppArmor profiles."
    helper_rules
    if [[ $system_profiles == all ]]; then
        echo 'Running services stay unconfined until they restart: sudo tungral apparmor activate'
        echo 'It restarts NetworkManager and bluetoothd, which interrupts the network for a short time.'
    fi
else
    echo 'AppArmor profiles installed but inactive. Install apparmor_parser and reload.' >&2
fi
if [[ -x $bpf/tungral-monitor && -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl reenable tungral-lsm.service
    # A loader that pinned nothing loses its links when it stops. Pin a set before the restart.
    if [[ ! -e /sys/fs/bpf/tungral ]] && systemctl is-active --quiet tungral-lsm.service &&
        grep -qs '"mode":"enforce"' /run/tungral-lsm/status.json; then
        /usr/local/libexec/tungral/tungral-monitor /usr/local/libexec/tungral/tungral_lsm.bpf.o --handover
    fi
    if ! systemctl restart tungral-lsm.service || ! systemctl is-active --quiet tungral-lsm.service; then
        echo 'BPF LSM enforcement did not start. See journalctl -u tungral-lsm.service.' >&2
        exit 1
    fi
else
    echo 'LSM loader unavailable or systemd offline. Check tungral doctor before use.' >&2
fi
