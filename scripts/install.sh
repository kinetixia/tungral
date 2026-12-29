#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
shopt -s nullglob
cd "$(dirname "$0")/.."
system_profiles=installed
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
kept=()
remove=()
for name in NetworkManager Xorg bluetoothd pipewire weston; do
    if [[ $system_profiles == all ]]; then
        profiles+=("$name")
    elif present "$name"; then
        if [[ $system_profiles == none ]]; then remove+=("$name"); else profiles+=("$name"); kept+=("$name"); fi
    fi
done
conflicts=$("$bin/tungral" apparmor conflicts --root "${dest:-/}")
selected=()
for name in "${profiles[@]}"; do
    src=configs/apparmor/tungral-profiles/$name
    if [[ ! -f $src ]]; then
        if [[ -z $dest ]]; then echo "Missing profile $src" >&2; exit 1; fi
        continue
    fi
    line=$(grep "^$name"$'\t' <<<"$conflicts") || { echo "No conflict check for the $name profile" >&2; exit 1; }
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
install -m 755 "$bin"/{tungral,tungrald,tungral-sandbox,tungral-wids} "$dest/usr/local/bin/"
install -m 755 scripts/{ram-wipe.sh,recovery-login.sh,recovery-session.sh,build-uki.sh,wids.sh,audit.sh,backtrack.py,integrity.sh,user-runtime.sh} "$dest/usr/local/libexec/tungral/"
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
    rm -f "$file"
    echo "Removed the tungral.$name profile."
done
for name in "${selected[@]}"; do
    install -Dm644 "configs/apparmor/tungral-profiles/$name" "$dest/etc/apparmor.d/tungral.$name"
done
updated=()
for name in "${kept[@]}"; do
    if [[ " ${selected[*]} " == *" $name "* ]]; then updated+=("$name"); fi
done
if (( ${#updated[@]} )); then
    echo "Updated the system profiles that were already installed: ${updated[*]}. --no-system-profiles removes them."
fi
if [[ -n $dest ]]; then
    if [[ -f $dest/usr/local/lib/systemd/system/tungral-lsm.service ]]; then
        install -d "$dest/etc/systemd/system/multi-user.target.wants"
        ln -sfn /usr/local/lib/systemd/system/tungral-lsm.service "$dest/etc/systemd/system/multi-user.target.wants/"
    fi
    echo "Staged ${#selected[@]} AppArmor profiles. The host was not changed."
    exit 0
fi
if command -v apparmor_parser >/dev/null; then
    for name in "${selected[@]}"; do
        apparmor_parser -r -T "/etc/apparmor.d/tungral.$name"
    done
    echo "Loaded ${#selected[@]} AppArmor profiles. Restart affected services to attach."
else
    echo 'AppArmor profiles installed but inactive. Install apparmor_parser and reload.' >&2
fi
if [[ -x $bpf/tungral-monitor && -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl enable tungral-lsm.service
    if ! systemctl restart tungral-lsm.service || ! systemctl is-active --quiet tungral-lsm.service; then
        echo 'BPF LSM enforcement did not start. See journalctl -u tungral-lsm.service.' >&2
        exit 1
    fi
else
    echo 'LSM loader unavailable or systemd offline. Check tungral doctor before use.' >&2
fi
