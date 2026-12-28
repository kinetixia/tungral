#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${DESTDIR:-}
bin=${CARGO_TARGET_DIR:-target}/release
bpf=${BPF_BUILD:-ebpf/build}
[[ -z $dest || $dest = /* ]] || { echo 'DESTDIR must be absolute' >&2; exit 2; }
for item in tungral tungrald tungral-sandbox tungral-wids; do
    [[ -x $bin/$item ]] || { echo "Missing $bin/$item" >&2; exit 1; }
done
install -d "$dest/etc/tungral" "$dest/usr/local/bin" "$dest/usr/local/libexec/tungral"
install -m 755 "$bin"/{tungral,tungrald,tungral-sandbox,tungral-wids} "$dest/usr/local/bin/"
install -m 755 scripts/{recovery-login.sh,recovery-session.sh,build-uki.sh,wids.sh,audit.sh,backtrack.py,integrity.sh} "$dest/usr/local/libexec/tungral/"
install -Dm755 scripts/tungral-isolated.sh "$dest/usr/local/bin/tungral-isolated"
for item in LICENSE TRADEMARK.md; do
    install -Dm644 "$item" "$dest/usr/local/share/doc/tungral/$item"
done
install -Dm755 ui/tungral-panel.py "$dest/usr/local/bin/tungral-panel"
install -Dm644 ui/assets/obsidian.css "$dest/usr/local/share/tungral/obsidian.css"
install -Dm644 ui/tungral.desktop "$dest/usr/local/share/applications/tungral.desktop"
for item in configs/dbus/*.conf; do
    install -Dm644 "$item" "$dest/etc/dbus-1/system.d/${item##*/}"
done
install -Dm644 configs/sysusers/tungral.conf "$dest/usr/lib/sysusers.d/tungral.conf"
for unit in systemd/user/*.service systemd/user/*.slice; do
    install -Dm644 "$unit" "$dest/usr/local/lib/systemd/user/${unit##*/}"
done
for unit in systemd/*.service systemd/*.timer systemd/*.target; do
    if [[ $unit = systemd/tungral-lsm.service ]]; then
        [[ -x $bpf/tungral-monitor ]] || continue
        install -m755 "$bpf/tungral-monitor" "$dest/usr/local/libexec/tungral/"
        install -m644 "$bpf/tungral_lsm.bpf.o" "$dest/usr/local/libexec/tungral/"
    fi
    install -Dm644 "$unit" "$dest/usr/local/lib/systemd/system/${unit##*/}"
done
while IFS= read -r -d '' item; do
    install -Dm644 "$item" "$dest/usr/local/share/tungral/$item"
done < <(find configs profiles -type f -print0)
echo 'Installed programs and templates. Activate services and policies separately.'
