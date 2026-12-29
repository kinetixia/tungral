#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# systemd runs generators before local filesystems and on daemon-reload.
set -euo pipefail
export PATH=/usr/bin:/usr/sbin
out=${1:?missing generator output directory}
cfg=/etc/tungral/amnesia.conf
[[ -f $cfg ]] || exit 0
if grep -qw 'tungral.recovery=1' /proc/cmdline; then exit 0; fi
mapfile -t lines < "$cfg"
[[ ${lines[0]} == '# Managed by Tungral amnesia' && ${#lines[@]} == 2 ]] || exit 1
mkdir -p "$out/local-fs.target.requires" "$out/sysinit.target.wants"
volatile_mount() {
    local unit=$1 where=$2 options=$3
    cat > "$out/$unit.mount" <<UNIT
[Unit]
Description=Mount $where in temporary memory for this boot
Before=local-fs.target

[Mount]
What=tmpfs
Where=$where
Type=tmpfs
Options=nosuid,nodev,noswap,$options
UNIT
    ln -s "../$unit.mount" "$out/local-fs.target.requires/$unit.mount"
}
volatile_mount tmp /tmp mode=1777,size=25%%
volatile_mount var-tmp /var/tmp mode=1777,size=15%%
volatile_mount run-user /run/user mode=0755,size=10%%
if [[ ${lines[1]} != none ]]; then
    read -r name uid gid extra <<< "${lines[1]}"
    [[ $name =~ ^[a-zA-Z0-9_]+$ && $uid =~ ^[1-9][0-9]{3,4}$ && $gid =~ ^[0-9]+$ && -z $extra ]]
    awk -F: -v u="$uid" -v g="$gid" -v n="$name" '$1==n && $3==u && $4==g && $6=="/home/"n {ok=1} END{exit !ok}' /etc/passwd
    volatile_mount "home-$name" "/home/$name" "mode=0700,uid=$uid,gid=$gid,size=30%%"
fi
ln -s /usr/local/lib/systemd/system/tungral-memory-wipe.service "$out/sysinit.target.wants/"
