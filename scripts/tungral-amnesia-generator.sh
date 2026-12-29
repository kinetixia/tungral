#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# systemd runs generators before local filesystems and on daemon-reload.
set -euo pipefail
export PATH=/usr/bin:/usr/sbin LC_ALL=C
# The early directory outranks /etc and the fstab generator.
out=${2:?missing early generator output directory}
cfg=/etc/tungral/amnesia.conf
words=()
read -r -a words < /proc/cmdline || true
for word in "${words[@]}"; do
    [[ $word != tungral.recovery=1 ]] || exit 0
done

# Mount options by path.
declare -A options=()
plan() {
    case $1 in
        /tmp) options[$1]=mode=1777,size=25%% ;;
        /var/tmp) options[$1]=mode=1777,size=15%% ;;
        /run/user) options[$1]=mode=0755,size=10%% ;;
        *) if [[ $1 =~ ^/home/[a-zA-Z0-9_]+$ ]]; then
               options[$1]="mode=0700,uid=$2,gid=$3,size=30%%"
           fi ;;
    esac
}

# Mounts from this boot stay declared whatever the configuration says now. Any entry counts
# because the generator sandbox may put its own /tmp on top.
while read -r _ _ _ _ where rest; do
    [[ $rest == *' - tmpfs tungral-volatile '* ]] || continue
    super=,${rest##* }, uid=0 gid=0
    [[ ! $super =~ ,uid=([0-9]+), ]] || uid=${BASH_REMATCH[1]}
    [[ ! $super =~ ,gid=([0-9]+), ]] || gid=${BASH_REMATCH[1]}
    plan "$where" "$uid" "$gid"
done < /proc/self/mountinfo

name='' uid='' gid='' saved='' boot=''
uuid='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
format=$'^# Managed by Tungral amnesia\n(none|([a-zA-Z0-9_]+) ([1-9][0-9]{3,4}) (0|[1-9][0-9]{0,9}))\n'
format+="(boot ($uuid)"$'\n)?$'

load() {
    local text='' meta
    [[ -f $cfg && ! -L $cfg ]] || return 1
    meta=$(stat -c '%u %a %s' "$cfg") || return 1
    [[ $meta =~ ^'0 644 '([0-9]+)$ ]] && (( BASH_REMATCH[1] <= 256 )) || return 1
    # Succeeds only at a NUL byte, which would hide the rest of the file.
    if IFS= read -r -d '' text < "$cfg"; then return 1; fi
    [[ $text =~ $format ]] || return 1
    name=${BASH_REMATCH[2]} uid=${BASH_REMATCH[3]} gid=${BASH_REMATCH[4]} saved=${BASH_REMATCH[6]}
    [[ -z $name ]] || (( uid <= 65533 && gid <= 4294967295 ))
}

account() {
    local n='' u g h rows=0 match=0
    while IFS=: read -r n _ u g _ h _ || [[ -n $n ]]; do
        [[ $n == "$name" ]] || continue
        rows=$((rows + 1))
        [[ $u != "$uid" || $g != "$gid" || $h != "/home/$name" ]] || match=1
    done < /etc/passwd
    (( rows == 1 && match ))
}

# What the configuration asks to mount, and why that cannot be met in full.
wanted=() problem=''
if [[ -e $cfg || -L $cfg ]]; then
    if ! load; then
        name=''
        wanted=(/tmp /var/tmp /run/user)
        problem='/etc/tungral/amnesia.conf is unsafe or malformed, so no home directory is volatile.'
    else
        read -r boot < /proc/sys/kernel/random/boot_id || true
        # A request saved during this boot takes effect at the next one.
        if [[ -z $saved || $saved != "$boot" ]]; then
            wanted=(/tmp /var/tmp /run/user)
            if [[ -n $name ]]; then
                if account; then
                    wanted+=("/home/$name")
                else
                    problem='the account in /etc/tungral/amnesia.conf does not match /etc/passwd, so its home directory is not volatile.'
                fi
            fi
        fi
    fi
fi
# user.slice means a session may be using these paths, so nothing new is mounted over them.
if [[ -e /sys/fs/cgroup/user.slice ]]; then
    for where in "${wanted[@]}"; do
        [[ -n ${options[$where]-} ]] || problem=incomplete
    done
    [[ -z $problem ]] || problem='the saved request does not match the volatile storage active in this boot.'
else
    for where in "${wanted[@]}"; do
        [[ -n ${options[$where]-} ]] || plan "$where" "$uid" "$gid"
    done
fi
if [[ -z $problem && ${#options[@]} -gt 0 && ! -f /usr/local/lib/systemd/system/tungral-memory-wipe.service ]]; then
    problem='tungral-memory-wipe.service was not available when the boot started, so memory is not scrubbed at shutdown.'
fi
reason=${problem:+Tungral amnesia is degraded: $problem}
[[ ${#options[@]} -gt 0 || -n $reason ]] || exit 0

made=()
# Never write through or replace an entry that another generator left here.
claim() { [[ ! -e $1 && ! -L $1 ]] && made+=("$1"); }
put() { claim "$1" && cat > "$1"; }
link() { claim "$2" && ln -s "$1" "$2"; }

marker() {
    put "$out/tungral-amnesia-degraded.service" <<UNIT &&
[Unit]
Description=Tungral volatile storage is degraded
DefaultDependencies=no
Conflicts=shutdown.target
Before=sysinit.target shutdown.target

[Service]
Type=oneshot
ExecStart=/usr/bin/echo "$1"
ExecStart=/usr/bin/false
StandardOutput=journal+console
UNIT
        mkdir -p "$out/sysinit.target.wants" &&
        link ../tungral-amnesia-degraded.service "$out/sysinit.target.wants/tungral-amnesia-degraded.service"
}

rollback() {
    set +e
    rm -f -- "${made[@]}"
    made=()
    marker 'Tungral amnesia is degraded: the boot generator could not write its units, so the volatile storage units are missing.' ||
        rm -f -- "${made[@]}"
    exit 1
}
trap rollback EXIT

units=()
volatile_mount() {
    local where=$1 unit=${1#/}
    unit=${unit//\//-}.mount
    units+=("$unit")
    put "$out/$unit" <<UNIT
[Unit]
Description=Mount $where in temporary memory for this boot
After=tungral-memory-wipe.service
Before=local-fs.target

[Mount]
What=tungral-volatile
Where=$where
Type=tmpfs
Options=nosuid,nodev,noswap,${options[$where]}
UNIT
}
for where in /tmp /var/tmp /run/user; do
    [[ -z ${options[$where]-} ]] || volatile_mount "$where"
done
for where in "${!options[@]}"; do
    [[ $where != /home/* ]] || volatile_mount "$where"
done
if (( ${#units[@]} )); then
    put "$out/tungral-volatile.target" <<UNIT
[Unit]
Description=Tungral volatile storage
DefaultDependencies=no
Requires=${units[*]}
After=${units[*]}
Wants=tungral-memory-wipe.service
Conflicts=umount.target
Before=local-fs.target umount.target
UNIT
fi
if [[ -n $reason ]]; then marker "$reason"; fi
if (( ${#units[@]} )); then
    # logind mounts /run/user/UID without noswap unless something is already mounted there.
    mkdir -p "$out/user-runtime-dir@.service.d"
    put "$out/user-runtime-dir@.service.d/50-tungral-noswap.conf" <<UNIT
[Service]
ExecStartPre=-/usr/local/libexec/tungral/user-runtime.sh %i
UNIT
    # The only activation link comes last, so an interrupted run mounts no volatile path at boot.
    mkdir -p "$out/local-fs.target.requires"
    link ../tungral-volatile.target "$out/local-fs.target.requires/tungral-volatile.target"
fi
trap - EXIT
[[ -z $reason ]] || exit 1
