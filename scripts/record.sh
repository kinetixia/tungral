#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Begin and outcome records in the administrative audit log, for the scripts that source this.
# The lock is the one that tungral takes, so record_unlock comes before a command that records
# on its own. Only values from a fixed character set are written.
audit_dir=/var/lib/tungral
record_head=
record_fd=

# One record is one write. A line that a power loss cut off must not swallow it.
record_append() {
    local log=$audit_dir/audit.jsonl
    if [[ -s $log && -n $(tail -c 1 -- "$log") ]]; then
        echo | dd of="$log" oflag=append,nofollow conv=notrunc status=none || return 1
    fi
    printf '%s\n' "$1" | dd of="$log" iflag=fullblock bs=64k oflag=append,nofollow conv=notrunc,fsync status=none
}

record_create() {
    local log=$audit_dir/audit.jsonl mode
    [[ -d $audit_dir ]] || { mkdir -p -- "${audit_dir%/*}" && mkdir -m 700 -- "$audit_dir"; } || return 1
    [[ -d $audit_dir && ! -L $audit_dir && $(stat -c %u -- "$audit_dir") == "$EUID" ]] || return 1
    mode=$(stat -c %a -- "$audit_dir") || return 1
    (( (8#$mode & 8#022) == 0 )) || return 1
    (umask 077; dd of="$log" oflag=append,nofollow conv=notrunc status=none </dev/null) || return 1
    [[ $(stat -c '%F:%u:%h' -- "$log") == regular*:"$EUID":1 ]] && chmod 600 -- "$log"
}

record_lock() {
    [[ -z $record_fd ]] || return 0
    [[ -f $audit_dir/audit.jsonl && ! -L $audit_dir/audit.jsonl ]] || return 1
    exec {record_fd}<"$audit_dir/audit.jsonl" || return 1
    flock "$record_fd"
}

record_unlock() {
    if [[ -n $record_fd ]]; then
        exec {record_fd}<&-
        record_fd=
    fi
}

# record_begin OPERATION KEY... Nothing may be changed when this fails.
record_begin() {
    local value boot keys='' login='' sudo_uid=null
    for value in "$@"; do
        [[ $value =~ ^[A-Za-z0-9._/@+-]+$ ]] || { echo "Not a value that can be recorded." >&2; return 1; }
    done
    for value in "${@:2}"; do keys+="${keys:+,}\"$value\""; done
    if [[ ${SUDO_UID:-} =~ ^[0-9]+$ ]]; then sudo_uid=$SUDO_UID; fi
    { read -r login </proc/self/loginuid; } 2>/dev/null || true
    [[ $login =~ ^[0-9]*$ ]] || login=
    read -r boot </proc/sys/kernel/random/boot_id || return 1
    record_create && record_lock || return 1
    record_head="{\"id\":\"$(date +%s%N)-$$\",\"boot_id\":\"$boot\",\"uid\":$EUID,\"sudo_uid\":$sudo_uid,\"login_uid\":\"$login\",\"operation\":\"$1\",\"keys\":[$keys]"
    record_append "$record_head,\"unix_time\":$(date +%s),\"phase\":\"begin\",\"result\":\"begin\"}" ||
        { record_head=; record_unlock; return 1; }
}

# record_end STATUS confirmed|mismatch|unknown. A log that is gone is not created again.
record_end() {
    local result=complete
    [[ -n $record_head ]] || return 0
    if (( $1 != 0 )) || [[ $2 == mismatch ]]; then result=failed
    elif [[ $2 == unknown ]]; then result=unknown; fi
    if [[ -e $audit_dir/audit.jsonl ]]; then
        { record_lock && record_append "$record_head,\"unix_time\":$(date +%s),\"phase\":\"outcome\",\"result\":\"$result\",\"readback\":\"$2\"}"; } ||
            echo 'Warning: the outcome is not recorded in the audit log.' >&2
    fi
    record_head=
    record_unlock
}

# Run a command that records on its own, without holding the lock.
record_yield() {
    local status=0
    record_unlock
    "$@" || status=$?
    if [[ -n $record_head ]]; then record_lock || true; fi
    return "$status"
}
