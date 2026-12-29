#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Runs before systemd-user-runtime-dir, which keeps a mount that already exists.
set -euo pipefail
export PATH=/usr/bin:/usr/sbin LC_ALL=C
[[ $# == 1 && $1 =~ ^(0|[1-9][0-9]{0,9})$ ]] || { echo 'Usage: user-runtime.sh UID' >&2; exit 2; }
uid=$1
dir=/run/user/$uid
if mountpoint -q -- "$dir"; then exit 0; fi
IFS=: read -r _ _ found gid _ < <(timeout 5 getent passwd "$uid")
# getent truncates numbers beyond 32 bits, so the row may belong to another UID.
[[ $found == "$uid" ]]
[[ -d $dir ]] || mkdir -m 0700 -- "$dir"
# Like logind, allow one inode per 4096 bytes of the size. MemTotal is the first line, in KiB.
read -r _ memory _ < /proc/meminfo
mount -t tmpfs -o "nosuid,nodev,noswap,mode=0700,uid=$uid,gid=$gid,size=10%,nr_inodes=$((memory / 40))" tmpfs "$dir"
