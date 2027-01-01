# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash

mask_units() {
    local root=$1 unit
    shift
    mkdir -p "$root/etc/systemd/system"
    for unit in systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
        systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer e2scrub_all.timer \
        e2scrub_reap.service fstrim.timer getty@tty1.service serial-getty@ttyS0.service "$@"; do
        ln -sfn /dev/null "$root/etc/systemd/system/$unit"
    done
}
tree_mounts() {
    mount -t proc proc "$1/proc"
    mount --rbind /dev "$1/dev"
    mount --make-rslave "$1/dev"
    mount --rbind /sys "$1/sys"
    mount --make-rslave "$1/sys"
}
tree_unmounts() {
    umount -R -l "$1/proc" "$1/dev" "$1/sys"
    umount "$1/mnt"
}
