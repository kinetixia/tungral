# SPDX-License-Identifier: MPL-2.0
# shellcheck shell=bash
# Shared by guest-image.sh and boot-qemu.sh.

# Units that wait for hardware or a network that a test guest does not have, plus the ones named.
mask_units() { # root, extra units...
    local root=$1 unit
    shift
    mkdir -p "$root/etc/systemd/system"
    for unit in systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
        systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer e2scrub_all.timer \
        e2scrub_reap.service fstrim.timer getty@tty1.service serial-getty@ttyS0.service "$@"; do
        ln -sfn /dev/null "$root/etc/systemd/system/$unit"
    done
}
# /proc, /dev and /sys for commands run in a tree. Call only inside a private mount namespace.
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
