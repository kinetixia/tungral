#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boots a signed, verified system in QEMU with an emulated UEFI firmware and TPM. Every
# result it reports comes from emulated hardware and says nothing about a physical machine.
#
# boot-qemu.sh TREE TARGET [CASE]...
#
# TREE    WORK/boot from "guest-image.sh tree boot WORK", a Debian 13 tree with the packages of
#         guest-packages/boot.list. It is copied, not changed.
# TARGET  a CARGO_TARGET_DIR with release/ binaries of this source tree.
# CASE    attest, unsigned, modified, recovery, locked, root-mismatch. Default: all.
#
# Needs root and qemu-system-x86. Keys are temporary. The work directory is removed unless
# KEEP names a directory to use instead. EXTRA names a tree copied into the test root.
set -euo pipefail
(( $# >= 2 && EUID == 0 )) || { sed -n '2,/^set /p' "$0" >&2; exit 2; }
src=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source-path=SCRIPTDIR source=guest-lib.sh
. "$src/tests/integration/guest-lib.sh"
tree=$(realpath "$1") target=$(realpath "$2")
shift 2
cases=("$@")
(( ${#cases[@]} )) || cases=(attest unsigned modified recovery locked root-mismatch)
for tool in gpg mke2fs openssl python3 qemu-system-x86_64 veritysetup; do
    command -v "$tool" >/dev/null || { echo "Missing host command: $tool" >&2; exit 2; }
done
if [[ -n ${KEEP:-} ]]; then work=$KEEP; mkdir -p "$work"; else work=$(mktemp -d); fi
work=$(realpath "$work")
pids=()
preparing=1
export GNUPGHOME=$work/gnupg
# shellcheck disable=SC2317
cleanup() {
    local rc=$? pid log
    if (( rc && preparing )); then
        log=$(find "$work/logs" -type f -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n 1 | cut -d' ' -f2-)
        echo "Preparing the boot images failed with exit $rc${log:+, end of ${log##*/}:}" >&2
        [[ -z $log ]] || tail -n 5 "$log" >&2
    fi
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    gpgconf --kill gpg-agent || true
    [[ -n ${KEEP:-} ]] || rm -rf -- "${work:?}"
}
trap cleanup EXIT
root=${work:?}/root
out=${root:?}/tmp/out
# A kept work directory starts over, so that no earlier key, state or log is reused.
rm -rf -- "${root:?}" "${work:?}/out" "${work:?}/state" "${work:?}/gnupg" "${work:?}/logs"
cp -a "$tree" "$root"
rm -rf -- "${root:?}/var/cache/apt/archives" "${root:?}/var/lib/apt/lists" "${root:?}/tmp"
mkdir -p "$root/var/cache/apt/archives" "$root/var/lib/apt/lists" "$out" "$work/logs"
chmod 1777 "$root/tmp"
# Commands of the tree run with its own /dev and /proc in a private mount namespace.
# shellcheck disable=SC2016
tree_run=(unshare -m --propagation private bash -c 'set -e; mount -t proc proc "$0/proc"; mount --rbind /dev "$0/dev"
    mount --bind "$1" "$0/mnt"; mount -o remount,bind,ro "$0/mnt"; shift
    exec env -u TMPDIR chroot "$0" "$@"' "$root" "$src")
in_tree() { "${tree_run[@]}" "$@"; }
kernel=$(basename "$root"/boot/vmlinuz-*)
version=${kernel#vmlinuz-}

openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Tungral boot test/' \
    -keyout "$out/key.pem" -out "$out/cert.pem" 2>/dev/null
guid=11111111-2222-3333-4444-555555555555
in_tree virt-fw-vars --input /usr/share/OVMF/OVMF_VARS_4M.fd --output /tmp/out/vars.fd --secure-boot \
    --set-pk $guid /tmp/out/cert.pem --add-kek $guid /tmp/out/cert.pem --add-db $guid /tmp/out/cert.pem >"$work/logs/vars.log" 2>&1
in_tree dracut --force --no-hostonly --add systemd-veritysetup /tmp/out/initrd.img "$version" >"$work/logs/dracut.log" 2>&1
in_tree sbsign --key /tmp/out/key.pem --cert /tmp/out/cert.pem --output /tmp/out/systemd-boot.efi \
    /usr/lib/systemd/boot/efi/systemd-bootx64.efi >"$work/logs/sbsign.log" 2>&1
install -d -m 700 "$GNUPGHOME"
gpg -q --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Boot test <boot@example.invalid>' ed25519 sign 1d

DESTDIR=$root CARGO_TARGET_DIR=$target BPF_BUILD=$work/no-bpf bash "$src/scripts/install.sh" >"$work/logs/install.log" 2>&1
[[ -z ${EXTRA:-} ]] || cp -a "$EXTRA/." "$root/"
# A staged install creates no accounts, and the verity root cannot gain them at boot.
in_tree systemd-sysusers /usr/lib/sysusers.d/tungral.conf >"$work/logs/sysusers.log" 2>&1
install -Dm755 "$src/tests/integration/boot-guest.sh" "$root/usr/local/libexec/tgtest.sh"
install -Dm644 "$src/tests/integration/update-guest.py" "$root/usr/local/libexec/update-guest.py"
printf '[Unit]\nAfter=multi-user.target\n[Service]\nType=oneshot\nExecStart=/usr/local/libexec/tgtest.sh\nExecStopPost=/usr/bin/systemctl --no-block poweroff\n[Install]\nWantedBy=graphical.target\n' \
    >"$root/etc/systemd/system/tgtest.service"
mkdir -p "$root/etc/systemd/system/"{graphical,multi-user}.target.wants "$root/etc/systemd/logind.conf.d" \
    "$root/var/lib/tgstate" "$root/var/lib/tungral" "$root/boot/efi"
ln -sfn ../tgtest.service "$root/etc/systemd/system/graphical.target.wants/tgtest.service"
daemon=$(cd "$root" && find etc/systemd/system usr/local/lib/systemd/system usr/lib/systemd/system \
    -maxdepth 1 -name tungrald.service 2>/dev/null | sed -n 1p)
ln -sfn "/$daemon" "$root/etc/systemd/system/multi-user.target.wants/tungrald.service"
ln -sfn /usr/lib/systemd/system/graphical.target "$root/etc/systemd/system/default.target"
printf '[Login]\nHandlePowerKey=ignore\n' >"$root/etc/systemd/logind.conf.d/tgtest.conf"
mask_units "$root" systemd-resolved.service systemd-remount-fs.service
echo 0123456789abcdef0123456789abcdef >"$root/etc/machine-id"
# The baseline is signed after the image is built, so it lives outside the measured image.
# The verification key stays inside it.
trust=$root/usr/local/lib/tungral-trust
mkdir -p "$trust" "$root/etc/tungral/trust"
gpg --export >"$trust/trusted.gpg"
for name in ak.pem pcr.bin pcr.list manifest manifest.sig; do
    ln -s "/var/lib/tgstate/baseline/$name" "$trust/$name"
done
mkdir -p "$work/state/tungral" "$work/state/etc-tungral/trust"
cp -a "$root/etc/tungral/." "$work/state/etc-tungral/"
chmod 700 "$work/state/tungral"
cat >"$root/etc/fstab" <<'FSTAB'
tmpfs /tmp tmpfs nosuid,nodev 0 0
tmpfs /var/log tmpfs nosuid,nodev 0 0
tmpfs /var/tmp tmpfs nosuid,nodev 0 0
tmpfs /var/lib/systemd tmpfs nosuid,nodev 0 0
/dev/disk/by-id/virtio-tgstate /var/lib/tgstate ext4 defaults 0 0
/var/lib/tgstate/tungral /var/lib/tungral none bind,x-systemd.requires-mounts-for=/var/lib/tgstate 0 0
/var/lib/tgstate/etc-tungral /etc/tungral none bind,x-systemd.requires-mounts-for=/var/lib/tgstate 0 0
/usr/local/lib/tungral-trust /etc/tungral/trust none bind,x-systemd.requires-mounts-for=/etc/tungral 0 0
/dev/disk/by-id/virtio-tgesp-part1 /boot/efi vfat ro,nofail 0 0
FSTAB
# The image must not hold this run's private key.
mv "$out" "$work/out"

image() { # name, root password or "locked"
    if [[ $2 == locked ]]; then
        in_tree passwd -q -l root
    else
        echo "root:$2" | in_tree chpasswd
    fi
    truncate -s "$(( $(du -sxm "$root" | cut -f1) * 13 / 10 + 256 ))M" "$work/$1.img"
    mke2fs -q -F -t ext4 -d "$root" "$work/$1.img"
    rm -rf -- "${work:?}/${1:?}.meta"
    "$src/scripts/build-verity.sh" "$work/$1.img" "$work/$1.meta" >"$work/logs/$1.verity.log"
}
image root test-password
if [[ " ${cases[*]} " == *" locked "* ]]; then
    # For the image with a locked root: an administrator, an account without a sudo rule and one with an empty password.
    in_tree useradd -m -G sudo admin
    in_tree useradd -m plain
    in_tree useradd -m -G sudo blank
    printf 'admin:test-password\nplain:test-password\n' | in_tree chpasswd
    in_tree passwd -q -d blank
    # A limit on who may run su must not keep the administrator out of recovery.
    sed -i '1i auth required pam_wheel.so' "$root/etc/pam.d/su"
    image locked locked
fi
mkdir -p "$out"
cp -a "$work/out/." "$out/"
cp "$root/boot/$kernel" "$out/vmlinuz"
uki() { # output, image name, [--recovery]
    printf '%s root=/dev/mapper/root systemd.verity_root_data=/dev/disk/by-id/virtio-tgdata systemd.verity_root_hash=/dev/disk/by-id/virtio-tghash rd.timeout=90\n' \
        "$(<"$work/$2.meta/cmdline-root")" >"$out/cmdline"
    in_tree /mnt/scripts/build-uki.sh "${@:3}" --unlisted-argument console=ttyS0 /tmp/out/vmlinuz /tmp/out/initrd.img \
        /tmp/out/cmdline /tmp/out/key.pem /tmp/out/cert.pem "/tmp/out/$1" >"$work/logs/$1.build.log" 2>&1
}
uki normal.efi root
uki recovery.efi root --recovery
[[ " ${cases[*]} " != *" locked "* ]] || uki locked.efi locked --recovery
esp() { # name, default entry, then source and destination pairs
    local name=$1 default=$2 m=(in_tree env MTOOLS_SKIP_CHECK=1)
    shift 2
    truncate -s 0 "$out/$name.esp"
    truncate -s 400M "$out/$name.esp"
    echo 'start=2048, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B' | in_tree sfdisk -q --label gpt "/tmp/out/$name.esp"
    in_tree mkfs.vfat -F 32 --offset 2048 "/tmp/out/$name.esp" >"$work/logs/mkfs.log"
    printf 'timeout 0\ndefault %s\n' "$default" >"$out/loader.conf"
    "${m[@]}" mmd -i "/tmp/out/$name.esp@@1M" ::EFI ::EFI/BOOT ::EFI/Linux ::loader
    "${m[@]}" mcopy -i "/tmp/out/$name.esp@@1M" /tmp/out/loader.conf ::loader/loader.conf
    while (( $# )); do "${m[@]}" mcopy -i "/tmp/out/$name.esp@@1M" "/tmp/out/$1" "::$2"; shift 2; done
}
boot_entries=(systemd-boot.efi EFI/BOOT/BOOTX64.EFI normal.efi EFI/Linux/tungral.efi recovery.efi EFI/Linux/tungral-recovery.efi)
mke2fs -q -F -t ext4 -d "$work/state" "$work/state.img" 64M

run_guest() { # case, esp, image name, seconds, console steps...
    local name=$1 disk=$2 meta=$3 seconds=$4 tpm qemu rc=0
    shift 4
    mkdir -p "$out/tpm"
    "${tree_run[@]}" swtpm socket --tpm2 --tpmstate dir=/tmp/out/tpm --ctrl type=unixio,path=/tmp/out/tpm/ctrl \
        --terminate >"$work/logs/swtpm.log" 2>&1 &
    tpm=$!
    pids+=("$tpm")
    for _ in {1..100}; do [[ -S $out/tpm/ctrl ]] && break; sleep .1; done
    timeout --kill-after=10 "$seconds" qemu-system-x86_64 -machine q35,smm=on -accel tcg,thread=multi -cpu max \
        -smp 2 -m 1536 -display none -monitor none -no-reboot -nic none \
        -chardev "socket,id=s0,path=$work/serial,server=on,wait=off,logfile=$work/logs/$name.serial.log" -serial chardev:s0 \
        -qmp "unix:$work/qmp,server=on,wait=off" \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$root/usr/share/OVMF/OVMF_CODE_4M.secboot.fd" \
        -drive "if=pflash,format=raw,unit=1,file=$out/vars.fd" \
        -chardev "socket,id=tpmchar,path=$out/tpm/ctrl" -tpmdev emulator,id=tpm0,chardev=tpmchar -device tpm-tis,tpmdev=tpm0 \
        -drive "if=none,id=esp,format=raw,file=$out/$disk.esp" -device virtio-blk-pci,drive=esp,serial=tgesp,bootindex=0 \
        -drive "if=none,id=d,format=raw,readonly=on,file=$work/$meta.img" -device virtio-blk-pci,drive=d,serial=tgdata \
        -drive "if=none,id=h,format=raw,readonly=on,file=$work/$meta.meta/root.verity" -device virtio-blk-pci,drive=h,serial=tghash \
        -drive "if=none,id=st,format=raw,file=$work/state.img" -device virtio-blk-pci,drive=st,serial=tgstate &
    qemu=$!
    pids+=("$qemu")
    python3 -I "$src/tests/integration/boot-console.py" "$work/serial" "$work/qmp" "$seconds" "$@" || rc=$?
    wait "$qemu" || true
    kill "$tpm" 2>/dev/null || true
    wait "$tpm" || true
    echo "== $name (emulated hardware), console log $work/logs/$name.serial.log"
    grep -a 'TG|' "$work/logs/$name.serial.log" | sed 's/\x1b\[[0-9;]*m//g' || true
    return "$rc"
}
expect() { # case, fixed strings that its console log must hold
    local log=$work/logs/$1.serial.log text
    shift
    for text in "$@"; do
        grep -aqF -- "$text" "$log" || { echo "Missing in $log: $text" >&2; failed=1; }
    done
}
state_file() { in_tree debugfs -R "cat $1" /tmp/out/state.img; }
failed=0 preparing=0
for case in "${cases[@]}"; do
    case $case in
        attest)
            esp main tungral.efi "${boot_entries[@]}"
            run_guest boot1 main root 400 || failed=1
            run_guest boot2 main root 400 || failed=1
            cp "$work/state.img" "$out/state.img"
            state_file baseline/manifest >"$work/manifest"
            gpg -q --batch --yes --detach-sign -o "$out/manifest.sig" "$work/manifest"
            chmod 644 "$out/manifest.sig"
            in_tree debugfs -w -R 'write /tmp/out/manifest.sig baseline/manifest.sig' /tmp/out/state.img >"$work/logs/debugfs.log" 2>&1
            cp "$out/state.img" "$work/state.img"
            run_guest boot3 main root 700 'TG| suspend-now' @wake 'TG| suspend-now' @wake || failed=1
            expect boot1 'UPDATE_GUARDS_OK' 'audit secure-boot passed=True' 'audit dm-verity-ro passed=True' 'audit lockdown passed=True' \
                '"booted_image":"yes"' '"state":"verified"'
            expect boot2 'Baseline ready'
            expect boot3 'after-quote: status="valid" doctor="valid" dbus=valid' 'unbound: status="unavailable"' \
                'after-rebind: status="unavailable"' \
                'after-new-quote: status="valid" doctor="valid" dbus=valid' \
                'after-resume: status="stale" doctor="stale" dbus=stale' \
                'renewed after resume: yes' \
                'after-resume-timer: status="valid" doctor="valid" dbus=valid' 'apparmor denials: 0' 'end of phase 3' ;;
        unsigned | modified)
            cp "$out/normal.efi" "$out/bad.efi"
            if [[ $case == unsigned ]]; then
                in_tree sbattach --remove /tmp/out/bad.efi
            else
                offset=20000000
                byte=$(od -An -tu1 -j $offset -N1 "$out/bad.efi")
                printf '%b' "\\x$(printf '%02x' $(( byte ^ 0x5a )))" |
                    dd of="$out/bad.efi" bs=1 seek=$offset conv=notrunc status=none
            fi
            esp "$case" tungral.efi bad.efi EFI/BOOT/BOOTX64.EFI
            run_guest "$case" "$case" root 60 'Access Denied' @quit || failed=1
            if grep -aq 'Linux version' "$work/logs/$case.serial.log"; then echo "The $case image booted" >&2; failed=1; fi ;;
        recovery)
            esp recovery tungral-recovery.efi systemd-boot.efi EFI/BOOT/BOOTX64.EFI recovery.efi EFI/Linux/tungral-recovery.efi
            run_guest recovery recovery root 300 'root password for' test-password 'Reason for restoring' 'boot test' \
                'Type reboot' reboot || failed=1
            grep -a 'Recovery complete\|Recovery did not' "$work/logs/recovery.serial.log" || failed=1
            cp "$work/state.img" "$out/state.img"
            echo 'audit log:'
            state_file tungral/audit.jsonl | grep recovery | tail -3 || failed=1 ;;
        locked)
            # Without sudo and without a root password the script refuses before it asks for anything.
            mv "$root/usr/bin/sudo" "$work/sudo"
            rc=0
            in_tree /usr/local/libexec/tungral/recovery-login.sh </dev/null >"$work/logs/nosudo.log" 2>&1 || rc=$?
            mv "$work/sudo" "$root/usr/bin/sudo"
            if (( rc != 1 )) || ! grep -qF 'Use trusted recovery media' "$work/logs/nosudo.log" ||
                grep -qF 'account:' "$work/logs/nosudo.log"; then
                echo "No refusal without sudo and a root password, see $work/logs/nosudo.log" >&2
                failed=1
            fi
            esp locked tungral-recovery.efi systemd-boot.efi EFI/BOOT/BOOTX64.EFI locked.efi EFI/Linux/tungral-recovery.efi
            printf '# Managed by Tungral amnesia\nnone\n' >"$out/amnesia.conf"
            chmod 644 "$out/amnesia.conf"
            cp "$work/state.img" "$out/state.img"
            in_tree debugfs -w -R 'write /tmp/out/amnesia.conf etc-tungral/amnesia.conf' /tmp/out/state.img >"$work/logs/debugfs.log" 2>&1
            cp "$out/state.img" "$work/state.img"
            account='Administrator account: ' password='Password: '
            run_guest locked locked locked 400 "$account" admin "$password" wrong-password \
                "$account" plain "$password" test-password "$account" blank "$password" '' \
                "$account" admin "$password" test-password \
                'Reason for restoring' 'boot test' 'Type off' off 'Type reboot' reboot || failed=1
            expect locked 'The volatile storage request is withdrawn.'
            refused=$(grep -ac 'su: Authentication failure' "$work/logs/locked.serial.log" || true)
            sessions=$(grep -ac 'Reason for restoring' "$work/logs/locked.serial.log" || true)
            if (( refused != 3 || sessions != 1 )) || grep -aq 'root password for' "$work/logs/locked.serial.log"; then
                echo "Expected three refusals and one session without a root prompt, got $refused and $sessions" >&2
                failed=1
            fi
            grep -a 'Recovery complete\|Recovery did not' "$work/logs/locked.serial.log" || failed=1
            cp "$work/state.img" "$out/state.img"
            echo 'audit log:'
            state_file tungral/audit.jsonl | grep -F 'account admin: boot test' | tail -2 || failed=1
            left=$(in_tree debugfs -R 'stat etc-tungral/amnesia.conf' /tmp/out/state.img 2>&1)
            [[ $left == *'File not found'* ]] || { echo 'The volatile storage request is still saved' >&2; failed=1; } ;;
        root-mismatch)
            cp "$work/root.img" "$work/mismatch.img"
            printf 'X' | dd of="$work/mismatch.img" bs=1 seek=1144 conv=notrunc status=none
            mkdir -p "$work/mismatch.meta"
            cp "$work/root.meta/root.verity" "$work/mismatch.meta/"
            esp main tungral.efi "${boot_entries[@]}"
            run_guest root-mismatch main mismatch 300 'System halted' @quit || failed=1
            grep -a 'is corrupted\|Timed out\|System halted\|Emergency' "$work/logs/root-mismatch.serial.log" |
                sed 's/\x1b\[[0-9;]*m//g' | sort -u | tail -5 || true
            if grep -aq 'TG| phase' "$work/logs/root-mismatch.serial.log"; then echo 'A mismatched root started' >&2; failed=1; fi ;;
        *) echo "Unknown case $case" >&2; exit 2 ;;
    esac
done
exit "$failed"
