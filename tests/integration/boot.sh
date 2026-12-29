#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
truncate -s 4M "$work/root.img"
scripts/build-verity.sh "$work/root.img" "$work/meta"
printf 'test' | dd of="$work/root.img" conv=notrunc status=none
if veritysetup verify --root-hash-file="$work/meta/roothash" "$work/root.img" "$work/meta/root.verity" 2>/dev/null; then
    echo 'Failed to detect modified data' >&2
    exit 1
fi
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Tungral Test/' \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log"
kernel=${1:?kernel}
# The builder only lists the initrd. Empty files stand in for the verity support that a
# test host's initrd may lack. The images are not booted.
segment() {
    local dir=$work/$1.d item
    shift
    for item in "$@"; do
        mkdir -p "$dir/$(dirname "$item")"
        touch "$dir/$item"
    done
    (cd "$dir" && find . -mindepth 1 | cpio -o -H newc --quiet)
}
verity=usr/lib/systemd/systemd-veritysetup
generator=usr/lib/systemd/system-generators/systemd-veritysetup-generator
segment verity "$verity" "$generator" > "$work/initrd"
cat "${2:?initrd}" >> "$work/initrd"
segment none init > "$work/plain-initrd"
segment half init "$verity" > "$work/half-initrd"
build() {
    scripts/build-uki.sh "$@" "$work/key.pem" "$work/cert.pem" "$work/out.efi" > "$work/build.log" 2>&1
}
# Neither image may be signed with the word in the file or passed as an unlisted argument.
rejected() {
    local mode
    for mode in normal recovery; do
        local options=()
        if [[ $mode == recovery ]]; then options=(--recovery); fi
        if build "${options[@]}" "$kernel" "$work/initrd" "$1" || [[ -e $work/out.efi ]]; then
            echo "A $mode image was signed with: $2" >&2
            exit 1
        fi
    done
}
line=$(<"$work/meta/cmdline-root")
for word in init=/bin/sh rdinit=/bin/sh rd.break rd.break=pre-mount break break=premount rd.shell rd.shell=1 \
    systemd.debug_shell=1 rd.systemd.debug-shell SYSTEMD_SULOGIN_FORCE=1 systemd.setenv=SYSTEMD_SULOGIN_FORCE=1 \
    systemd.unit=rescue.target single mitigations=off nopti lockdown=none lockdown=integrity lsm=lockdown,yama \
    lsm=landlock,yama,apparmor panic=30 panic=0 init-on-free=0 apparmor=0 systemd.verity=0 \
    systemd.verity_root_options=ignore-corruption sysctl.kernel.yama.ptrace_scope=0 root=/dev/sda2 -- \
    'x="a b"' "x='a'" 'x=a\b'; do
    printf '%s %s\n' "$line" "$word" > "$work/bad"
    rejected "$work/bad" "$word"
    printf '%s\n' "$line" > "$work/bad"
    for mode in normal recovery; do
        options=(--unlisted-argument "$word")
        if [[ $mode == recovery ]]; then options+=(--recovery); fi
        if build "${options[@]}" "$kernel" "$work/initrd" "$work/bad" || [[ -e $work/out.efi ]]; then
            echo "A $mode image was signed with --unlisted-argument $word" >&2
            exit 1
        fi
    done
done
for word in rd.timeout rd.timeout=0 rd.timeout=-1 rd.timeout=5m; do
    printf '%s %s\n' "$line" "$word" > "$work/bad"
    rejected "$work/bad" "$word"
done
printf '%s console=ttyS0\n' "$line" > "$work/bad"
rejected "$work/bad" console=ttyS0
grep -q -- --unlisted-argument "$work/build.log"
printf '%s\n' "${line/roothash=/roothash=0}" > "$work/bad"
rejected "$work/bad" 'a short or long roothash'
for initrd in "$work/plain-initrd" "$work/half-initrd"; do
    if build "$kernel" "$initrd" "$work/meta/cmdline-root" || [[ -e $work/out.efi ]]; then
        echo 'An image was signed with an initrd that lacks verity support' >&2
        exit 1
    fi
    grep -q 'no verity support' "$work/build.log"
done
printf '%s\n' "$line root=/dev/mapper/root systemd.verity_root_data=/dev/vda systemd.verity_root_hash=/dev/vdb" \
    'rd.luks.uuid=0 rootfstype=ext4 rootflags=noatime rootwait quiet rd.timeout=300' > "$work/listed"
build --unlisted-argument console=ttyS0 --unlisted-argument lsm=landlock,lockdown,yama,apparmor,bpf \
    "$kernel" "$work/initrd" "$work/listed"
objcopy --dump-section .cmdline="$work/listed-flags" "$work/out.efi" "$work/listed-copy.efi"
grep -aq 'rootwait quiet rd.timeout=300 console=ttyS0 lsm=landlock,lockdown,yama,apparmor,bpf slab_nomerge' "$work/listed-flags"
rm "$work/out.efi"
scripts/build-uki.sh "$kernel" "$work/initrd" "$work/meta/cmdline-root" "$work/key.pem" "$work/cert.pem" "$work/test.efi"
objcopy --dump-section .cmdline="$work/flags" "$work/test.efi" "$work/copy.efi"
grep -aFq "$(<"$work/meta/roothash")" "$work/flags"
baseline=$(paste -sd ' ' configs/kernel/cmdline-tungral.txt)
grep -aFq "$baseline" "$work/flags"
if grep -aq tungral.recovery= "$work/flags"; then exit 1; fi
for word in panic=0 rd.shell=0 rd.emergency=halt; do
    [[ " $(tr -d '\0' < "$work/flags") " == *" $word"[[:space:]]* ]]
done
scripts/build-uki.sh --recovery "$kernel" "$work/initrd" "$work/meta/cmdline-root" "$work/key.pem" "$work/cert.pem" "$work/recovery.efi"
objcopy --dump-section .cmdline="$work/recovery-flags" "$work/recovery.efi" "$work/recovery-copy.efi"
grep -aFq "$baseline tungral.recovery=1 systemd.unit=tungral-recovery.target" "$work/recovery-flags"
grep -aFq "$(<"$work/meta/roothash")" "$work/recovery-flags"
echo 'Normal and recovery UKIs and dm-verity OK (test images)'
