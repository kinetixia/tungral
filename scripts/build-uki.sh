#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
umask 077
usage() {
    echo "Usage: $0 [--recovery] [--signed-pcr PRIVATE PUBLIC] [--unlisted-argument ARG]... kernel initrd cmdline-root key.pem certificate.pem output.efi" >&2
    exit 2
}
refuse() {
    echo "$1" >&2
    exit 2
}
recovery=false
pcr=()
unlisted=()
while [[ ${1:-} == --* ]]; do
    case $1 in
        --recovery) recovery=true; shift ;;
        --signed-pcr)
            (( $# >= 3 )) || usage
            pcr=(--pcr-private-key="$2" --pcr-public-key="$3" --pcr-banks=sha256 --phases=enter-initrd)
            shift 3 ;;
        --unlisted-argument) (( $# > 1 )) || usage; unlisted+=("$2"); shift 2 ;;
        *) usage ;;
    esac
done
(( $# == 6 )) || usage
[[ ! -e $6 ]] || { echo 'Output file already exists' >&2; exit 1; }
config=$(dirname "$0")/../configs/kernel/cmdline-tungral.txt
if [[ ! -f $config ]]; then config=/usr/local/share/tungral/configs/kernel/cmdline-tungral.txt; fi
# Join the memory, isolation and CPU mitigation groups into one UKI command line.
flags=$(<"$config")
flags=${flags//$'\n'/ }

# The kernel, systemd and the initramfs scripts split quotes, escapes and non-ASCII
# characters differently, so only plain words are signed.
plain() {
    local LC_ALL=C
    # shellcheck disable=SC2101
    [[ $1 != *[^[:graph:]$' \t\n']* && $1 != *[\"\'\\]* ]]
}

# Parameters that open a shell, run other programs or switch a protection off. They
# are refused with and without --unlisted-argument.
forbidden() {
    local word=$1 name value
    name=${word%%=*}
    name=${name//-/_}
    value=
    if [[ $word == *=* ]]; then value=${word#*=}; fi
    [[ $word != -* && $word != *SYSTEMD_SULOGIN_FORCE* ]] || return 0
    case $name in
        single | rescue | emergency | s | S | b | [1-5]) return 0 ;;
        init | rdinit | break | rd.break | rd.shell | rd.emergency | rd.cmdline) return 0 ;;
        systemd.debug_shell | rd.systemd.debug_shell | systemd.break | rd.systemd.break) return 0 ;;
        systemd.confirm_spawn | rd.systemd.confirm_spawn) return 0 ;;
        systemd.unit | systemd.wants | systemd.mask | systemd.run | systemd.setenv) return 0 ;;
        rd.systemd.unit | rd.systemd.wants | rd.systemd.mask | rd.systemd.run | rd.systemd.setenv) return 0 ;;
        systemd.set_credential* | rd.systemd.set_credential*) return 0 ;;
        tungral.recovery | sysctl.* | security | kgdboc | kgdbwait | kgdbdbgp | sysrq_always_enabled) return 0 ;;
        mitigations | nopti | nospectre_v1 | nospectre_v2 | nospectre_bhb | nospec_store_bypass_disable) return 0 ;;
        noibrs | noibpb | nokaslr | nosmap | nosmep | noexec | norandmaps) return 0 ;;
    esac
    case $name in
        apparmor | module.sig_enforce | enforcing | systemd.verity | rd.systemd.verity)
            [[ $value == @(0|no|n|false|f|off) ]] ;;
        kpti | ssbd | spectre_v2_user | spectre_bhi | tsx_async_abort | mmio_stale_data | retbleed | srbds | \
            gather_data_sampling | reg_file_data_sampling | spec_rstack_overflow | indirect_target_selection | \
            tsa | vmscape | kvm.nx_huge_pages | hardened_usercopy | ima_appraise | intel_iommu | amd_iommu)
            [[ $value == @(0|off|force-off) ]] ;;
        iommu) [[ $value == @(off|pt) ]] ;;
        vsyscall) [[ $value != none && $value != xonly ]] ;;
        debugfs) [[ $value != off ]] ;;
        systemd.verity_root_options | systemd.verity_usr_options) [[ ,$value, == *,ignore[-_]corruption,* ]] ;;
        lsm)
            local module
            for module in landlock yama apparmor bpf; do
                [[ ,$value, == *,$module,* ]] || return 0
            done
            return 1 ;;
        *) return 1 ;;
    esac
}

listed() {
    local name=${1%%=*}
    name=${name//-/_}
    case $name in
        root | roothash | rootflags | rootfstype | rootdelay | rd.lvm.lv | rd.lvm.vg) [[ $1 == *=* ]] ;;
        ro | rootwait | quiet) [[ $1 != *=* ]] ;;
        rd.timeout) [[ $1 =~ ^rd\.timeout=[1-9][0-9]*$ ]] ;;
        systemd.verity_* | rd.luks.*) return 0 ;;
        *) return 1 ;;
    esac
}

baseline_key() {
    local name=${1%%=*} flag key
    for flag in $flags; do
        key=${flag%%=*}
        [[ ${name//-/_} != "${key//-/_}" ]] || return 0
    done
    return 1
}

check() {
    [[ $1 != -- ]] || refuse 'Refused: -- would pass the hardening baseline to init'
    ! forbidden "$1" || refuse "Refused boot argument: $1"
    ! baseline_key "$1" || refuse "Refused boot argument, the hardening baseline already sets it: $1"
}

source_line=$(<"$3")
plain "$source_line" || refuse 'Quotes, backslashes, control and non-ASCII characters are refused in the command line file'
read -ra words <<< "${source_line//$'\n'/ }"
roothashes=0
for word in "${words[@]}"; do
    check "$word"
    listed "$word" || refuse "Unlisted boot argument: $word. Remove it, or pass --unlisted-argument '$word' after reviewing it."
    case $word in
        roothash=*)
            [[ $word =~ ^roothash=[0-9a-fA-F]{64}$ ]] || refuse 'A SHA-256 roothash is required'
            roothashes=$((roothashes + 1)) ;;
        root=*) [[ $word == root=/dev/mapper/root ]] || refuse "Refused boot argument: $word. The verity root is /dev/mapper/root." ;;
    esac
done
(( roothashes == 1 )) || refuse 'A SHA-256 roothash is required'
[[ " ${words[*]} " == *" ro "* ]] || refuse 'The command line file must contain ro'
for word in "${unlisted[@]}"; do
    if [[ -z $word || $word == *[[:space:]]* ]] || ! plain "$word"; then refuse "Not a single plain boot argument: $word"; fi
    check "$word"
    [[ ${word%%=*} != @(root|roothash) ]] || refuse "Set ${word%%=*} in the command line file"
    words+=("$word")
done
if [[ $recovery == true ]]; then
    flags+=" tungral.recovery=1 systemd.unit=tungral-recovery.target"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# An initramfs without the systemd verity generator ignores roothash= and mounts the root unverified.
lister=$(command -v lsinitramfs || command -v lsinitrd) ||
    { echo 'lsinitramfs or lsinitrd is required to check the initrd for verity support' >&2; exit 1; }
"$lister" "$2" > "$work/initrd.list" || { echo "Cannot list the initrd: $2" >&2; exit 1; }
for part in systemd-veritysetup 'system-generators/systemd-veritysetup-generator'; do
    grep -qE "(^|[ /])lib/systemd/$part\$" "$work/initrd.list" || {
        echo "The initrd has no verity support: lib/systemd/$part is missing. Such an image would ignore roothash= and boot unverified." >&2
        echo 'With dracut, add the systemd-veritysetup module and rebuild the initrd.' >&2
        exit 1
    }
done

ukify build "${pcr[@]}" --stub="${UKI_STUB:-/usr/lib/systemd/boot/efi/linuxx64.efi.stub}" --linux="$1" --initrd="$2" \
    --cmdline="${words[*]} $flags" --secureboot-private-key="$4" --secureboot-certificate="$5" --output="$work/uki.efi"
sbverify --cert "$5" "$work/uki.efi"
install -m644 "$work/uki.efi" "$6"
