#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Debian 13 test trees and guest disks from pinned packages.
#
# guest-image.sh lock [SET]...         write guest-packages/SET.lock from the signed Debian indexes
# guest-image.sh tree SET WORK         download, verify and install SET.lock into WORK/SET
# guest-image.sh disk WORK TARGET BPF  disks for guest-run.py in WORK/disk, from WORK/guest
#
# TARGET is a CARGO_TARGET_DIR with release/ binaries of this source tree, BPF its eBPF build.
# tree and disk need root, debootstrap and curl, run in a private mount namespace and write only
# below WORK. The gVisor package is the one guest.lock pins. RUNSC names a local copy of it, or
# "none" to build disks without gVisor.
# lock uses KEYRING, default the archive keyring of the host.
set -euo pipefail
umask 022
here=$(cd "$(dirname "$0")" && pwd)
src=${here%/tests/integration}
# shellcheck source-path=SCRIPTDIR source=guest-lib.sh
. "$here/guest-lib.sh"
usage() { sed -n '3,/^set /{/^set /!p}' "$0" >&2; exit 2; }
die() { echo "guest-image: $*" >&2; exit 1; }
packages=$here/guest-packages
mirror=https://deb.debian.org

lock() {
    local keyring=${KEYRING:-} set work file
    for file in /usr/share/keyrings/debian-archive-keyring.{pgp,gpg}; do
        [[ -n $keyring || ! -e $file ]] || keyring=$file
    done
    [[ -r $keyring ]] || die 'no Debian archive keyring, set KEYRING'
    (( $# )) || set -- guest boot
    for set; do
        [[ -f $packages/$set.list ]] || die "no list for $set"
        work=$(mktemp -d)
        mkdir -p "$work"/{state/lists/partial,cache/archives/partial,etc/apt.conf.d,etc/preferences.d,etc/sources.list.d,etc/trusted.gpg.d}
        : > "$work/status"
        cat > "$work/apt.conf" <<APT
Dir::State "$work/state";
Dir::State::status "$work/status";
Dir::Cache "$work/cache";
Dir::Etc "$work/etc";
APT::Architecture "amd64";
APT::Architectures "amd64";
APT::Sandbox::User "root";
APT::Install-Recommends "false";
Acquire::Languages "none";
APT
        printf 'deb [signed-by=%s] %s/%s main\n' "$keyring" "$mirror" 'debian trixie' "$keyring" "$mirror" \
            'debian trixie-updates' "$keyring" "$mirror" 'debian-security trixie-security' > "$work/etc/sources.list"
        export APT_CONFIG=$work/apt.conf
        # A signature or download failure must end the run, not leave an older index in use.
        apt-get update -qq -o APT::Update::Error-Mode=any
        local wanted required
        required=$(apt-cache dumpavail | awk '/^Package:/ { p = $2 } /^(Priority: required|Essential: yes)$/ { print p }' | sort -u)
        wanted=$(sed '/^#/d' "$packages/$set.list")
        # shellcheck disable=SC2086
        apt-get -s install $required $wanted apt > "$work/simulated"
        # shellcheck disable=SC2086
        apt-get -y --print-uris -o Acquire::ForceHash=SHA256 install $required $wanted apt > "$work/uris"
        unset APT_CONFIG
        {
            echo '# SPDX-License-Identifier: MPL-2.0'
            echo "# Written by guest-image.sh lock $set. Columns: package, version, SHA-256, URL."
            echo "# snapshot $(date -u +%Y%m%dT%H%M%SZ)"
            awk 'FNR == NR { if ($1 == "Inst") { v = $0; sub(/^[^(]*\(/, "", v); sub(/ .*/, "", v); version[$2] = v }; next }
                /^\047/ {
                    url = $1; gsub(/\047/, "", url); name = $2; sub(/_.*/, "", name)
                    if ($4 !~ /^SHA256:/ || !(name in version)) { print "unexpected: " $0 > "/dev/stderr"; bad = 1; next }
                    print name, version[name], substr($4, 8), url; delete version[name]
                }
                END { for (name in version) { print "no download for " name > "/dev/stderr"; bad = 1 }; exit bad }' \
                "$work/simulated" "$work/uris" | LC_ALL=C sort
            # The runsc pin is kept by hand: version, SHA-256 and URL of its Debian package.
            if [[ -f $packages/$set.lock ]]; then grep '^@runsc ' "$packages/$set.lock" || true; fi
        } > "$work/lock"
        mv "$work/lock" "$packages/$set.lock"
        chmod 644 "$packages/$set.lock"
        rm -rf -- "${work:?}"
        echo "$set: $(grep -cv '^[#@]' "$packages/$set.lock") packages"
    done
}

# One pinned package. A version that left the mirror is looked for in the archive of old packages.
fetch() { # debs name version sha256 url stamp
    local file=$1/${5##*/} old
    if [[ -f $file ]] && echo "$4  $file" | sha256sum --check --status; then return; fi
    old=${5#"$mirror"/}
    old=https://snapshot.debian.org/archive/${old%%/*}/$6/${old#*/}
    if ! curl -fsSL --retry 3 --max-time 600 -o "$file" "$5" &&
        ! curl -fsSL --retry 1 --max-time 600 -o "$file" "$old" 2>/dev/null; then
        rm -f "$file"
        echo "guest-image: $2=$3 is not available from $5 or the snapshot archive" >&2
        return 1
    fi
    echo "$4  $file" | sha256sum --check --status || { echo "guest-image: $2=$3 has another SHA-256 than pinned" >&2; return 1; }
}

tree() {
    local set=$1 work repo root stamp sum url file index
    lockfile=$packages/$set.lock
    [[ -f $lockfile ]] || die "no lock for $set"
    mkdir -p "$2"
    work=$(realpath "$2")
    root=$work/$set repo=$work/$set.repo
    stamp=$(awk '$2 == "snapshot" { print $3 }' "$lockfile")
    if [[ -d $root && -f $root.complete ]] && cmp -s "$root.complete" "$lockfile"; then
        echo "$root already matches $set.lock"
        return
    fi
    rm -rf -- "${root:?}" "${repo:?}" "${root:?}.complete"
    mkdir -p "$work/debs" "$repo/pool" "$repo/dists/trixie/main/binary-amd64"
    export mirror
    export -f fetch
    # shellcheck disable=SC2016
    grep -v '^[#@]' "$lockfile" | xargs -P 6 -n 4 bash -c 'fetch "$0" "$2" "$3" "$4" "$5" "$1"' "$work/debs" "$stamp" ||
        die 'not every pinned package could be fetched, nothing else is installed in their place'
    index=$repo/dists/trixie/main/binary-amd64/Packages
    while read -r _ _ sum url; do
        file=${url##*/}
        ln -f "$work/debs/$file" "$repo/pool/$file"
        dpkg-deb -f "$repo/pool/$file"
        printf 'Filename: pool/%s\nSize: %s\nSHA256: %s\n\n' "$file" "$(stat -c %s "$repo/pool/$file")" "$sum"
    done < <(grep -v '^[#@]' "$lockfile") > "$index"
    gzip -nkf "$index"
    {
        printf 'Origin: Debian\nSuite: trixie\nCodename: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n'
        for file in "$index" "$index.gz"; do
            printf ' %s %s %s\n' "$(sha256sum < "$file" | cut -d' ' -f1)" "$(stat -c %s "$file")" "${file#"$repo"/dists/trixie/}"
        done
    } > "$repo/dists/trixie/Release"
    # The local repository has no signature. Every file in it was checked against the lock above.
    debootstrap --variant=minbase --arch=amd64 --no-check-gpg trixie "$root" "file://$repo" > "$work/$set.debootstrap.log" 2>&1 ||
        die "debootstrap failed, see $work/$set.debootstrap.log"
    tree_mounts "$root"
    mount --bind "$repo" "$root/mnt"
    printf '#!/bin/sh\nexit 101\n' > "$root/usr/sbin/policy-rc.d"
    chmod 755 "$root/usr/sbin/policy-rc.d"
    echo 'deb [trusted=yes] file:/mnt trixie main' > "$root/etc/apt/sources.list"
    # shellcheck disable=SC2046
    { chroot "$root" apt-get update &&
        DEBIAN_FRONTEND=noninteractive chroot "$root" apt-get -y --no-install-recommends install \
            $(awk '!/^[#@]/ { print $1 "=" $2 }' "$lockfile"); } > "$work/$set.apt.log" 2>&1 ||
        die "installation failed, see $work/$set.apt.log"
    # shellcheck disable=SC2016
    diff <(awk '!/^[#@]/ { print $1, $2 }' "$lockfile" | LC_ALL=C sort) \
        <(chroot "$root" dpkg-query -W -f='${db:Status-Status} ${Package} ${Version}\n' |
            awk '$1 == "installed" { print $2, $3 }' | LC_ALL=C sort) > "$work/$set.diff" ||
        die "the installed packages differ from the lock, see $work/$set.diff"
    chroot "$root" apt-get clean
    rm -f "$root/usr/sbin/policy-rc.d" "$root/etc/apt/sources.list"
    rm -rf -- "${root:?}/var/lib/apt/lists" "${repo:?}"
    mkdir -p "$root/var/lib/apt/lists/partial"
    tree_unmounts "$root"
    cp "$lockfile" "$root.complete"
    echo "built $root"
}

disk() {
    local work target bpf stage out version sum url runsc
    work=$(realpath "$1") target=$(realpath "$2") bpf=$(realpath "$3")
    [[ -f $work/guest.complete ]] || die "run: guest-image.sh tree guest $1"
    cmp -s "$work/guest.complete" "$packages/guest.lock" || die 'the tree is older than guest.lock, build it again'
    [[ -x $target/release/tungral && -f $bpf/tungral_lsm.bpf.o ]] || die 'build the release binaries and eBPF first'
    stage=$work/stage out=$work/disk
    rm -rf -- "${stage:?}" "${out:?}"
    mkdir -p "$out"
    cp -a "$work/guest" "$stage"
    chmod 755 "$stage"
    chroot "$stage" useradd -m -u 1000 -U -s /bin/bash -G audio,video,render,input alice
    echo 'alice:alice' | chroot "$stage" chpasswd
    chroot "$stage" getent group kvm > /dev/null || chroot "$stage" groupadd -r kvm
    chroot "$stage" usermod -aG kvm alice
    echo 'original home content' > "$stage/home/alice/original.txt"
    chown 1000:1000 "$stage/home/alice/original.txt"
    install -Dm755 "$here/guest-agent.py" "$stage/usr/libexec/tgtest/agent.py"
    printf '[Unit]\nDescription=Test command channel\nAfter=basic.target\n[Service]\nExecStart=/usr/bin/python3 -I /usr/libexec/tgtest/agent.py\nTimeoutStopSec=15\n[Install]\nWantedBy=multi-user.target\n' \
        > "$stage/etc/systemd/system/tgagent.service"
    mkdir -p "$stage/etc/systemd/system/multi-user.target.wants" "$stage/var/log/journal" "$stage/mnt/share"
    ln -sfn ../tgagent.service "$stage/etc/systemd/system/multi-user.target.wants/tgagent.service"
    mask_units "$stage" NetworkManager-wait-online.service serial-getty@ttyS1.service ssh.service
    : > "$stage/etc/fstab"
    echo tgguest > "$stage/etc/hostname"
    echo 0123456789abcdef0123456789abcdef > "$stage/etc/machine-id"
    install -Dm755 "$here/guest.sh" "$stage/usr/bin/guest.sh"
    install -Dm755 "$here/desktop.sh" "$stage/usr/bin/desktop.sh"
    install -Dm644 "$here/sandbox.py" "$stage/usr/libexec/tgtest/sandbox.py"
    cc -O1 -static -Wall -Wextra -Werror "$here/guest-probe.c" -o "$stage/usr/bin/guest-probe"
    cc -O1 -static -Wall -Wextra -Werror "$here/lsm.c" -o "$stage/usr/bin/probe"
    cc -O1 -shared -fPIC -Wall -Wextra -Werror -DCHECK_CALLER "$here/lsm.c" -o "$stage/usr/libexec/tgtest/caller.so"
    runsc=none
    if [[ ${RUNSC:-} != none ]]; then
        read -r _ version sum url < <(grep '^@runsc ' "$packages/guest.lock") || die 'guest.lock pins no runsc'
        if [[ -z ${RUNSC:-} ]]; then
            # Kept by version: every release has the same file name.
            RUNSC=$work/debs/runsc_$version.deb
            if ! echo "$sum  $RUNSC" | sha256sum --check --status 2>/dev/null; then
                curl -fsSL --retry 3 --max-time 600 -o "$RUNSC" "$url" ||
                    die "runsc $version is not available from $url. Give a copy as RUNSC, or RUNSC=none to skip gVisor"
            fi
        fi
        # The whole package: runsc starts helper programs from gvisor-bin/ next to it.
        echo "$sum  $RUNSC" | sha256sum --check --status || die "RUNSC is not the pinned runsc $version package"
        dpkg-deb -x "$RUNSC" "$stage"
        runsc=$version
    fi
    # base: Debian only, for the live installation. test: with a staged installation of this tree.
    truncate -s 8G "$out/base.raw"
    mke2fs -q -F -t ext4 -d "$stage" "$out/base.raw"
    qemu-img convert -c -O qcow2 -o compression_type=zstd "$out/base.raw" "$out/base.qcow2"
    rm -f "$out/base.raw"
    DESTDIR=$stage CARGO_TARGET_DIR=$target BPF_BUILD=$bpf bash "$src/scripts/install.sh" > "$out/install.log" 2>&1 ||
        die "staged installation failed, see $out/install.log"
    # A staged install creates no accounts.
    chroot "$stage" systemd-sysusers /usr/lib/sysusers.d/tungral.conf >> "$out/install.log" 2>&1
    truncate -s 8G "$out/test.raw"
    mke2fs -q -F -t ext4 -d "$stage" "$out/test.raw"
    version=$(basename "$(echo "$stage"/boot/vmlinuz-*)")
    cp "$stage/boot/$version" "$out/vmlinuz"
    cp "$stage/boot/initrd.img-${version#vmlinuz-}" "$out/initrd.img"
    printf '{"kernel":"%s","runsc":"%s","lock_sha256":"%s"}\n' "${version#vmlinuz-}" "$runsc" \
        "$(sha256sum < "$work/guest.complete" | cut -d' ' -f1)" > "$out/features.json"
    rm -rf -- "${stage:?}"
    echo "built $out"
}

case ${1:-} in
    lock) shift; lock "$@" ;;
    tree | disk)
        [[ $EUID == 0 ]] || die "$1 needs root"
        [[ -n ${TG_PRIVATE_MOUNTS:-} ]] || exec env TG_PRIVATE_MOUNTS=1 unshare --mount --propagation private bash "$0" "$@"
        if [[ $1 == tree ]]; then
            [[ $# == 3 ]] || usage
            tree "$2" "$3"
        else
            [[ $# == 4 ]] || usage
            disk "$2" "$3" "$4"
        fi ;;
    *) usage ;;
esac
