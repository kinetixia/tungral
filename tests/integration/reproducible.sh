#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Two release builds of HEAD from different directories and environments must give equal files.
# Run as root, the second build is made by another user ID, for which no account is created.
set -euo pipefail
work=$(realpath -m "${1:?specify a new working directory}")
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -m 755 -- "$work"
git clone -q --no-hardlinks "$root" "$work/first"
git clone -q --no-hardlinks "$root" "$work/second-with-a-longer-name"
mkdir "$work/tmp-b" "$work/home-b"
(umask 022 && env TZ=UTC LANG=C.UTF-8 "$work/first/scripts/release.sh" --unsigned "$work/a")
second=(TZ=Pacific/Kiritimati LANG=POSIX LC_COLLATE=C.UTF-8 USER=other LOGNAME=other TMPDIR="$work/tmp-b")
release=("$work/second-with-a-longer-name/scripts/release.sh" --unsigned "$work/home-b/b")
if [[ $(id -u) == 0 ]]; then
    id=61234
    if getent passwd "$id" >/dev/null; then echo "User ID $id is taken" >&2; exit 1; fi
    # That user cannot read the home of root: it gets copies of the toolchain and the registry.
    cp -a "$(rustc --print sysroot)" "$work/toolchain"
    mkdir "$work/cargo-b"
    cp -a "${CARGO_HOME:-$HOME/.cargo}/registry" "$work/cargo-b/"
    chown -R "$id:$id" "$work/second-with-a-longer-name" "$work/tmp-b" "$work/home-b" "$work/cargo-b"
    chmod -R a+rX "$work/toolchain"
    (cd "$work/home-b" && umask 077 && setpriv --reuid="$id" --regid="$id" --clear-groups env -i "${second[@]}" \
        HOME="$work/home-b" CARGO_HOME="$work/cargo-b" CARGO_NET_OFFLINE=true \
        CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(nproc)}" PATH="$work/toolchain/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        "${release[@]}")
    tested="user ID $(id -u) and user ID $id"
else
    (umask 077 && env "${second[@]}" "${release[@]}")
    tested="one user ID ($(id -u)) with another USER, not a second account"
fi
if diff -r "$work/a" "$work/home-b/b"; then
    echo "Reproducible: every file is equal. Tested: $tested"
else
    echo "The two builds differ. Tested: $tested" >&2
    exit 1
fi
