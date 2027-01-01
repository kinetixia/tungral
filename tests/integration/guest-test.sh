#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
usage() {
    cat >&2 <<'USAGE'
Usage: guest-test.sh WORK [--require-all] [CASE]...

Builds this source tree and the guest disks, then runs the guest cases. Run as an ordinary user.
sudo builds the tree and the disks. RUNSC and the Rust variables of guest-image.sh and
guest-run.py apply.
USAGE
    exit 2
}
(( $# )) || usage
here=$(cd "$(dirname "$0")" && pwd)
src=${here%/tests/integration}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$src/target} BPF_BUILD=${BPF_BUILD:-$src/ebpf/build}
mkdir -p "$1"
work=$(realpath "$1")
shift
cargo build --locked --release --workspace --manifest-path "$src/Cargo.toml"
make -C "$src/ebpf" BUILD="$BPF_BUILD"
as_root=()
(( EUID == 0 )) || as_root=(sudo "RUNSC=${RUNSC:-}")
"${as_root[@]}" "$here/guest-image.sh" tree guest "$work"
"${as_root[@]}" "$here/guest-image.sh" disk "$work" "$CARGO_TARGET_DIR" "$BPF_BUILD"
exec python3 -I "$here/guest-run.py" "$work" "$@"
