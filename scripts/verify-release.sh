#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Accepts a release directory only with a signature of the named key over exactly its files.
set -euo pipefail
export LC_ALL=C
usage='Usage: verify-release.sh directory full-fingerprint version [revision]'
[[ $# -ge 3 && $# -le 4 ]] || { echo "$usage" >&2; exit 2; }
fail() { echo "Refused: $*" >&2; exit 1; }
fingerprint=${2//[[:space:]]/}
fingerprint=${fingerprint^^}
[[ $fingerprint =~ ^([0-9A-F]{40}|[0-9A-F]{64})$ ]] || fail 'give the full fingerprint, not a key ID or name'
version=$3
cd -- "$1"
for marker in DRY-RUN TEST-RELEASE UNSIGNED; do
    [[ ! -e $marker ]] || fail "the directory is marked $marker"
done
[[ -f SHA256SUMS && -f SHA256SUMS.asc ]] || fail 'SHA256SUMS or SHA256SUMS.asc is missing'
status=$(gpg --batch --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS 2>/dev/null) || fail 'the signature is not valid'
[[ $(grep -c '^\[GNUPG:\] GOODSIG ' <<<"$status") == 1 && $(grep -c '^\[GNUPG:\] VALIDSIG ' <<<"$status") == 1 ]] ||
    fail 'no single good signature of a current key'
read -r -a valid <<<"$(grep '^\[GNUPG:\] VALIDSIG ' <<<"$status")"
[[ ${valid[2]} == "$fingerprint" || ${valid[-1]} == "$fingerprint" ]] || fail 'signed by another key'
listed=$(sed -E 's/^[0-9a-f]{64} [ *]//' SHA256SUMS | sort)
present=$(find . -mindepth 1 ! -name SHA256SUMS ! -name SHA256SUMS.asc ! -name SHA256SUMS.sig -printf '%P\n' | sort)
[[ $listed == "$present" ]] || fail "the files differ from the list: $(diff <(echo "$listed") <(echo "$present") | grep '^[<>]' | tr '\n' ' ')"
[[ -z $(find . -mindepth 1 ! -type f -print -quit) ]] || fail 'there is an entry that is not a regular file'
sha256sum --check --strict --quiet SHA256SUMS || fail 'a file was changed'
# The signed names and revision tell an earlier release apart from the expected one.
[[ -f tungral-$version-source.tar.gz ]] || fail "this is not version $version"
if [[ $# == 4 ]]; then [[ $(cat REVISION) == "$4" ]] || fail 'this is another revision'; fi
echo "Verified version $version, revision $(cat REVISION), signed by $fingerprint"
