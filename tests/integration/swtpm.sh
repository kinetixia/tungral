#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# For testing only. Send every TPM command to a dedicated emulator.
set -euo pipefail
bin=$(realpath "${1:?specify the path to tungral}")
work=$(mktemp -d)
export GNUPGHOME=$work/gnupg
export TPM2TOOLS_TCTI="swtpm:path=$work/test.sock"
mkdir -m 700 "$GNUPGHOME"
cd "$work"
swtpm socket --tpm2 --tpmstate dir="$work" --ctrl type=unixio,path="$work/test.sock.ctrl" \
    --server type=unixio,path="$work/test.sock" --flags not-need-init 2>swtpm.log &
pid=$!
cleanup() {
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    gpgconf --kill gpg-agent
    rm -rf -- "$work"
}
trap cleanup EXIT
for _ in {1..100}; do [[ -S test.sock ]] && break; sleep .03; done
[[ -S test.sock ]]
tpm2_startup -c
tpm2_createek -Q -G rsa -c primary.ctx
tpm2_createak -Q -C primary.ctx -G rsa -g sha256 -s rsassa -c ak.ctx -u ak.pem -f pem
tpm2_flushcontext -t
tpm2_evictcontrol -Q -C o -c ak.ctx 0x81010002
tpm2_pcrread -Q -o pcr.bin sha256:0,2,4,7,11,12
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Test TPM <test@example.invalid>' ed25519 sign 1d
gpg --export > trusted.gpg
sha256sum ak.pem pcr.bin > manifest
gpg --batch --detach-sign manifest
"$bin" attest --swtpm "$work/test.sock" --trust "$work" | grep -qw simulated
grep -Fq '"state":"simulated"' "$work/test.sock.tungral.json"
grep -Fq '"verified":true' "$work/test.sock.tungral.json"
reject() {
    if "$bin" attest --swtpm "$work/test.sock" --trust "$work" > /dev/null 2>&1; then
        echo 'Unexpected attestation success' >&2
        exit 1
    fi
}
echo 'x' >> manifest
reject
sha256sum ak.pem pcr.bin > manifest
printf '\n' >> ak.pem
reject
tpm2_readpublic -Q -c 0x81010002 -f pem -o ak.pem
"$bin" attest --swtpm "$work/test.sock" --trust "$work"
tpm2_pcrextend "11:sha256=$(printf test | sha256sum | cut -d' ' -f1)"
reject
grep -Fq '"verified":false' "$work/test.sock.tungral.json"
echo 'swtpm OK (test only)'
