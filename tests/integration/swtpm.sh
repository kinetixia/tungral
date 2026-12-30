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

# A baseline collected over two boots of the emulator covers PCR 13 and 15.
reboot() {
    tpm2_shutdown -c
    kill "$pid"
    wait "$pid" || true
    rm -f test.sock test.sock.ctrl
    swtpm socket --tpm2 --tpmstate dir="$work" --ctrl type=unixio,path="$work/test.sock.ctrl" \
        --server type=unixio,path="$work/test.sock" --flags not-need-init 2>>swtpm.log &
    pid=$!
    for _ in {1..100}; do [[ -S test.sock ]] && break; sleep .03; done
    tpm2_startup -c
}
collect() { "$bin" attest --swtpm "$work/test.sock" --baseline "$work/new"; }
reboot
collect | grep -q 'First reading'
if collect >/dev/null 2>&1; then echo 'Second step accepted without a reboot' >&2; exit 1; fi
reboot
collect | grep -q 'Baseline ready'
grep -qx 'sha256:0,2,4,7,11,12,13,15' new/pcr.list
# The attestation service reads the baseline under its own account.
for name in ak.pem pcr.bin pcr.list manifest; do
    [[ $(stat -c %a "new/$name") == 644 ]] || { echo "new/$name is not readable by the service" >&2; exit 1; }
done
cp trusted.gpg new/
gpg --batch --detach-sign new/manifest
attest_new() { "$bin" attest --swtpm "$work/test.sock" --trust "$work/new" >/dev/null 2>&1; }
attest_new
cp new/pcr.list list
# Narrowing or removing the selection, with or without matching values, breaks the signature binding.
echo 'sha256:0,2,4,7,11,12' > new/pcr.list
if attest_new; then echo 'Accepted a narrowed selection' >&2; exit 1; fi
rm new/pcr.list
if attest_new; then echo 'Accepted a removed selection' >&2; exit 1; fi
cp list new/pcr.list
attest_new
for pcr in 13 15; do
    reboot
    attest_new
    tpm2_pcrextend "$pcr:sha256=$(printf test | sha256sum | cut -d' ' -f1)"
    if attest_new; then echo "Accepted a changed PCR $pcr" >&2; exit 1; fi
done
echo 'swtpm OK (test only)'
