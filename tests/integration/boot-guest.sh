#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Runs as a service inside the guest of boot-qemu.sh. Result lines start with "TG|".
set -u
exec >/dev/console 2>&1
say() { echo "TG| $*"; }
export TPM2TOOLS_TCTI=device:/dev/tpmrm0
state=/var/lib/tgstate
phase=$(($(cat $state/phase 2>/dev/null || echo 0) + 1))
echo "$phase" > $state/phase
sync
t=/usr/local/bin/tungral
json() {
    python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[k]
print(json.dumps(v,separators=(",",":")))' "$1"
}
audit_rows() {
    $t audit | python3 -c 'import json,sys
def walk(v):
    if isinstance(v,dict):
        name=v.get("control") or v.get("id")
        if name in sys.argv[1:]: print("TG| audit",name,"passed=%s" % v.get("passed",v.get("status")),"actual=%s" % v.get("actual",v.get("evidence")))
        for x in v.values(): walk(x)
    elif isinstance(v,list):
        for x in v: walk(x)
walk(json.load(sys.stdin))' "$@"
}
readers() {
    local bus
    bus=$(busctl --json=short call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 io.github.kinetixia.Tungral1 Status |
        python3 -c 'import json,sys; print(json.loads(json.load(sys.stdin)["data"][0])["attestation_status"])')
    say "$1: status=$($t status --json | json attestation_status) doctor=$($t doctor | json attestation) dbus=$bus"
    audit_rows TG-TPM-01
}
quote() {
    systemctl reset-failed tungral-attest.service 2>/dev/null
    systemctl start tungral-attest.service
    local rc=$?
    say "trust: $(stat -Lc '%n %U %a' /var/lib/tgstate /var/lib/tgstate/baseline /etc/tungral/trust/* | tr '\n' ' ')"
    say "quote service rc=$rc record=$(cat /run/tungral-attest/status.json 2>/dev/null)"
    say "quote service log: $(journalctl -b -u tungral-attest.service -o cat | tail -5 | tr '\n' ' ')"
}
boot_report() {
    local out
    out=$($t doctor "$@")
    say "doctor $* boot=$(json boot <<<"$out")"
    say "doctor $* warnings=$(json warnings <<<"$out")"
}
say "phase $phase"
if (( phase == 1 )); then
    if "$t" update --status | grep -q '"no_record"' &&
        ! "$t" update --commit >/run/update-refusal 2>&1 &&
        grep -qF 'Missing UKI signing key' /run/update-refusal &&
        grep -qF '"operation":"update"' /var/lib/tungral/audit.jsonl; then
        python3 -IB /usr/local/libexec/update-guest.py || say "Update safety checks failed"
    else
        say "Update preflight failed"
    fi
fi
audit_rows secure-boot dm-verity-ro lockdown lockdown=confidentiality
say "root $(findmnt -no SOURCE,OPTIONS /)"
if ! systemctl is-active --quiet tungrald.service; then
    say "tungrald is not running: $(journalctl -b -u tungrald.service -o cat | tail -4 | tr '\n' ' ')"
fi
case $phase in
1)
    for v in /sys/firmware/efi/efivars/{Loader,Stub}*-4a67b082-*; do
        name=${v##*/}
        say "efivar ${name%%-4a67b082*}=$(python3 -c 'import sys; print(open(sys.argv[1],"rb").read()[4:90].replace(b"\0",b"").decode("ascii","replace"))' "$v")"
    done
    esp=/boot/efi/EFI/Linux
    boot_report --uki $esp/tungral.efi --image /dev/disk/by-id/virtio-tgdata --verity /dev/disk/by-id/virtio-tghash
    boot_report --uki $esp/tungral-recovery.efi --image /dev/disk/by-id/virtio-tgdata --verity /etc/hostname
    boot_report --uki /nonexistent.efi --image /nonexistent.img
    say "tpm $($t doctor | json tpm)"
    say "pcr11 $(cat /sys/class/tpm/tpm0/pcr-sha256/11)"
    say "measure log: $(tr -d '\036' </run/log/systemd/tpm2-measure.log | grep -o '"string":"[^"]*"' | tr '\n' ' ')"
    say "handles before: $(tpm2_getcap handles-persistent | tr '\n' ' ')"
    if ! tpm2_readpublic -c 0x81010002 >/dev/null 2>&1; then
        (cd /tmp && tpm2_createek -Q -G rsa -c ek.ctx &&
            tpm2_createak -Q -C ek.ctx -G rsa -g sha256 -s rsassa -c ak.ctx &&
            tpm2_flushcontext -t && tpm2_evictcontrol -Q -C o -c ak.ctx 0x81010002)
        say "test AK created rc=$?"
    fi
    say "baseline: $($t attest --baseline $state/baseline 2>&1)" ;;
2)
    say "baseline: $($t attest --baseline $state/baseline 2>&1)"
    say "pcr.list $(cat $state/baseline/pcr.list)" ;;
3)
    say "manual: $($t attest 2>&1 | tail -3 | tr '\n' ' ')"
    quote
    readers after-quote
    udevadm trigger && udevadm settle
    readers after-udev-trigger
    device=$(readlink -f /sys/class/tpm/tpm0/device)
    driver=$(readlink -f "$device/driver")
    replug() {
        basename "$device" > "$driver/unbind"
        [[ ${1:-} != show ]] || readers unbound
        basename "$device" > "$driver/bind"
        udevadm settle
        say "after bind: $(cd /sys/class && echo tpm/* tpmrm/*) nodes: $(echo /dev/tpm*)"
    }
    replug show
    readers after-rebind
    [[ ! -x /usr/local/libexec/tgtest-extra ]] || /usr/local/libexec/tgtest-extra
    quote
    readers after-new-quote
    say "nodes $(stat -c '%n %U:%G %a' /dev/tpm* | tr '\n' ' ')"
    # Without the resource manager node the raw device is used, which has its own instance.
    rm /dev/tpmrm*
    quote
    readers raw-after-quote
    replug
    readers raw-after-rebind
    record() { say "$1 record: $(cat /run/tungral-attest/status.json 2>/dev/null)"; }
    suspend() {
        say suspend-now
        sleep 1
        if [[ ${1:-} == systemd ]]; then
            systemctl suspend || say 'suspend failed'
        else
            echo freeze >/sys/power/state || say 'suspend failed'
        fi
    }
    # Without the timer nothing renews the result, so the readers see what the suspend did to it.
    systemctl stop tungral-attest.timer
    quote
    readers before-suspend
    suspend
    readers after-resume
    systemctl start tungral-attest.timer
    sleep 30
    quote
    record before-second-suspend
    before=$(cat /run/tungral-attest/status.json)
    # The resume unit is started by systemd's suspend, not by a write to /sys/power/state.
    mkdir -p /run/systemd/sleep.conf.d /run/systemd/system/suspend.target.wants
    printf '[Sleep]\nSuspendState=freeze\n' >/run/systemd/sleep.conf.d/tgtest.conf
    ln -s "$(systemctl show -p FragmentPath --value tungral-attest-resume.service)" /run/systemd/system/suspend.target.wants/
    systemctl daemon-reload
    suspend systemd
    sleep 40
    record after-second-resume
    [[ $(cat /run/tungral-attest/status.json) == "$before" ]] && renewed=no || renewed=yes
    say "renewed after resume: $renewed"
    readers after-resume-timer
    say "attest journal: $(journalctl -b -o short-monotonic -u tungral-attest.service | grep Starting | tail -3 | cut -c1-16 | tr '\n' ' ')"
    say "quotes started: $(journalctl -u tungral-attest.service | grep -c 'Starting')"
    say "under the panel profile: status=$(setpriv --reuid=65534 --regid=65534 --clear-groups aa-exec -p tungral-panel -- $t status --json | json attestation_status)"
    say "tungrald confinement: $(cat "/proc/$(pidof tungrald)/attr/current")"
    say "apparmor denials: $(journalctl -k | grep -c 'apparmor="DENIED"')"
    journalctl -k | grep 'apparmor="DENIED"' | head -5 | sed 's/^/TG| /' ;;
esac
say "end of phase $phase"
