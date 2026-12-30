#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CLI checks that require no administrator privileges."""
import configparser
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

BIN = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parents[2]


def invoke(*args, ok=True):
    process = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=30)
    assert (process.returncode == 0) == ok, (args, process.stderr)
    return process.stdout


def report(*args):
    """A report that names failed checks exits 3, a complete one 0."""
    process = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=120)
    result = json.loads(process.stdout)
    assert process.returncode == (3 if result["errors"] else 0), (args, result["errors"], process.stderr)
    return result


# A caller that ignores SIGCHLD must not make the exit status of a helper unreadable.
def ignoring_children():
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)


found = [json.loads(subprocess.run([BIN, "status", "--json"], text=True, capture_output=True, timeout=60,
                                   preexec_fn=prepare).stdout)["errors"] for prepare in (None, ignoring_children)]
assert found[0] == found[1], found

# Throwaway /etc and /var/lib in a private namespace. Nothing reaches the host.
NAMESPACE = ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "sh", "-c"]
SCRIPT = """mount -t tmpfs tmpfs /etc && mount -t tmpfs tmpfs /var/lib && mkdir /etc/tungral || exit 125
cat >/etc/tungral/amnesia.conf && chmod 644 /etc/tungral/amnesia.conf || exit 125
"$@"
code=$?
echo --config-- >&2
cat /etc/tungral/amnesia.conf >&2 2>/dev/null
exit $code"""


def private(config, *args):
    process = subprocess.run([*NAMESPACE, SCRIPT, "sh", BIN, *args], input=config,
                             text=True, capture_output=True, timeout=30)
    error, marker, after = process.stderr.partition("--config--\n")
    assert marker and process.returncode != 125, process.stderr
    return process.returncode, process.stdout, error, after


def check_saved_requests():
    probe = subprocess.run([*NAMESPACE, "mount -t tmpfs tmpfs /etc"], capture_output=True, timeout=30)
    if probe.returncode:
        print("SKIP: no private namespace, saved storage requests not checked", file=sys.stderr)
        return
    header = "# Managed by Tungral amnesia\n"
    boot = "boot 00000000-0000-4000-8000-000000000000\n"
    for request in (header + "none\n", header + "none\n" + boot):
        code, _, error, after = private(request, "amnesia", "off")
        assert code == 0 and after == "", ("managed request not removed", error, after)
    for edited in (header + "none\n# local note\n", header + "none\n" + boot + "keep\n",
                   header + "none", header + "alice 01000 1000\n"):
        code, _, error, after = private(edited, "amnesia", "off")
        assert after == edited, ("local edit deleted", edited)
        assert code != 0 and "/etc/tungral/amnesia.conf" in error, error
    # A saved request without the mounts it asks for is not protection.
    code, out, error, _ = private(header + "tungral_absent 1000 1000\n" + boot, "amnesia", "status")
    report = json.loads(out)
    assert report.get("state") == "degraded" and report["issues"], ("presence reported", report)
    assert code != 0, ("degraded storage exits zero", error)
    assert report["requested"] and report["home"] == "tungral_absent"
    assert report["mounts"]["/home/tungral_absent"] is None
    code, out, error, _ = private("local setting\n", "amnesia", "status")
    report = json.loads(out)
    assert code != 0 and report["state"] == "degraded" and not report["requested"], report
    assert report["configured"], report

SESSION = "/etc/systemd/system/user@.service.d/60-tungral.conf"
LIMITS = "/etc/security/limits.d/60-tungral.conf"
CORE = "/etc/sysctl.d/50-coredump.conf"
CORE_PATTERN = "/proc/sys/kernel/core_pattern"
EDITED = "# local rule\n* hard core 0\n"


def template(path):
    """The installed text of a managed file, without the introductory line of the source."""
    return (ROOT / "configs" / path).read_text().split("\n", 1)[1]


def session_harden(option, setup="", reload=0, pattern="core"):
    """Run session-harden on an empty /etc with a stub in place of systemctl. The running
    core_pattern is a private file, so the one of the host is never written."""
    with tempfile.TemporaryDirectory() as work:
        stub = Path(work) / "systemctl"
        stub.write_text(f"#!/bin/sh\nexit {reload}\n")
        stub.chmod(0o755)
        live = Path(work) / "core_pattern"
        live.write_text(pattern + "\n")
        script = f"""mount -t tmpfs tmpfs /etc && mount -t tmpfs tmpfs /var/lib &&
mount --bind '{live}' {CORE_PATTERN} && mount --bind '{stub}' /usr/bin/systemctl || exit 125
{setup}
"$@" >/dev/null
code=$?
for file in '{SESSION}' '{LIMITS}' '{CORE}'; do
    printf '\\0'
    if [ -e "$file" ]; then cat "$file"; else printf ABSENT; fi
done
exit $code"""
        env = dict(os.environ, DROPIN=template("systemd/user@.service.d/60-tungral.conf"),
                   RULES=template("security/limits.d/60-tungral.conf"), EDITED=EDITED,
                   CORE=template("sysctl/50-coredump.conf"))
        process = subprocess.run([*NAMESPACE, script, "sh", BIN, "session-harden", option],
                                 env=env, text=True, capture_output=True, timeout=30)
        assert process.returncode != 125, process.stderr
        _, drop_in, limits, core = process.stdout.split("\0")
        return process.returncode, drop_in, limits, process.stderr, core, live.read_text().rstrip("\n")


def check_session_policy():
    drop_in = template("systemd/user@.service.d/60-tungral.conf")
    limits = template("security/limits.d/60-tungral.conf")
    rules = {tuple(line.split()) for line in limits.splitlines() if not line.startswith("#")}
    assert rules == {(who, kind, "core", "0") for who in ("*", "root") for kind in ("soft", "hard")}
    core = template("sysctl/50-coredump.conf")
    preview = invoke("session-harden")
    assert all(part in preview for part in (SESSION, LIMITS, CORE, drop_in, limits, core)), preview

    def seed(path, variable):
        return f"""mkdir -p '{Path(path).parent}' && printf %s "${variable}" > '{path}'"""

    managed_drop_in, managed_limits = seed(SESSION, "DROPIN"), seed(LIMITS, "RULES")

    assert session_harden("--commit")[:3] == (0, drop_in, limits)
    assert session_harden("--commit")[4:] == (core, "/dev/null/core")
    written = f"mkdir -p {Path(CORE).parent} && printf %s \"$CORE\" > {CORE}"
    result = session_harden("--rollback", written, pattern="/dev/null/core")
    assert result[0] == 0 and result[4] == "ABSENT" and result[5] != "/dev/null/core", result
    result = session_harden("--commit", reload=1)
    assert result[4:] == ("ABSENT", "core"), result
    for setup in (managed_drop_in + "\n" + managed_limits, managed_drop_in, managed_limits, ""):
        assert session_harden("--rollback", setup)[:3] == (0, "ABSENT", "ABSENT"), setup
    # An installation from v0.2.0 has only the drop-in.
    assert session_harden("--commit", managed_drop_in)[:3] == (0, drop_in, limits)

    # Both or neither.
    code, a, b, error = session_harden("--commit", reload=1)[:4]
    assert (code != 0, a, b) == (True, "ABSENT", "ABSENT"), (a, b, error)
    code, a, b, error = session_harden("--commit", managed_drop_in, reload=1)[:4]
    assert (code != 0, a, b) == (True, drop_in, "ABSENT"), (a, b, error)
    read_only = f"mkdir -p {Path(LIMITS).parent} && mount -t tmpfs -o ro tmpfs {Path(LIMITS).parent}"
    code, a, b, error = session_harden("--commit", read_only)[:4]
    assert (code != 0, a, b) == (True, "ABSENT", "ABSENT"), (a, b, error)
    code, a, b, error = session_harden("--rollback", managed_drop_in + "\n" + managed_limits, reload=1)[:4]
    assert (code != 0, a, b) == (True, drop_in, limits), (a, b, error)

    edited_limits, edited_drop_in = seed(LIMITS, "EDITED"), seed(SESSION, "EDITED")
    for setup, left in ((edited_limits, ("ABSENT", EDITED)), (edited_drop_in, (EDITED, "ABSENT"))):
        code, a, b, error = session_harden("--commit", setup)[:4]
        assert (code != 0, a, b) == (True, *left), (a, b, error)
    code, a, b, error = session_harden("--rollback", managed_drop_in + "\n" + edited_limits)[:4]
    assert (code != 0, a, b) == (True, "ABSENT", EDITED) and LIMITS in error, (a, b, error)
    code, a, b, error = session_harden("--rollback", edited_drop_in + "\n" + managed_limits)[:4]
    assert (code != 0, a, b) == (True, EDITED, "ABSENT") and SESSION in error, (a, b, error)


EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def variable(data):
    return struct.pack("<I", 7) + data


def platform_key(subject):
    certificate = b"\x30\x82\x01\x00" + subject
    size = 16 + len(certificate)
    return variable(bytes(16) + struct.pack("<III", 28 + size, 0, size) + bytes(16) + certificate)


def audit_fixture(variables, vulnerabilities, cmdline):
    """Audit with private firmware variables, CPU vulnerability reports and command line."""
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        for folder, files in (("efivars", variables), ("vulnerabilities", vulnerabilities)):
            (base / folder).mkdir()
            for name, data in files.items():
                if folder == "efivars":
                    (base / folder / f"{name}-{EFI_GLOBAL}").write_bytes(data)
                else:
                    (base / folder / name).write_text(data + "\n")
        (base / "cmdline").write_text(cmdline + "\n")
        script = """mount -t tmpfs tmpfs /sys/firmware && mkdir -p /sys/firmware/efi/efivars &&
mount --bind "$1/efivars" /sys/firmware/efi/efivars &&
mount --bind "$1/vulnerabilities" /sys/devices/system/cpu/vulnerabilities &&
mount --bind "$1/cmdline" /proc/cmdline || exit 125
shift
exec "$@" """
        process = subprocess.run([*NAMESPACE, script, "sh", base, BIN, "audit"],
                                 text=True, capture_output=True, timeout=30)
        assert process.returncode == 0, process.stderr
        return {check["control"]: check for check in json.loads(process.stdout)["checks"]}


def check_boot_evidence():
    flags = (ROOT / "configs/kernel/cmdline-tungral.txt").read_text().split()
    cmdline = " ".join(flags)
    good = {"SecureBoot": variable(b"\1"), "SetupMode": variable(b"\0"),
            "PK": platform_key(b"CN=Example Platform Key")}
    mitigated = {"meltdown": "Not affected", "spectre_v2": "Mitigation: Retpolines; STIBP: disabled",
                 "l1tf": "Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable",
                 "itlb_multihit": "KVM: Mitigation: VMX disabled"}

    def secure(**changed):
        variables = {name: data for name, data in {**good, **changed}.items() if data is not None}
        return audit_fixture(variables, mitigated, cmdline)["secure-boot"]

    assert secure()["passed"], secure()
    for changed, evidence in (
        ({"SecureBoot": variable(b"\0")}, "SecureBoot=0"),
        ({"SetupMode": variable(b"\1")}, "SetupMode=1"),
        ({"SetupMode": variable(b"\1"), "PK": None}, "SetupMode=1"),
        ({"PK": platform_key(b"CN=DO NOT TRUST - Test PK")}, "test-subject"),
        ({"PK": platform_key(b"CN=Do Not Ship")}, "test-subject"),
        ({"PK": platform_key("DO NOT SHIP".encode("utf-16-be"))}, "test-subject"),
        ({"PK": platform_key("DO NOT TRUST".encode("utf-16-le"))}, "test-subject"),
    ):
        check = secure(**changed)
        assert not check["passed"] and evidence in check["actual"], (changed, check)
    for missing in ({"SetupMode": None}, {"PK": None}, {"PK": variable(b"")}, {"SecureBoot": None},
                    {"SetupMode": variable(b"")}):
        check = secure(**missing)
        assert not check["passed"] and check["actual"] is None, (missing, check)

    def cpu(reports):
        return audit_fixture(good, reports, cmdline)["cpu-vulnerabilities"]

    assert cpu(mitigated)["passed"]
    for name, report in (("spectre_v2", "Vulnerable; STIBP: disabled"), ("mds", "Vulnerable"),
                         ("itlb_multihit", "KVM: Vulnerable"), ("itlb_multihit", "Processor vulnerable"),
                         ("srbds", "Unknown: Dependent on hypervisor status")):
        check = cpu({**mitigated, name: report})
        assert not check["passed"] and name in check["actual"], check
        assert "meltdown" not in check["actual"], check
    for reports in ({}, {**mitigated, "mds": ""}):
        check = cpu(reports)
        assert not check["passed"] and check["actual"] is None, (reports, check)

    mitigation = [f for f in flags if f.split("=")[0] in
                  ("pti", "spectre_v2", "spec_store_bypass_disable", "l1tf", "mds")]
    assert len(mitigation) == 5

    def failing(extra):
        checks = audit_fixture(good, mitigated, extra)
        return {flag for flag in flags if not checks[flag]["passed"]}

    assert failing(cmdline) == set()
    for extra in ("mitigations=off", "mitigations=auto mitigations=off", "mitigations=off mitigations=bogus"):
        assert failing(f"{cmdline} {extra}") == set(mitigation), extra
        assert failing(f"{extra} {cmdline}") == set(mitigation), extra
    for extra in ("mitigations=auto", "mitigations=off mitigations=auto", "mitigations=off mitigations=auto,nosmt",
                  "-- mitigations=off nopti"):
        assert failing(f"{cmdline} {extra}") == set(), extra
    assert failing(f"{cmdline} nopti") == {"pti=on"}
    assert failing(f"nopti {cmdline}") == set()
    assert failing(f"{cmdline} nospectre_v2") == {"spectre_v2=on"}
    assert failing(f"nospectre_v2 {cmdline}") == {"spectre_v2=on"}
    assert failing(f"{cmdline} nospec_store_bypass_disable") == {"spec_store_bypass_disable=on"}
    assert failing(f"{cmdline} init-on-free=0") == {"init_on_free=1"}
    assert failing(cmdline.replace("pti=on", "-- pti=on")) >= {"pti=on"}


def check_partial_reports():
    """An invalid profile and a stalled systemctl and loginctl leave the other readings."""
    if not (Path("/usr/bin/loginctl").is_file() and Path("/usr/bin/systemctl").is_file()):
        print("SKIP: no loginctl to replace, partial reports not checked", file=sys.stderr)
        return
    probe = subprocess.run([*NAMESPACE, "mount -t tmpfs tmpfs /etc"], capture_output=True, timeout=30)
    if probe.returncode:
        print("SKIP: no private namespace, partial reports not checked", file=sys.stderr)
        return
    with tempfile.TemporaryDirectory() as work:
        stub = Path(work, "loginctl")
        stub.write_text("#!/bin/sh\ntrap '' TERM\nsleep 40\n")
        stub.chmod(0o755)
        script = """mount -t tmpfs tmpfs /etc && mkdir /etc/tungral && echo bogus >/etc/tungral/active &&
mount --bind "$1" /usr/bin/loginctl && mount --bind "$1" /usr/bin/systemctl || exit 125
shift
exec "$@"
"""

        def run(*args):
            start = time.monotonic()
            process = subprocess.run([*NAMESPACE, script, "sh", stub, BIN, *args], text=True,
                                     capture_output=True, timeout=120)
            assert process.returncode == 3, (args, process.returncode, process.stderr)
            return json.loads(process.stdout), time.monotonic() - start

        state, _ = run("status", "--json")
        assert state["profile"]["name"] == "invalid" and state["checks"], state["profile"]
        assert any(e["check"] == "profile" for e in state["errors"]), state["errors"]
        assert state["sample_boot_seconds"] > 0
        doctor, took = run("doctor")
        assert took < 8, took
        assert doctor["logind"]["timed_out"] and doctor["logind"]["graphical_session"] is None
        assert {"check": "loginctl list-sessions", "reason": "timed_out"} in doctor["errors"], doctor["errors"]
        assert doctor["kernel"]["running"] and doctor["apparmor"] and doctor["boot"]
        assert any("incomplete" in w for w in doctor["warnings"])


def check_storage_residue():
    swaps = "Filename Type Size Used Priority\n/tungral-test/swapfile file 1024 0 -2\n"
    request = "# Managed by Tungral amnesia\nnone\n"
    with tempfile.TemporaryDirectory() as work:
        (Path(work) / "swaps").write_text(swaps)
        for line, expected in (("quiet init_on_free=0", False), ("init_on_free=1 init_on_free=0", False),
                               ("init_on_free=0 init_on_free=1", True)):
            (Path(work) / "cmdline").write_text(line + "\n")
            script = f"""mount -t tmpfs tmpfs /etc && mkdir /etc/tungral &&
mount --bind '{work}/swaps' /proc/swaps && mount --bind '{work}/cmdline' /proc/cmdline || exit 125
printf %s "$REQUEST" > /etc/tungral/amnesia.conf && chmod 644 /etc/tungral/amnesia.conf || exit 125
exec "$@" """
            process = subprocess.run([*NAMESPACE, script, "sh", BIN, "amnesia", "status"], text=True,
                                     capture_output=True, timeout=30, env=dict(os.environ, REQUEST=request))
            report = json.loads(process.stdout)
            assert report["state"] == "degraded" and process.returncode != 0, report
            assert any("/tungral-test/swapfile" in issue for issue in report["issues"]), report
            assert report["swap"] == [{"device": "/tungral-test/swapfile", "type": "file",
                                       "kind": "other", "persistent": True}], report
            assert report["init_on_free"] is expected, (line, report)
            assert any("init_on_free" in issue for issue in report["issues"]) != expected, report
            assert "hibernation_possible" in report


def check_attestation_unit():
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.read(ROOT / "systemd/tungral-attest.service")
    service = unit["Service"]
    assert "DynamicUser" not in service, "the result would be private to root"
    assert service["User"] == "tungral-attest" and service["SupplementaryGroups"] == "tss"
    assert service["RuntimeDirectoryMode"] == "0755"
    for key, value in (("RemoveIPC", "yes"), ("ProtectSystem", "strict"), ("PrivateTmp", "yes"),
                       ("NoNewPrivileges", "yes"), ("RestrictSUIDSGID", "yes"), ("ProtectHome", "yes")):
        assert service[key] == value, key
    accounts = [line.split() for line in (ROOT / "configs/sysusers/tungral.conf").read_text().splitlines()]
    assert any(row[:2] == ["u", "tungral-attest"] for row in accounts)


def check_markdown():
    """Both formats list the same controls with the same mappings and statuses."""
    rows = json.loads(invoke("audit", "--cis", "--stig"))["controls"]
    table = [line.split(" | ") for line in invoke("audit", "--cis", "--stig", "--markdown").splitlines()
             if line.startswith("| TG-")]
    assert [cells[0][2:] for cells in table] == [row["control_id"] for row in rows]
    for cells, row in zip(table, rows):
        assert json.loads(cells[1].replace("&#124;", "|").replace("&lt;", "<")) == row["mapping"], cells
        assert (cells[2], cells[3]) == (row["severity"], row["status"]), (cells, row)


def audit_rows(setup, namespace):
    """Audit rows after a setup script, in a private namespace."""
    script = f'{setup}\nexec "$0" audit --cis'
    process = subprocess.run([*namespace, script, BIN], text=True, capture_output=True, timeout=60)
    assert process.returncode == 0, process.stderr
    return {row["control_id"]: row for row in json.loads(process.stdout)["controls"]}


def check_firewall_row():
    policy = ROOT / "configs/nftables"
    share = "/usr/local/share/tungral/configs/nftables"
    namespace = ["unshare", "--user", "--map-root-user", "--mount", "--net", "--propagation", "private", "sh", "-c"]
    setup = f"""mount -t tmpfs tmpfs /usr/local/share && mkdir -p {share} && cp {policy}/*.nft {share}/ || exit 125
/usr/sbin/nft -f {share}/{{}}.nft || exit 125"""

    def row(name, *extra):
        return audit_rows("\n".join([setup.format(name), *extra]), namespace)["TG-FW-01"]

    for name in ("tungral", "tunnel"):
        found = row(name, "/usr/sbin/nft 'add element inet tungral offline_uids { 0 }' || exit 125")
        assert (found["status"], found["evidence"]["policy"]) == ("pass", name), found
    for extra in ("add rule inet tungral input accept", "insert rule inet tungral output accept",
                  "add chain inet tungral late { type filter hook input priority 10; policy accept; }",
                  "add table inet tungral { flags dormant; }"):
        found = row("tungral", f"/usr/sbin/nft '{extra}' || exit 125")
        assert found["status"] in {"fail", "unknown"}, (extra, found)
        assert "flags" in extra or found["status"] == "fail", (extra, found)
    assert row("closed")["status"] == "fail"
    absent = audit_rows("/usr/sbin/nft flush ruleset || exit 125", namespace)["TG-FW-01"]
    assert (absent["status"], absent["evidence"]["state"]) == ("fail", "absent"), absent
    unread = audit_rows(setup.format("tungral") + f"\nrm {share}/*.nft", namespace)["TG-FW-01"]
    assert unread["status"] == "unknown", unread


def check_account_acl():
    """A read ACL on the password file leaves its mode safe."""
    namespace = ["unshare", "--mount", "--propagation", "private", "sh", "-c"]
    setup = """mount -t tmpfs tmpfs /etc && chmod 755 /etc || exit 125
for f in passwd group; do echo root:x:0:0:r:/root:/bin/sh > /etc/$f && chmod 644 /etc/$f || exit 125; done
: > /etc/shadow && : > /etc/gshadow && chmod 640 /etc/shadow /etc/gshadow || exit 125"""

    def statuses(extra):
        rows = audit_rows(f"{setup}\n{extra}", namespace)
        return {key: rows[key]["status"] for key in rows if key == "TG-/etc" or key.startswith("TG-/etc/")}

    clean = statuses(":")
    assert len(clean) == 5 and set(clean.values()) == {"pass"}, clean
    for extra, control in (("setfacl -m u:65534:r /etc/shadow", "TG-/etc/shadow"),
                           ("setfacl -m g:65534:r /etc/gshadow", "TG-/etc/gshadow"),
                           ("setfacl -m u:65534:rw /etc/passwd", "TG-/etc/passwd"),
                           ("setfacl -d -m u:65534:r /etc", "TG-/etc"),
                           ("chmod 660 /etc/gshadow", "TG-/etc/gshadow")):
        found = statuses(f"{extra} || exit 125")
        assert found[control] == "fail", (extra, found)


manifest = tomllib.loads((ROOT / "crates/tungral-cli/Cargo.toml").read_text())
assert manifest["package"]["description"] in invoke("--help")
assert "WireGuard" in invoke("firewall", "--help")
state = report("status", "--json")
assert state["schema"] == 1
for source in (ROOT / "profiles").glob("*.toml"):
    plan = json.loads(invoke("apply", "--profile", source.stem))
    assert plan == tomllib.loads(source.read_text())
audit = json.loads(invoke("audit"))
assert audit["profile"] == state["profile"]
checks = audit["checks"]
assert audit["score"] == 100 * sum(c["passed"] for c in checks) // len(checks)
assert all(c["actual"] is not None or not c["passed"] for c in checks)
assert len({c["control"] for c in checks}) == len(checks)
invoke("audit", "--strict", ok=audit["score"] == 100)
invoke("apply", "--profile", "../../etc/passwd", ok=False)
invoke("wifi", "--uuid", "not-a-uuid", "--commit", ok=False)
invoke("radio", "other", "on", ok=False)
invoke("sandbox", "run", "--profile", "invalid", "--", "/usr/bin/true", ok=False)
invoke("attest", "--trust", "/nonexistent", ok=False)
assert state["attestation_status"] in {"valid", "failed", "stale", "unavailable"}
assert (state["attestation"] is True) == (state["attestation_status"] == "valid")
assert state["wids_status"] in {"unconfigured", "inactive", "starting", "no_recent_frames",
                                "monitoring", "failed", "unknown"}
assert isinstance(state["wids"], list)
assert state["temporary_homes"] is None or all(h.startswith("/home/") for h in state["temporary_homes"])
banner = invoke("banner")
assert (ROOT / "README.md").read_text().startswith("`" * 3 + "text\n" + banner + "`" * 3)
assert max(map(len, banner.splitlines())) <= 80
invoke("attest", "--swtpm", "relative.sock", "--trust", "/tmp", ok=False)
invoke("grid", "decoy", "invalid", ok=False)
invoke("panic", "--power-off", ok=False)
invoke("panic", "--reboot", ok=False)
for args, expected in [
    (["panic"], ["--lock-only", "--wipe", "--full-wipe", "--reboot", "--power-off"]),
    (["apply"], ["--profile", "--sysctl", "--sysctl-irreversible", "--prepare-uki", "--commit"]),
    (["grid", "decoy"], ["on", "off", "status"]),
    (["recovery"], ["--reason"]),
    (["bypass"], ["--reason"]),
    (["attest"], ["--trust", "--swtpm"]),
    (["audit"], ["--strict", "--cis", "--stig", "--markdown"]),
    (["doctor"], ["--uki", "--cert", "--image", "--verity"]),
    (["session-harden"], ["--commit", "--rollback"]),
    (["sysctl-persist"], ["--commit", "--rollback", "--irreversible"]),
    (["module-harden"], ["--commit", "--rollback", "--block-ipsec"]),
    (["amnesia"], ["on", "off", "status", "--home-tmpfs"]),
    (["sandbox", "run"], ["--vm", "auto", "gvisor"]),
]:
    help_text = invoke(*args, "--help")
    assert all(flag in help_text for flag in expected), help_text
baseline = json.loads(invoke("audit", "--cis", "--stig"))
controls = baseline["controls"]
assert len(controls) >= 20
for row in controls:
    assert {"control_id", "severity", "status", "evidence"} <= row.keys()
    assert row["status"] in {"pass", "fail", "unknown", "not_applicable"}
    cis, stig = row["mapping"]
    assert cis.startswith("CIS topic: ") and "not an item of" in cis, cis
    assert stig.startswith("STIG topic: ") and "not a DISA STIG item" in stig and "NIST SP 800-53 " in stig, stig
check_markdown()
if os.geteuid() != 0:
    statuses = {row["control_id"]: row["status"] for row in controls}
    assert statuses["TG-FW-01"] in {"unknown", "not_applicable"}, statuses["TG-FW-01"]
    invoke("audit", "--cis", "--strict", ok=False)
evidence = {row["control_id"]: row["evidence"] for row in controls}
assert evidence["TG-LSM-01"].keys() == {"report", "active_lsms", "unit_state", "pins", "service",
                                        "sample_age_seconds", "mode", "installed", "state"}
entries = json.loads(invoke("apparmor", "status"))
assert len(entries) == 8
for entry in entries:
    assert entry["state"] in {"confined", "unconfined", "no_process", "unknown"}, entry
    assert isinstance(entry["passed"], bool) and entry["program"].startswith("/"), entry
with tempfile.TemporaryDirectory() as tree:
    profiles = Path(tree) / "etc/apparmor.d"
    profiles.mkdir(parents=True)
    (profiles / "Xorg").write_text("profile Xorg /usr/lib/xorg/Xorg flags=(complain) {\n}\n")
    lines = invoke("apparmor", "conflicts", "--root", tree).splitlines()
    assert "Xorg\tconflict\t/etc/apparmor.d/Xorg" in lines and "weston\tfree" in lines, lines
    invoke("apparmor", "status", "--root", tree, ok=False)
assert "NoNewPrivileges=yes" in invoke("session-harden")
invoke("session-harden", "--commit", "--rollback", ok=False)
check_attestation_unit()
if subprocess.run([*NAMESPACE, "mount -t tmpfs tmpfs /etc"], capture_output=True, timeout=30).returncode:
    print("SKIP: no private namespace, session policy and boot evidence not checked", file=sys.stderr)
else:
    check_session_policy()
    check_boot_evidence()
    check_storage_residue()
    if Path("/usr/sbin/nft").exists():
        check_firewall_row()
    else:
        print("SKIP: nft is not installed, firewall row not checked", file=sys.stderr)
if os.geteuid() == 0 and shutil.which("setfacl"):
    check_account_acl()
else:
    print("SKIP: account ACLs need root and setfacl, not checked", file=sys.stderr)
check_saved_requests()
check_partial_reports()
status = subprocess.run([BIN, "amnesia", "status"], text=True, capture_output=True, timeout=30)
storage = json.loads(status.stdout)
assert set(storage) == {"state", "requested", "configured", "home", "recovery_boot", "issues",
                        "mounts", "user_runtime", "swap_active", "scrub_unit", "swap", "init_on_free",
                        "hibernation_possible", "previous_scrub"}, storage
assert storage["state"] in {"off", "active", "degraded", "pending_reboot", "recovery"}
assert (status.returncode == 0) == (storage["state"] != "degraded"), status.stderr
assert {"/tmp", "/var/tmp", "/run/user"} <= storage["mounts"].keys()
assert storage["state"] != "off" or not storage["issues"]
if os.geteuid() != 0:
    invoke("amnesia", "off", ok=False)
doctor = report("doctor")
assert doctor["storage"].keys() == storage.keys()
assert any("olatile storage" in s for s in doctor["warnings"]) == (
    doctor["storage"]["state"] in {"degraded", "pending_reboot", "recovery"})
assert {"boot", "logind", "tpm", "apparmor", "lsm", "lsm_unit", "active_lsms", "storage"} <= doctor.keys()
if doctor["active_lsms"] is not None and "bpf" not in doctor["active_lsms"].split(","):
    assert any("bpf is not in the active LSM list" in s for s in doctor["warnings"])
assert len(doctor["tpm"]["devices"]) == 2
assert doctor["boot"]["uki_file"]["booted_image"] in {"yes", "no", "unknown"}
assert doctor["boot"]["verity_tree"]["state"] == "not_requested"
if not doctor["boot"]["running"]["dm_verity_root"]:
    assert any("HIGH:" in s for s in doctor["warnings"])
if not doctor["runtimes"]["gvisor"]:
    invoke("sandbox", "run", "--profile", "balanced", "--vm", "auto", "--", "/usr/bin/true", ok=False)
print("CLI OK")
