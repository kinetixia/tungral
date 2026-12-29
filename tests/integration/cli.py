#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CLI checks that require no administrator privileges."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

BIN = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parents[2]


def invoke(*args, ok=True):
    process = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=30)
    assert (process.returncode == 0) == ok, (args, process.stderr)
    return process.stdout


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


manifest = tomllib.loads((ROOT / "crates/tungral-cli/Cargo.toml").read_text())
assert manifest["package"]["description"] in invoke("--help")
assert "WireGuard" in invoke("firewall", "--help")
state = json.loads(invoke("status", "--json"))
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
assert state["attestation_status"] in {"valid", "failed", "unavailable"}
assert (state["attestation"] is True) == (state["attestation_status"] == "valid")
assert state["wids_status"] in {"unconfigured", "inactive", "no_recent_frames", "monitoring"}
banner = invoke("banner")
assert (ROOT / "README.md").read_text().startswith("`" * 3 + "text\n" + banner + "`" * 3)
assert max(map(len, banner.splitlines())) <= 80
invoke("attest", "--swtpm", "relative.sock", "--trust", "/tmp", ok=False)
invoke("grid", "decoy", "invalid", ok=False)
for args, expected in [
    (["panic"], ["--lock-only", "--wipe", "--full-wipe"]),
    (["apply"], ["--profile", "--sysctl", "--sysctl-irreversible", "--prepare-uki", "--commit"]),
    (["grid", "decoy"], ["on", "off", "status"]),
    (["recovery"], ["--reason"]),
    (["bypass"], ["--reason"]),
    (["attest"], ["--trust", "--swtpm"]),
    (["audit"], ["--strict", "--cis", "--stig", "--markdown"]),
    (["doctor"], ["--uki", "--cert", "--image", "--verity"]),
    (["session-harden"], ["--commit", "--rollback"]),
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
    assert len(row["mapping"]) == 2 and row["status"] in {"pass", "fail", "not_applicable"}
assert "TG-AA-01" in invoke("audit", "--cis", "--markdown")
evidence = {row["control_id"]: row["evidence"] for row in controls}
assert evidence["TG-LSM-01"].keys() == {"report", "active_lsms", "unit_state"}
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
check_saved_requests()
status = subprocess.run([BIN, "amnesia", "status"], text=True, capture_output=True, timeout=30)
storage = json.loads(status.stdout)
assert set(storage) == {"state", "requested", "configured", "home", "recovery_boot", "issues",
                        "mounts", "user_runtime", "swap_active", "scrub_unit"}, storage
assert storage["state"] in {"off", "active", "degraded", "pending_reboot", "recovery"}
assert (status.returncode == 0) == (storage["state"] != "degraded"), status.stderr
assert {"/tmp", "/var/tmp", "/run/user"} <= storage["mounts"].keys()
assert storage["state"] != "off" or not storage["issues"]
if os.geteuid() != 0:
    invoke("amnesia", "off", ok=False)
doctor = json.loads(invoke("doctor"))
assert doctor["storage"].keys() == storage.keys()
assert any("olatile storage" in s for s in doctor["warnings"]) == (
    doctor["storage"]["state"] in {"degraded", "pending_reboot", "recovery"})
assert {"boot", "logind", "tpm", "apparmor", "lsm", "lsm_unit", "active_lsms", "storage"} <= doctor.keys()
if doctor["active_lsms"] is not None and "bpf" not in doctor["active_lsms"].split(","):
    assert any("bpf is not in the active LSM list" in s for s in doctor["warnings"])
assert len(doctor["tpm"]["devices"]) == 2
if not doctor["boot"]["dm_verity_root"]:
    assert any("HIGH:" in s for s in doctor["warnings"])
if not doctor["runtimes"]["gvisor"]:
    invoke("sandbox", "run", "--profile", "balanced", "--vm", "auto", "--", "/usr/bin/true", ok=False)
print("CLI OK")
