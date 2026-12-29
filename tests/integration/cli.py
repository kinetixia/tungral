#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""CLI checks that require no administrator privileges."""
import json
from pathlib import Path
import subprocess
import sys
import tomllib

BIN = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parents[2]


def invoke(*args, ok=True):
    process = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=30)
    assert (process.returncode == 0) == ok, (args, process.stderr)
    return process.stdout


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
assert len(json.loads(invoke("apparmor", "status"))) == 8
assert "NoNewPrivileges=yes" in invoke("session-harden")
invoke("session-harden", "--commit", "--rollback", ok=False)
assert "/var/tmp" in json.loads(invoke("amnesia", "status"))["mounts"]
doctor = json.loads(invoke("doctor"))
assert {"boot", "logind", "tpm", "apparmor", "lsm", "storage"} <= doctor.keys()
assert len(doctor["tpm"]["devices"]) == 2
if not doctor["boot"]["dm_verity_root"]:
    assert any("HIGH:" in s for s in doctor["warnings"])
if not doctor["runtimes"]["gvisor"]:
    invoke("sandbox", "run", "--profile", "balanced", "--vm", "auto", "--", "/usr/bin/true", ok=False)
print("CLI OK")
