#!/usr/bin/env python3
"""Kontrole CLI działające bez uprawnień administratora."""
import json
from pathlib import Path
import subprocess
import sys
import tomllib

BIN = Path(sys.argv[1]).resolve()
ROOT = Path(__file__).resolve().parents[2]


def invoke(*args, ok=True):
    process = subprocess.run([BIN, *args], text=True, capture_output=True, timeout=5)
    assert (process.returncode == 0) == ok, (args, process.stderr)
    return process.stdout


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
print("CLI OK")
