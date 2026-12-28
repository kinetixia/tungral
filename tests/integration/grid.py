#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check a synthetic entry and cancellation in private terminals."""
import os
import re
import socket
import sys
import tempfile
from pathlib import Path
import pexpect


def enter(process, value):
    for char in value:
        process.expect_exact("Row and column")
        rows = re.findall(r"(?m)^[0-9] \| ([^\r\n]+)", process.before)
        cells = "".join(row[::2] for row in rows)
        assert len(cells) == 95
        process.sendline(f"{cells.index(char):02}")
    process.expect_exact("Row and column")


with tempfile.TemporaryDirectory() as runtime:
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime)

    def start():
        return pexpect.spawn(sys.argv[1], ["grid", "setup"], encoding="utf-8", timeout=5, env=env)

    process = start()
    for _ in range(2):
        enter(process, "x7!")
        process.sendline("")
    process.expect_exact("No data was saved.")
    process.expect(pexpect.EOF)
    process.close()
    assert process.exitstatus == 0

    process = start()
    enter(process, "x7!")
    endpoint = Path(runtime) / "tungral" / f"grid-{process.pid}.sock"
    assert endpoint.parent.stat().st_mode & 0o777 == 0o700
    limits = Path(f"/proc/{process.pid}/limits").read_text()
    assert re.search(r"Max core file size\s+0\s+0\s+bytes", limits)
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(5)
        peer.connect(str(endpoint))
        assert peer.recv(1) == b"\x01"
    process.expect_exact("Grid entry cancelled and cleared")
    process.expect(pexpect.EOF)
    process.close()
    assert process.exitstatus != 0 and not endpoint.exists()
print("Grid OK")
