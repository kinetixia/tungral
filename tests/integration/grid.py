#!/usr/bin/env python3
"""Próba losowej siatki na syntetycznym wpisie w osobnym terminalu."""
import re
import sys
import pexpect

process = pexpect.spawn(sys.argv[1], ["grid", "setup"], encoding="utf-8", timeout=5)
for _ in range(2):
    for char in "x7!":
        process.expect_exact("Wiersz i kolumna")
        rows = re.findall(r"(?m)^[0-9] \| ([^\r\n]+)", process.before)
        cells = "".join(row[::2] for row in rows)
        assert len(cells) == 95
        process.sendline(f"{cells.index(char):02}")
    process.expect_exact("Wiersz i kolumna")
    process.sendline("")
process.expect_exact("Dane nie zostały zapisane.")
process.expect(pexpect.EOF)
process.close()
assert process.exitstatus == 0
print("Grid OK")
