#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise undo with a mock nftables set without changing the host."""
import fcntl
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("rules", root / "scripts/backtrack.py")
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.CONFIG = root / "configs/sysctl/99-tungral.conf"


class Changes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (base / "boot").write_text("now\n")
        (base / "sys/kernel").mkdir(parents=True)
        self.value = base / "sys/kernel/kptr_restrict"
        self.value.write_text("0\n")
        real = Path
        patches = [
            patch.object(rules, "BOOT_ID", base / "boot", create=True),
            patch.object(rules, "Path", lambda p: base / "sys" if p == "/proc/sys" else real(p)),
        ]
        for one in patches:
            one.start()
            self.addCleanup(one.stop)

    @patch.object(rules.resource, "RLIMIT_CORE", 123)
    @patch.object(rules.resource, "setrlimit")
    @patch.object(rules.argparse.ArgumentParser, "parse_args", side_effect=SystemExit)
    def test_limit_before_argument_processing(self, _parse, set_limit):
        with self.assertRaises(SystemExit):
            rules.main()
        set_limit.assert_called_once_with(123, (0, 0))

    def test_irreversible(self):
        for key in ["kernel.yama.ptrace_scope", "kernel.unprivileged_bpf_disabled", "uid/0"]:
            with self.assertRaises(ValueError):
                rules.change(key, False, [])

    @patch.object(rules.subprocess, "run")
    @patch.object(rules.subprocess, "check_output")
    def test_undo(self, read, run):
        listed = ['{"nftables":[{"set":{}}]}', '{"nftables":[{"set":{"elem":[1001]}}]}']
        member = [0]
        read.side_effect = lambda *_, **__: listed[member[0]]
        run.side_effect = lambda argv, **__: member.__setitem__(0, int("--offline" in argv))
        entry = rules.change("uid/1001", False, [])
        self.assertIn("--offline", run.call_args.args[0])
        member[0] = 0
        with self.assertRaises(ValueError):
            rules.change("uid/1001", True, [entry])
        member[0] = 1
        rules.change("uid/1001", True, [entry])
        self.assertIn("--online", run.call_args.args[0])

    def test_begin_precedes_the_change_and_the_outcome_is_read_back(self):
        seen = []
        entry = rules.change("kernel.kptr_restrict", False, [],
                             lambda row: seen.append((row["phase"], self.value.read_text().strip())))
        self.assertEqual(seen, [("begin", "0"), ("outcome", "2")])
        self.assertEqual((entry["result"], entry["readback"], entry["boot_id"]), ("complete", "confirmed", "now"))
        self.assertTrue(entry["id"])

    def test_undo_across_boots_and_interrupted_changes(self):
        record = dict(key="kernel.kptr_restrict", old="0", new="2", undo=False, time=1)
        self.value.write_text("2\n")
        for earlier in [dict(record, boot_id="before"), record]:
            with self.assertRaisesRegex(ValueError, "earlier boot.*stays 2"):
                rules.change("kernel.kptr_restrict", True, [earlier])
        self.assertEqual(self.value.read_text().strip(), "2")
        # A begin without an outcome counts only when the live value shows the change.
        begun = dict(record, boot_id="now", id="1", phase="begin", result="begin")
        self.value.write_text("1\n")
        with self.assertRaisesRegex(ValueError, "No matching"):
            rules.change("kernel.kptr_restrict", True, [begun])
        self.value.write_text("2\n")
        self.assertEqual(rules.change("kernel.kptr_restrict", True, [begun])["new"], "0")
        self.assertEqual(self.value.read_text().strip(), "0")

    def test_offline_change_does_not_wait_for_its_own_lock(self):
        """The firewall command locks the audit log, so it must be free while it runs."""
        base = Path(self.tmp.name)
        command = base / "tungral"
        command.write_text(f"""#!{sys.executable}
import fcntl, pathlib
with open({str(base / "audit.jsonl")!r}, "a") as audit:
    fcntl.flock(audit, fcntl.LOCK_EX | fcntl.LOCK_NB)
pathlib.Path({str(base / "done")!r}).touch()
""")
        nft = base / "nft"
        nft.write_text(f"""#!/bin/sh
if [ -e {base / "done"} ]; then echo '{{"nftables":[{{"set":{{"elem":[1001]}}}}]}}'
else echo '{{"nftables":[{{"set":{{}}}}]}}'; fi
""")
        command.chmod(0o755)
        nft.chmod(0o755)
        info = os.stat_result
        with patch.object(rules, "TUNGRAL", str(command)), patch.object(rules, "NFT", str(nft)), \
                patch.object(rules, "LOG", base / "changes.jsonl"), \
                patch.object(rules.os, "geteuid", return_value=0), \
                patch.object(rules.os, "fchown"), patch.object(rules.resource, "setrlimit"), \
                patch.object(rules.stat, "S_ISDIR", return_value=True), \
                patch.object(Path, "lstat", lambda _: info((0o040700, 0, 0, 1, 0, 0, 0, 0, 0, 0))), \
                patch.object(rules.os, "fstat", lambda fd, real=os.fstat: info((*real(fd)[:4], 0, 0, *real(fd)[6:10]))), \
                patch.object(sys, "argv", ["backtrack.py", "uid/1001"]):
            rules.main()
        rows = (base / "audit.jsonl").read_text().splitlines()
        self.assertEqual(len(rows), 2)
        self.assertIn('"operation": "backtrack"', rows[0])


if __name__ == "__main__":
    unittest.main()
