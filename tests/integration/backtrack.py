#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise undo with a mock nftables set without changing the host."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("rules", root / "scripts/backtrack.py")
rules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rules)
rules.CONFIG = root / "configs/sysctl/99-tungral.conf"


class Changes(unittest.TestCase):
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
        read.return_value = '{"nftables":[{"set":{}}]}'
        entry = rules.change("uid/1001", False, [])
        self.assertIn("--offline", run.call_args.args[0])
        with self.assertRaises(ValueError):
            rules.change("uid/1001", True, [entry])
        read.return_value = '{"nftables":[{"set":{"elem":[1001]}}]}'
        rules.change("uid/1001", True, [entry])
        self.assertIn("--online", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
