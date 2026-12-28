#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the staged installer without root or changes to the host."""
import configparser
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Packaging(unittest.TestCase):
    def test_optional_templates(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "source"
            for folder in ("scripts", "ui", "configs/sysusers"):
                shutil.copytree(ROOT / folder, source / folder)
            for name in ("LICENSE", "TRADEMARK.md"):
                shutil.copy(ROOT / name, source)
            binaries = source / "target/release"
            binaries.mkdir(parents=True)
            for name in ("tungral", "tungrald", "tungral-wids", "tungral-sandbox"):
                (binaries / name).touch(mode=0o755)
            for case in ("missing", "empty", "partial"):
                dest = Path(work) / case
                if case == "empty":
                    for folder in ("configs/dbus", "configs/apparmor/tungral-profiles", "systemd/user"):
                        (source / folder).mkdir(parents=True)
                if case == "partial":
                    (source / "systemd/user/example.slice").touch()
                    (source / "configs/dbus/example.conf").touch()
                    (source / "configs/apparmor/tungral-profiles/example").touch()
                env = dict(os.environ, DESTDIR=str(dest), CARGO_TARGET_DIR=str(binaries.parent))
                subprocess.run(["bash", source / "scripts/install.sh"], check=True, env=env)
                self.assertTrue((dest / "usr/local/bin/tungrald").is_file())
                self.assertFalse(any("*" in p.name for p in dest.rglob("*")))
            self.assertTrue((dest / "usr/local/lib/systemd/user/example.slice").is_file())
            self.assertTrue((dest / "etc/dbus-1/system.d/example.conf").is_file())
            self.assertTrue((dest / "usr/local/share/tungral/configs/apparmor/tungral-profiles/example").is_file())

    def test_recovery_does_not_respawn(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/tungral-recovery.service")
        self.assertEqual(unit["Service"]["Restart"], "no")

    def test_apparmor_templates(self):
        profiles = ROOT / "configs/apparmor/tungral-profiles"
        for name in ("tungrald", "tungral-panel", "tungral-wids", "NetworkManager",
                     "Xorg", "bluetoothd", "pipewire", "weston"):
            text = (profiles / name).read_text()
            self.assertNotIn("default_allow", text)
            self.assertNotIn("complain", text)
            self.assertIn("deny /dev/", text)
            self.assertIn("deny /var/lib/tungral", text)


if __name__ == "__main__":
    unittest.main()
