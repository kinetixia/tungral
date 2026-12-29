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

    def test_default_and_reduced_profile_sets(self):
        with tempfile.TemporaryDirectory() as work:
            binaries = Path(work) / "target/release"
            binaries.mkdir(parents=True)
            for name in ("tungral", "tungrald", "tungral-wids", "tungral-sandbox"):
                (binaries / name).touch(mode=0o755)
            services = {"tungrald", "tungral-wids", "tungral-panel"}
            system = {"Xorg", "NetworkManager", "bluetoothd", "weston", "pipewire"}
            for option, expected in [([], services | system), (["--no-system-profiles"], services)]:
                dest = Path(work) / str(len(expected))
                env = dict(os.environ, DESTDIR=str(dest), CARGO_TARGET_DIR=str(binaries.parent))
                # An earlier release put the generator under /usr/local.
                old = dest / "usr/local/lib/systemd/system-generators/tungral-amnesia"
                old.parent.mkdir(parents=True)
                old.touch(mode=0o755)
                subprocess.run([ROOT / "scripts/install.sh", *option], check=True, env=env)
                self.assertFalse(old.exists())
                generator = dest / "etc/systemd/system-generators/tungral-amnesia"
                self.assertTrue(os.access(generator, os.X_OK))
                active = (dest / "etc/apparmor.d").glob("tungral.*")
                self.assertEqual({p.name.split(".", 1)[1] for p in active}, expected)
                for name in ("tungral-wrap-browser", "tungral-wrap-agent", "tungral-isolated"):
                    self.assertTrue(os.access(dest / "usr/local/bin" / name, os.X_OK))
                # The generated user-runtime-dir@ drop-in runs this path.
                self.assertTrue(os.access(dest / "usr/local/libexec/tungral/user-runtime.sh", os.X_OK))

    def test_desktop_entry(self):
        launcher = configparser.ConfigParser(interpolation=None)
        launcher.read(ROOT / "ui/tungral.desktop")
        entry = launcher["Desktop Entry"]
        self.assertEqual(entry["Name"], "Tungral")
        self.assertEqual(entry["Exec"], "/usr/local/bin/tungral-panel")
        self.assertTrue(entry["Comment"].strip())

    def test_lsm_readiness(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/tungral-lsm.service")
        self.assertEqual(unit["Service"]["Type"], "notify")
        self.assertEqual(unit["Service"]["Environment"], "TUNGRAL_LSM_MODE=enforce")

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
