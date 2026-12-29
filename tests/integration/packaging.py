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
PROFILES = ROOT / "configs/apparmor/tungral-profiles"
OWN = {"tungrald", "tungral-wids", "tungral-panel"}
SYSTEM = {"Xorg", "NetworkManager", "bluetoothd", "weston", "pipewire"}


def built_cli():
    """The installer asks the CLI which programs already have another profile."""
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    for build in ("debug", "release"):
        path = target / build / "tungral"
        if path.is_file():
            return path.resolve()
    raise AssertionError(f"Build the CLI first: no tungral binary under {target}")


class Stage:
    def __init__(self, work):
        self.binaries = Path(work) / "target/release"
        self.binaries.mkdir(parents=True)
        for name in ("tungrald", "tungral-wids", "tungral-sandbox"):
            (self.binaries / name).touch(mode=0o755)
        (self.binaries / "tungral").symlink_to(built_cli())
        self.dest = Path(work) / "dest"
        self.policy = self.dest / "etc/apparmor.d"

    def install(self, *options, check=True):
        env = dict(os.environ, DESTDIR=str(self.dest), CARGO_TARGET_DIR=str(self.binaries.parent))
        return subprocess.run([ROOT / "scripts/install.sh", *options], check=check, env=env,
                              capture_output=True, text=True)

    def active(self):
        return {p.name.split(".", 1)[1] for p in self.policy.glob("tungral.*")}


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

    def test_default_and_full_profile_sets(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            # An earlier release put the generator under /usr/local.
            old = stage.dest / "usr/local/lib/systemd/system-generators/tungral-amnesia"
            old.parent.mkdir(parents=True)
            old.touch(mode=0o755)
            stage.install()
            self.assertFalse(old.exists())
            generator = stage.dest / "etc/systemd/system-generators/tungral-amnesia"
            self.assertTrue(os.access(generator, os.X_OK))
            self.assertEqual(stage.active(), OWN)
            for name in ("tungral-wrap-browser", "tungral-wrap-agent", "tungral-isolated"):
                self.assertTrue(os.access(stage.dest / "usr/local/bin" / name, os.X_OK))
            # The generated user-runtime-dir@ drop-in runs this path.
            self.assertTrue(os.access(stage.dest / "usr/local/libexec/tungral/user-runtime.sh", os.X_OK))
            stage.install("--system-profiles")
            self.assertEqual(stage.active(), OWN | SYSTEM)
            stage.install("--no-system-profiles")
            self.assertEqual(stage.active(), OWN)
            self.assertNotEqual(stage.install("--unknown", check=False).returncode, 0)

    def test_upgrade_refreshes_installed_system_profiles(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            stage.policy.mkdir(parents=True)
            stale = stage.policy / "tungral.NetworkManager"
            stale.write_text("profile tungral-NetworkManager /usr/sbin/NetworkManager {}\n")
            result = stage.install()
            self.assertEqual(stage.active(), OWN | {"NetworkManager"})
            self.assertEqual(stale.read_text(), (PROFILES / "NetworkManager").read_text())
            self.assertIn("already installed: NetworkManager", result.stdout)
            self.assertIn("--no-system-profiles", result.stdout)

    def test_other_profile_for_the_same_program(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            stage.policy.mkdir(parents=True)
            others = {
                "Xorg": "abi <abi/4.0>,\nprofile Xorg /usr/lib/xorg/Xorg flags=(complain) {\n}\n",
                "local-network": "@{nm}=NetworkManager\nprofile site /usr/{s,}bin/@{nm} {\n}\n",
            }
            for name, text in others.items():
                (stage.policy / name).write_text(text)
            for name in ("Xorg", "NetworkManager"):
                (stage.policy / f"tungral.{name}").write_text("left by an earlier installation\n")
            result = stage.install()
            self.assertEqual(stage.active(), OWN)
            self.assertIn("/etc/apparmor.d/Xorg", result.stderr)
            self.assertIn("/etc/apparmor.d/local-network", result.stderr)
            self.assertIn("Removed the tungral.Xorg profile", result.stdout)
            stage.install("--system-profiles")
            self.assertEqual(stage.active(), OWN | {"bluetoothd", "pipewire", "weston"})
            for name, text in others.items():
                self.assertEqual((stage.policy / name).read_text(), text)
            # A disabled profile is not loaded at boot and does not stand in the way.
            (stage.policy / "disable").mkdir()
            (stage.policy / "disable/Xorg").symlink_to("../Xorg")
            stage.install("--system-profiles")
            self.assertIn("Xorg", stage.active())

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

    def test_lsm_loader_is_restarted(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/tungral-lsm.service")
        self.assertEqual(unit["Unit"]["StartLimitIntervalSec"], "0")
        self.assertEqual(unit["Service"]["Restart"], "always")
        self.assertEqual(unit["Service"]["RestartSec"], "1s")
        self.assertEqual(unit["Service"]["RestartPreventExitStatus"], "78")
        self.assertEqual(unit["Service"]["OOMScoreAdjust"], "-900")

    def test_recovery_does_not_respawn(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/tungral-recovery.service")
        self.assertEqual(unit["Service"]["Restart"], "no")

    def test_apparmor_templates(self):
        for name in sorted(OWN | SYSTEM):
            text = (PROFILES / name).read_text()
            self.assertNotIn("default_allow", text)
            self.assertNotIn("complain", text)
            self.assertIn("audit deny /dev/", text)
            self.assertIn("audit deny /var/lib/tungral", text)
            label = name if name.startswith("tungral") else f"tungral-{name}"
            self.assertIn(f"include if exists <local/{label}>", text)


if __name__ == "__main__":
    unittest.main()
