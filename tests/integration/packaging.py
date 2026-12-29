#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the staged installer without root or changes to the host."""
import configparser
import hashlib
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
        self.env = {}

    def install(self, *options, check=True):
        env = dict(os.environ, DESTDIR=str(self.dest), CARGO_TARGET_DIR=str(self.binaries.parent), **self.env)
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
            stage.install("--no-system-profiles")
            self.assertFalse(old.exists())
            generator = stage.dest / "etc/systemd/system-generators/tungral-amnesia"
            self.assertTrue(os.access(generator, os.X_OK))
            self.assertEqual(stage.active(), OWN)
            for name in ("tungral-wrap-browser", "tungral-wrap-agent", "tungral-isolated"):
                self.assertTrue(os.access(stage.dest / "usr/local/bin" / name, os.X_OK))
            # The generated user-runtime-dir@ drop-in runs this path.
            self.assertTrue(os.access(stage.dest / "usr/local/libexec/tungral/user-runtime.sh", os.X_OK))
            stage.install()
            self.assertEqual(stage.active(), OWN | SYSTEM)
            stage.install("--no-system-profiles")
            self.assertEqual(stage.active(), OWN)
            stage.install("--system-profiles")
            self.assertEqual(stage.active(), OWN | SYSTEM)
            self.assertNotEqual(stage.install("--unknown", check=False).returncode, 0)

    def test_upgrade_refreshes_installed_system_profiles(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            stage.policy.mkdir(parents=True)
            stale = stage.policy / "tungral.NetworkManager"
            stale.write_text("profile tungral-NetworkManager /usr/sbin/NetworkManager {}\n")
            stage.install()
            self.assertEqual(stale.read_text(), (PROFILES / "NetworkManager").read_text())

    def test_only_the_unchanged_xorg_package_profile_is_disabled(self):
        stock = "abi <abi/4.0>,\nprofile Xorg /usr/lib/xorg/Xorg flags=(complain) {\n}\n"
        for case in ("stock", "edited", "enforced"):
            with self.subTest(case), tempfile.TemporaryDirectory() as work:
                stage = Stage(work)
                stage.policy.mkdir(parents=True)
                text = stock.replace("flags=(complain) ", "") if case == "enforced" else stock
                (stage.policy / "Xorg").write_text(text)
                known = hashlib.md5(b"other" if case == "edited" else text.encode()).hexdigest()
                status = stage.dest / "var/lib/dpkg/status"
                status.parent.mkdir(parents=True)
                status.write_text(
                    "Package: apparmor\nStatus: install ok installed\nArchitecture: amd64\n"
                    "Version: 4.1.0-1\nMaintainer: t\nDescription: t\n"
                    f"Conffiles:\n /etc/apparmor.d/Xorg {known}\n\n")
                before = self.listing(stage.dest)
                result = stage.install()
                link = stage.policy / "disable/Xorg"
                self.assertEqual(link.is_symlink(), case == "stock", result.stderr)
                self.assertEqual("Xorg" in stage.active(), case == "stock")
                self.assertEqual((stage.policy / "Xorg").read_text(), text)
                if case != "stock":
                    self.assertIn("/etc/apparmor.d/Xorg", result.stderr)
                    continue
                stage.install()
                self.assertIn("Xorg", stage.active())
                self.uninstall(stage.dest)
                self.assertEqual(self.listing(stage.dest), before)
                stage.install()
                result = stage.install("--no-system-profiles")
                self.assertFalse(link.is_symlink())
                self.assertIn("Restored Debian's Xorg profile", result.stdout)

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
            self.assertEqual(stage.active(), OWN | {"bluetoothd", "pipewire", "weston"})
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

    @staticmethod
    def listing(top):
        """Every entry below `top` with its type, mode and content."""
        found = {}
        for path in sorted(top.rglob("*")):
            if path.is_symlink():
                value = os.readlink(path)
            elif path.is_file():
                value = hashlib.sha256(path.read_bytes()).hexdigest()
            else:
                value = "directory"
            found[str(path.relative_to(top))] = (path.lstat().st_mode, value)
        return found

    @staticmethod
    def uninstall(dest, *options, check=True):
        return subprocess.run([dest / "usr/local/libexec/tungral/uninstall.sh", *options], check=check,
                              env=dict(os.environ, DESTDIR=str(dest)), capture_output=True, text=True)

    def full_stage(self, work):
        stage = Stage(work)
        bpf = Path(work) / "bpf"
        bpf.mkdir(exist_ok=True)
        (bpf / "tungral-monitor").touch(mode=0o755)
        (bpf / "tungral_lsm.bpf.o").touch()
        stage.env["BPF_BUILD"] = str(bpf)
        return stage

    def test_every_installed_file_is_removable(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            stage.install("--system-profiles")
            manifest = stage.dest / "usr/local/share/tungral/install.manifest"
            listed = {line.split(" ", 2)[2].lstrip("/") for line in manifest.read_text().splitlines()}
            written = {name for name, (_, value) in self.listing(stage.dest).items() if value != "directory"}
            written.remove(str(manifest.relative_to(stage.dest)))
            self.assertIn("usr/local/libexec/tungral/tungral_lsm.bpf.o", written)
            self.assertEqual(written - listed, set(), "install.sh wrote files that the manifest does not list")

    def test_directories_of_the_offline_drop_ins_are_listed(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            stage.install()
            manifest = stage.dest / "usr/local/share/tungral/install.manifest"
            for service in ("systemd-resolved", "avahi-daemon", "nscd", "cups"):
                self.assertIn(f"d - /etc/systemd/system/{service}.service.d\n", manifest.read_text())

    def test_uninstall_restores_the_tree(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            (stage.dest / "usr/local/bin").mkdir(parents=True)
            (stage.dest / "usr/local/bin/other").write_text("not ours")
            (stage.policy / "local").mkdir(parents=True)
            before = self.listing(stage.dest)
            stage.install("--system-profiles")
            stage.install()
            self.uninstall(stage.dest)
            self.assertEqual(self.listing(stage.dest), before)

    def test_uninstall_keeps_changed_files_and_data(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            stage.install()
            edited = stage.dest / "usr/lib/sysusers.d/tungral.conf"
            edited.write_text("edited by the administrator\n")
            settings = stage.dest / "etc/tungral/active"
            settings.write_text("developer\n")
            local = stage.policy / "local/tungral-wids"
            local.parent.mkdir(exist_ok=True)
            local.write_text("# local rule\n")
            result = self.uninstall(stage.dest)
            self.assertIn("Kept a changed file: /usr/lib/sysusers.d/tungral.conf", result.stdout)
            self.assertTrue(edited.is_file() and settings.is_file() and local.is_file())
            self.assertFalse((stage.dest / "usr/local/bin/tungrald").exists())
            # The manifest stays while a file is left, so a second run can finish.
            edited.unlink()
            stage.install()
            self.uninstall(stage.dest, "--purge")
            self.assertFalse(settings.exists() or local.exists())
            self.assertFalse((stage.dest / "usr/local").exists())

    @unittest.skipUnless(subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode == 0,
                         "Needs a user and mount namespace")
    def test_uninstall_refuses_while_volatile_storage_is_active(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            stage.install()
            before = self.listing(stage.dest)
            mount = Path(work) / "volatile"
            mount.mkdir()
            result = subprocess.run(
                ["unshare", "-rm", "sh", "-c", 'mount -t tmpfs tungral-volatile "$1" && exec "$2"', "sh",
                 mount, stage.dest / "usr/local/libexec/tungral/uninstall.sh"],
                env=dict(os.environ, DESTDIR=str(stage.dest)), capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("amnesia off", result.stderr)
            self.assertEqual(self.listing(stage.dest), before)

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

    def test_lsm_starts_before_logins(self):
        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/tungral-lsm.service")
        self.assertEqual(unit["Unit"]["DefaultDependencies"], "no")
        for target in ("sysinit.target", "systemd-user-sessions.service", "display-manager.service"):
            self.assertIn(target, unit["Unit"]["Before"].split())
        self.assertEqual(unit["Install"]["WantedBy"], "sysinit.target")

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
