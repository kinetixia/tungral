#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the staged installer without root or changes to the host."""
import configparser
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ROOT / "configs/apparmor/tungral-profiles"
OWN = {"tungrald", "tungral-wids", "tungral-panel"}
SYSTEM = {"Xorg", "NetworkManager", "bluetoothd", "weston", "pipewire"}


# Stands for apparmor_parser and the kernel: -r stores a profile's text under its name, -R drops it.
PARSER = r"""#!/bin/bash
set -eu
echo "$*" >> "$STUB/calls"
binary=no
if [[ $1 == -B ]]; then binary=yes; shift; fi
file=${@: -1}
base=${file##*/}
# A saved binary policy is named after its profile and not after the profile file.
[[ $binary == no ]] || base=tungral.${base%.policy}
if [[ $1 == -r ]]; then
    if grep -qsx "$base" "$STUB/fail-once"; then rm "$STUB/fail-once"; touch "$STUB/failed"; exit 1; fi
    if [[ -e $STUB/failed ]] && grep -qsx "$base" "$STUB/fail-after"; then exit 1; fi
fi
name=$(sed -n 's/^profile \([^ ]*\).*/\1/p' "$file" | head -n 1)
[[ -n $name ]]
slot=$DESTDIR/sys/kernel/security/apparmor/policy/profiles/$name.0
if [[ $1 == -R ]]; then
    rm "$STUB/loaded/$name"
    rm -rf "$slot"
else
    cp "$file" "$STUB/loaded/$name"
    mkdir -p "$slot"
    echo "$name" > "$slot/name"
    echo enforce > "$slot/mode"
    sum=$(sha256sum < "$file")
    echo "${sum%% *}" > "$slot/sha256"
    echo "${sum%% *}" > "$slot/raw_sha256"
    [[ -e $STUB/no-export ]] || cp "$file" "$slot/raw_data"
fi
list=$DESTDIR/sys/kernel/security/apparmor/profiles
: > "$list"
for item in "$STUB"/loaded/*; do
    [[ ! -e $item ]] || echo "${item##*/} (enforce)" >> "$list"
done
"""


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


class Records(unittest.TestCase):
    """The shell helper that writes the administrative records, against a private directory."""

    def script(self, state, body):
        head = f'set -euo pipefail\n. "{ROOT}/scripts/record.sh"\naudit_dir="{state}"\n'
        return subprocess.run(["bash", "-c", head + body], capture_output=True, text=True, timeout=60)

    @staticmethod
    def rows(state):
        return [json.loads(line) for line in (state / "audit.jsonl").read_text().splitlines() if line]

    def test_begin_and_outcome(self):
        with tempfile.TemporaryDirectory() as work:
            state = Path(work) / "state"
            result = self.script(state, "record_begin install /usr/local b\nrecord_end 0 confirmed\n")
            self.assertEqual(result.returncode, 0, result.stderr)
            first, last = self.rows(state)
            self.assertEqual((first["phase"], last["phase"], last["result"]), ("begin", "outcome", "complete"))
            for field in ("id", "boot_id", "uid", "login_uid", "operation", "keys", "unix_time"):
                self.assertEqual(field in first and field in last, True, field)
            self.assertEqual(first["id"], last["id"])
            self.assertEqual((state / "audit.jsonl").stat().st_mode & 0o777, 0o600)

    def test_refusals_and_a_removed_log(self):
        with tempfile.TemporaryDirectory() as work:
            state = Path(work) / "state"
            for value in ('a b', 'a"', "a\\n", ""):
                result = self.script(state, f"record_begin test '{value}'\n")
                self.assertNotEqual(result.returncode, 0, value)
            self.assertFalse(state.exists())
            blocked = Path(work) / "file"
            blocked.write_text("")
            self.assertNotEqual(self.script(blocked, "record_begin test a\n").returncode, 0)
            state.mkdir(mode=0o700)
            (state / "audit.jsonl").symlink_to(blocked)
            self.assertNotEqual(self.script(state, "record_begin test a\n").returncode, 0)
            self.assertEqual(blocked.read_text(), "")
            (state / "audit.jsonl").unlink()
            result = self.script(state, f'record_begin test a\nrm -r "{state}"\nrecord_end 0 confirmed\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(state.exists())

    def test_signals_and_the_lock(self):
        body = ("trap 'record_end $? mismatch' EXIT\ntrap 'exit 1' TERM\nrecord_begin test a\n"
                'if flock -n "$audit_dir/audit.jsonl" true; then echo unlocked; fi\n'
                'record_yield flock -n "$audit_dir/audit.jsonl" true\n'
                'if flock -n "$audit_dir/audit.jsonl" true; then echo unlocked; fi\n'
                "kill -SIGNAL $$\nsleep 5\n")
        for signal, outcomes in (("TERM", ["failed"]), ("KILL", [])):
            with self.subTest(signal), tempfile.TemporaryDirectory() as work:
                state = Path(work) / "state"
                result = self.script(state, body.replace("SIGNAL", signal))
                self.assertNotIn("unlocked", result.stdout)
                self.assertEqual([r["result"] for r in self.rows(state)], ["begin", *outcomes], result.stderr)


class Packaging(unittest.TestCase):
    def test_platform_refusal_precedes_writes(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            cli = stage.binaries / "tungral"
            cli.unlink()
            cli.write_text('#!/bin/sh\n[ "$1" = platform-check ] && exit 42\nexit 1\n')
            cli.chmod(0o755)
            result = stage.install(check=False)
            self.assertEqual(result.returncode, 42)
            self.assertFalse(stage.dest.exists())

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

    def test_upgrade_renames_the_saved_strict_profile(self):
        for saved, expected in (("tinfoil-max", "strict"), ("developer", "developer")):
            with tempfile.TemporaryDirectory() as work:
                stage = Stage(work)
                active = stage.dest / "etc/tungral/active"
                old = stage.dest / "usr/local/share/tungral/profiles/tinfoil-max.toml"
                for path, text in ((active, saved + "\n"), (old, "")):
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                stage.install()
                self.assertEqual(active.read_text(), expected + "\n")
                self.assertFalse(old.exists())
                self.assertTrue(old.with_name("strict.toml").is_file())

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
            (stage.dest / "usr/local/bin").chmod(0o700)
            (stage.dest / "usr/local/bin/other").write_text("not ours")
            (stage.policy / "local").mkdir(parents=True)
            before = self.listing(stage.dest)
            stage.install("--system-profiles")
            stage.install()
            self.uninstall(stage.dest)
            self.assertEqual(self.listing(stage.dest), before)

    def test_uninstall_removes_the_scrub_record_unit(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            stage.install()
            unit = stage.dest / "usr/local/lib/systemd/system/tungral-scrub-record.service"
            link = stage.dest / "etc/systemd/system/multi-user.target.wants/tungral-scrub-record.service"
            record = stage.dest / "var/lib/tungral/scrub.record"
            self.assertTrue(unit.is_file() and link.is_symlink())
            # The administrative log is in the same directory. A second run must not open it.
            stage.install()
            self.assertEqual(record.parent.stat().st_mode & 0o777, 0o700)
            manifest = stage.dest / "usr/local/share/tungral/install.manifest"
            self.assertIn(f" /{link.relative_to(stage.dest)}\n", manifest.read_text())
            record.write_text("boot=x\nstate=completed\n")
            self.uninstall(stage.dest)
            self.assertFalse(unit.exists() or link.is_symlink())
            self.assertTrue(record.is_file())
            stage.install()
            self.uninstall(stage.dest, "--purge")
            self.assertFalse(record.exists() or unit.exists() or link.is_symlink())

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

    @staticmethod
    def stubs(work, names):
        """Commands that record their calls, to stand earlier in PATH than the real ones."""
        folder = Path(work) / "stubs"
        folder.mkdir()
        for name in names:
            (folder / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{folder}/calls"\n')
            (folder / name).chmod(0o755)
        return folder

    def kernel_stage(self, work, *options):
        """A staged installation, with a stand-in for the parser and the kernel's profile list."""
        stage = Stage(work)
        stage.install(*options)
        folder = Path(work) / "parser"
        folder.mkdir()
        parser = folder / "apparmor_parser"
        parser.write_text(PARSER)
        parser.chmod(0o755)
        stage.stub = folder
        stage.kernel = stage.dest / "sys/kernel/security/apparmor/profiles"
        stage.kernel.parent.mkdir(parents=True)
        (folder / "loaded").mkdir()
        stage.kernel.touch()
        for name in sorted(stage.active()):
            self.tool(stage, "apparmor_parser", "-r", "-T", stage.policy / f"tungral.{name}")
        (folder / "calls").write_text("")
        # An upgrade: every profile has a new text.
        stage.source = Path(work) / "source"
        shutil.copytree(PROFILES, stage.source)
        for path in stage.source.iterdir():
            path.write_text(path.read_text() + "# newer\n")
        return stage

    @staticmethod
    def tool(stage, *command, check=True):
        env = dict(os.environ, DESTDIR=str(stage.dest), STUB=str(stage.stub),
                   PATH=f"{stage.stub}:{os.environ['PATH']}")
        return subprocess.run(command, check=check, env=env, capture_output=True, text=True)

    def profile_set(self, stage, *arguments, check=True):
        return self.tool(stage, ROOT / "scripts/profile-set.sh", *arguments, check=check)

    @staticmethod
    def loaded(stage):
        return {path.name: path.read_text() for path in (stage.stub / "loaded").iterdir()}

    def apply(self, stage, add, drop=(), check=False):
        return self.profile_set(stage, "apply", "--load", stage.source, *[f"+{n}" for n in add],
                                *[f"-{n}" for n in drop], check=check)

    def snapshot(self, stage):
        tree = self.listing(stage.dest)
        return {name: value for name, value in tree.items()
                if name.startswith("etc/") or name.endswith("install.manifest")}

    ORDER = ["tungrald", "tungral-panel", "tungral-wids", "NetworkManager", "Xorg", "bluetoothd",
             "pipewire", "weston"]

    def test_clean_installations_name_what_they_did(self):
        for options, expected in ((("--no-system-profiles",), OWN), ((), OWN | SYSTEM)):
            with self.subTest(options), tempfile.TemporaryDirectory() as work:
                stage = Stage(work)
                out = stage.install(*options).stdout
                self.assertEqual(stage.active(), expected)
                for title in ("Selected profiles: ", "New or replaced profile files: "):
                    line = next(l for l in out.splitlines() if l.startswith(title))
                    self.assertEqual(set(line[len(title):].split()), expected)
                self.assertIn("Removed profiles: none", out)
                self.assertEqual("Skipped: NetworkManager" in out, bool(options))
                again = stage.install(*options).stdout
                self.assertIn("New or replaced profile files: none", again)

    def test_late_load_failure_restores_the_earlier_profiles(self):
        for before, add, drop in (("--no-system-profiles", self.ORDER, ()),
                                  ("--system-profiles", self.ORDER[:3], self.ORDER[3:])):
            with self.subTest(before), tempfile.TemporaryDirectory() as work:
                stage = self.kernel_stage(work, before)
                tree, labels = self.snapshot(stage), self.loaded(stage)
                (stage.stub / "fail-once").write_text(f"tungral.{add[-1]}\n")
                old_mask = os.umask(0o077)
                try:
                    result = self.apply(stage, add, drop)
                finally:
                    os.umask(old_mask)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"failed while loading tungral.{add[-1]}", result.stderr)
                self.assertIn("in place again", result.stderr)
                self.assertEqual(self.snapshot(stage), tree)
                self.assertEqual(self.loaded(stage), labels)
                # A profile that was loaded before is only ever replaced.
                removed = [l for l in (stage.stub / "calls").read_text().splitlines() if l.startswith("-R")]
                for name in labels:
                    self.assertFalse([l for l in removed if l.endswith("/tungral." + name.removeprefix("tungral-"))])
                self.assertFalse((stage.dest / "usr/local/share/tungral/profiles-previous.new").exists())

    def test_failure_while_undoing_is_reported_and_can_be_finished(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.kernel_stage(work, "--no-system-profiles")
            tree, labels = self.snapshot(stage), self.loaded(stage)
            (stage.stub / "fail-once").write_text("tungral.weston\n")
            (stage.stub / "fail-after").write_text("tungral.tungrald\n")
            result = self.apply(stage, self.ORDER)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Failed to load tungrald", result.stderr)
            self.assertIn("not complete", result.stderr)
            self.assertNotIn("in place again", result.stderr)
            self.assertNotEqual(self.apply(stage, self.ORDER).returncode, 0)
            (stage.stub / "fail-after").unlink()
            self.profile_set(stage, "restore", "--load")
            self.assertEqual(self.snapshot(stage), tree)
            self.assertEqual(self.loaded(stage), labels)

    def test_way_back_from_the_last_change(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.kernel_stage(work, "--no-system-profiles")
            tree, labels = self.snapshot(stage), self.loaded(stage)
            self.apply(stage, self.ORDER, check=True)
            self.assertEqual(len(self.loaded(stage)), 8)
            self.profile_set(stage, "restore", "--load")
            self.assertEqual(self.snapshot(stage), tree)
            self.assertEqual(self.loaded(stage), labels)
            self.assertNotEqual(self.profile_set(stage, "restore", "--load", check=False).returncode, 0)

    def test_a_loaded_policy_that_differs_from_its_file_comes_back(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.kernel_stage(work, "--no-system-profiles")
            edited = Path(work) / "tungral.tungrald"
            edited.write_text((stage.policy / "tungral.tungrald").read_text() + "# loaded only\n")
            self.tool(stage, "apparmor_parser", "-r", edited)
            before = self.loaded(stage)
            # A late failure.
            (stage.stub / "fail-once").write_text("tungral.weston\n")
            self.assertNotEqual(self.apply(stage, self.ORDER).returncode, 0)
            self.assertEqual(self.loaded(stage), before)
            # A run whose files are all unchanged still replaces the edit, so it keeps a way back.
            own = self.ORDER[:3]
            for name in own:
                shutil.copy(stage.policy / f"tungral.{name}", stage.source / name)
            self.apply(stage, own, check=True)
            self.assertNotEqual(self.loaded(stage), before)
            self.profile_set(stage, "restore", "--load")
            self.assertEqual(self.loaded(stage), before)

    def test_a_policy_that_is_not_exported_is_loaded_from_its_file_and_named(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.kernel_stage(work, "--no-system-profiles")
            shutil.rmtree(stage.dest / "sys/kernel/security/apparmor/policy")
            (stage.stub / "no-export").touch()
            for name in self.ORDER[:3]:
                self.tool(stage, "apparmor_parser", "-r", stage.policy / f"tungral.{name}")
            labels = self.loaded(stage)
            (stage.stub / "fail-once").write_text("tungral.weston\n")
            result = self.apply(stage, self.ORDER)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not export the loaded policy of tungrald", result.stderr)
            self.assertEqual(self.loaded(stage), labels)

    def test_way_back_keeps_later_changes(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.kernel_stage(work, "--system-profiles")
            self.apply(stage, self.ORDER[:3], self.ORDER[3:], check=True)
            edited = stage.policy / "tungral.tungrald"
            edited.write_text("profile tungrald /usr/local/bin/tungrald {}\n")
            # Disabled and unloaded by hand after the run.
            (stage.policy / "disable").mkdir(exist_ok=True)
            (stage.policy / "disable/tungral.tungral-wids").symlink_to("../tungral.tungral-wids")
            self.tool(stage, "apparmor_parser", "-R", stage.policy / "tungral.tungral-wids")
            result = self.profile_set(stage, "restore", "--load")
            self.assertIn("Kept /etc/apparmor.d/tungral.tungrald", result.stdout)
            self.assertEqual(edited.read_text(), "profile tungrald /usr/local/bin/tungrald {}\n")
            self.assertTrue((stage.policy / "disable/tungral.tungral-wids").is_symlink())
            self.assertNotIn("tungral-wids", self.loaded(stage))
            self.assertEqual(stage.active(), OWN | SYSTEM)
            self.assertIn("tungral-weston", self.loaded(stage))

    def test_locally_edited_profile_is_saved(self):
        for change in ((), ("--no-system-profiles",)):
            with self.subTest(change), tempfile.TemporaryDirectory() as work:
                stage = Stage(work)
                stage.install()
                local = stage.policy / "local/tungral-weston"
                local.parent.mkdir(exist_ok=True)
                local.write_text("# kept rule\n")
                edited = stage.policy / "tungral.weston"
                text = edited.read_text() + "# my rule\n"
                edited.write_text(text)
                out = stage.install(*change).stdout
                saved = list((stage.dest / "etc/tungral/saved-profiles").iterdir())
                self.assertEqual([p.read_text() for p in saved], [text])
                self.assertIn(f"/etc/tungral/saved-profiles/{saved[0].name}", out)
                self.assertIn("local/tungral-weston", out)
                self.assertEqual(local.read_text(), "# kept rule\n")
                self.assertFalse((stage.policy / saved[0].name).exists())
                # The person's text stays on removal, is named, and goes only with --purge.
                out = self.uninstall(stage.dest).stdout
                self.assertIn(f"Kept a saved profile text: /etc/tungral/saved-profiles/{saved[0].name}", out)
                self.assertEqual(saved[0].read_text(), text)
                for gone in ("usr/local/libexec/tungral/profile-set.sh", "usr/local/share/tungral/profiles-previous"):
                    self.assertFalse((stage.dest / gone).exists(), gone)
                stage.install()
                self.uninstall(stage.dest, "--purge")
                self.assertFalse(saved[0].exists())

    def test_installed_way_back_restores_the_xorg_handling(self):
        stock = "abi <abi/4.0>,\nprofile Xorg /usr/lib/xorg/Xorg flags=(complain) {\n}\n"
        with tempfile.TemporaryDirectory() as work:
            stage = Stage(work)
            stage.policy.mkdir(parents=True)
            (stage.policy / "Xorg").write_text(stock)
            status = stage.dest / "var/lib/dpkg/status"
            status.parent.mkdir(parents=True)
            status.write_text(
                "Package: apparmor\nStatus: install ok installed\nArchitecture: amd64\n"
                "Version: 4.1.0-1\nMaintainer: t\nDescription: t\n"
                f"Conffiles:\n /etc/apparmor.d/Xorg {hashlib.md5(stock.encode()).hexdigest()}\n\n")
            stage.install("--no-system-profiles")
            stage.install()
            self.assertTrue((stage.policy / "disable/Xorg").is_symlink())
            back = stage.dest / "usr/local/libexec/tungral/profile-set.sh"
            subprocess.run([back, "restore"], check=True, env=dict(os.environ, DESTDIR=str(stage.dest)))
            self.assertEqual(stage.active(), OWN)
            self.assertFalse((stage.policy / "disable/Xorg").is_symlink())
            self.assertFalse((stage.dest / "etc/tungral/xorg-profile-disabled").exists())
            manifest = (stage.dest / "usr/local/share/tungral/install.manifest").read_text()
            self.assertNotIn("tungral.weston", manifest)

    def test_staged_runs_leave_the_host_alone(self):
        with tempfile.TemporaryDirectory() as work:
            stage = self.full_stage(work)
            folder = self.stubs(work, ("apparmor_parser", "systemctl", "systemd-sysusers", "systemd-tmpfiles",
                                       "useradd", "userdel", "nft", "sysctl", "udevadm", "dbus-send",
                                       "runuser", "aa-complain", "aa-enforce", "update-grub"))
            (Path(work) / "tmp").mkdir()
            stage.env.update(PATH=f"{folder}:{os.environ['PATH']}", TMPDIR=f"{work}/tmp",
                             PYTHONDONTWRITEBYTECODE="1")
            env = dict(os.environ, DESTDIR=str(stage.dest), CARGO_TARGET_DIR=str(stage.binaries.parent),
                       **stage.env)
            script = 'set -e; ' + "; ".join(
                f'"$1" {option}' for option in ("", "--no-system-profiles", "--system-profiles"))
            script += '; "$2" restore; "$3"'
            # Every mount is read-only except the work directory, so a write elsewhere fails.
            jail = ('import ctypes, os, sys\n'
                    'libc = ctypes.CDLL(None, use_errno=True)\n'
                    'def attr(path, on, off, flags):\n'
                    '    value = (ctypes.c_uint64 * 4)(on, off, 0, 0)\n'
                    '    if libc.syscall(442, -100, path.encode(), flags, value, 32):\n'
                    '        raise OSError(ctypes.get_errno(), path)\n'
                    'work = sys.argv[1]\n'
                    'if libc.mount(work.encode(), work.encode(), None, 0x1000, None):\n'
                    '    raise OSError(ctypes.get_errno(), work)\n'
                    'attr("/", 1, 0, 0x8000)\n'
                    'attr(work, 0, 1, 0)\n'
                    'os.execvp(sys.argv[2], sys.argv[2:])\n')
            libexec = stage.dest / "usr/local/libexec/tungral"
            result = subprocess.run(
                ["unshare", "-rm", "--propagation", "private", sys.executable, "-I", "-c", jail, work,
                 "bash", "-c", script, "bash", ROOT / "scripts/install.sh", libexec / "profile-set.sh",
                 libexec / "uninstall.sh"], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((folder / "calls").exists(), "a staged run called a tool that acts on the host")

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
