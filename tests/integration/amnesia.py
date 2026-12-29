#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run the boot generator and the runtime directory helper against fixtures in private namespaces."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "scripts/tungral-amnesia-generator.sh"
WIPE = ROOT / "systemd/tungral-memory-wipe.service"
RUNTIME = ROOT / "scripts/user-runtime.sh"
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
EARLIER = "00000000-0000-4000-8000-000000000000"
HEADER = "# Managed by Tungral amnesia\n"
ALICE = "alice:x:1000:1001::/home/alice:/bin/bash\n"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n" + ALICE
TARGET = "tungral-volatile.target"
ACTIVATION = f"local-fs.target.requires/{TARGET}"
MARKER = "tungral-amnesia-degraded.service"
WANTED = f"sysinit.target.wants/{MARKER}"
DROP_IN = "user-runtime-dir@.service.d/50-tungral-noswap.conf"
DROP_IN_TEXT = "[Service]\nExecStartPre=-/usr/local/libexec/tungral/user-runtime.sh %i\n"
BAD_CONFIG = "unsafe or malformed"
BAD_ACCOUNT = "does not match /etc/passwd"
NO_SCRUB = "tungral-memory-wipe.service was not available when the boot started"
NO_WRITE = "could not write"
INCOMPLETE = "does not match the volatile storage active in this boot"
SOURCE = "tungral-volatile"
ROOT_ONLY = "only real root can give a tmpfs or a file to another user"
# The fixtures replace /etc, /usr/local, the command line and the cgroup tree for this process
# tree only. Paths stay relative to the fixture because live mounts may cover /tmp.
SANDBOX = r"""
set -eu
base=$1 scripts=$2 early=$3 live=$4
shift 4
cd "$base"
mount --bind "$scripts" scripts
mount --bind etc /etc
mount --bind local /usr/local
mount --bind cmdline /proc/cmdline
mount --bind cgroup /sys/fs/cgroup
if [[ -n $live ]]; then
    mount -t tmpfs tmpfs /run
    mkdir /run/user
    mount -t tmpfs tmpfs /home
    while read -r source where options; do
        mkdir -p "$where"
        mount -t tmpfs -o "$options" "$source" "$where"
    done <<< "$live"
fi
if [[ -n $early ]]; then mount -t tmpfs -o "$early" tmpfs early; fi
status=0
"$@" || status=$?
if [[ -n $early ]]; then cp -a early/. result/; fi
echo "$status" > status
"""
# /run is replaced too, so the helper only ever sees an empty /run/user of its own.
LOGIN = r"""
set -eu
base=$1 premounted=$2
shift 2
mount --bind "$base/etc" /etc
if [[ -f $base/getent ]]; then mount --bind "$base/getent" /usr/bin/getent; fi
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir /run/user
if [[ -n $premounted ]]; then
    mkdir "/run/user/$premounted"
    mount -t tmpfs -o mode=0755 tmpfs "/run/user/$premounted"
fi
status=0
"$@" || status=$?
ls -A /run/user > "$base/entries"
grep " /run/user/" /proc/self/mountinfo > "$base/mounts" || true
stat -c "%n %u %g %a" /run/user/* > "$base/owners" 2>/dev/null || true
echo "$status" > "$base/status"
"""
USERNS = ["unshare", "--user", "--map-root-user", "--mount"]
MOUNTNS = ["unshare", "--mount", "--propagation", "private"]


def config(spec="none", boot=EARLIER):
    return HEADER + spec + "\n" + (f"boot {boot}\n" if boot else "")


def tree(root):
    found = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            found[str(path.relative_to(root))] = "-> " + os.readlink(path)
        elif path.is_file():
            found[str(path.relative_to(root))] = path.read_text()
    return found


class Host:
    """One fixture filesystem. Files created here appear root-owned inside the namespace."""

    def __init__(self, base, text=None, cmdline="quiet", passwd=PASSWD, wipe=True):
        self.base = base
        self.etc = base / "etc"
        self.cfg = self.etc / "tungral/amnesia.conf"
        self.normal, self.early, self.late = (base / n for n in ("normal", "early", "late"))
        units = base / "local/lib/systemd/system"
        libexec = base / "local/libexec/tungral"
        for folder in (self.cfg.parent, self.etc / "alternatives", units, libexec,
                       self.normal, self.early, self.late, base / "result",
                       base / "cgroup", base / "scripts"):
            folder.mkdir(parents=True)
        self.live = []
        # Debian resolves awk through /etc, which the fixture replaces.
        (self.etc / "alternatives/awk").symlink_to("/usr/bin/mawk")
        (self.etc / "passwd").write_text(passwd)
        (base / "cmdline").write_text(cmdline + "\n")
        if wipe:
            shutil.copy(WIPE, units)
            (libexec / "ram-wipe.sh").write_text("#!/bin/sh\n")
            (libexec / "ram-wipe.sh").chmod(0o755)
        if text is not None:
            self.write(text)

    def write(self, text, mode=0o644):
        self.cfg.write_bytes(text.encode() if isinstance(text, str) else text)
        self.cfg.chmod(mode)

    def mount(self, where, options="mode=0755", source=SOURCE):
        self.live.append(f"{source} {where} {options}")

    def mount_volatile(self, home=None):
        for where in ("/tmp", "/var/tmp", "/run/user"):
            self.mount(where)
        if home:
            name, uid, gid = home
            self.mount(f"/home/{name}", f"mode=0700,uid={uid},gid={gid}")

    def log_in(self):
        (self.base / "cgroup/user.slice").mkdir()

    def enter(self, command, early=""):
        # Real root needs no user namespace and can then mount a tmpfs for another UID.
        namespace = MOUNTNS if os.geteuid() == 0 else USERNS
        done = subprocess.run(
            [*namespace, "bash", "-c", SANDBOX, "sandbox", self.base, GENERATOR.parent, early,
             "\n".join(self.live), *command],
            capture_output=True, text=True, timeout=20, env={"PATH": "/usr/bin:/usr/sbin"})
        status = self.base / "status"
        if done.returncode or not status.is_file():
            raise RuntimeError(f"sandbox setup failed: {done.stderr}")
        done.returncode = int(status.read_text())
        status.unlink()
        return done

    def run(self, early="", arguments=None):
        if arguments is None:
            arguments = ["normal", "early", "late"]
        done = self.enter([f"scripts/{GENERATOR.name}", *arguments], early)
        done.files = tree(self.base / "result" if early else self.early)
        return done

    def reload(self, early=""):
        shutil.rmtree(self.early)
        self.early.mkdir()
        return self.run(early)


def setUpModule():
    with tempfile.TemporaryDirectory() as work:
        try:
            Host(Path(work)).enter(["/usr/bin/true"], "nr_inodes=4")
        except (OSError, RuntimeError) as error:
            raise unittest.SkipTest(f"private user and mount namespaces unavailable: {error}")


class Generator(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.count = 0

    def host(self, *args, **kwargs):
        self.count += 1
        return Host(self.work / str(self.count), *args, **kwargs)

    def assert_nothing(self, host):
        done = host.run()
        self.assertEqual((done.returncode, done.files), (0, {}), done.stderr)
        self.assertEqual((tree(host.normal), tree(host.late)), ({}, {}))

    def assert_set(self, done, home=None, reason=None):
        """home is (name, uid, gid). reason is a fragment of the degraded sentence."""
        mounts = {"tmp.mount": ("/tmp", "mode=1777,size=25%%"),
                  "var-tmp.mount": ("/var/tmp", "mode=1777,size=15%%"),
                  "run-user.mount": ("/run/user", "mode=0755,size=10%%")}
        if home:
            name, uid, gid = home
            mounts[f"home-{name}.mount"] = (f"/home/{name}", f"mode=0700,uid={uid},gid={gid},size=30%%")
        names = {*mounts, TARGET, ACTIVATION, DROP_IN}
        if reason:
            names |= {MARKER, WANTED}
        self.assertEqual(set(done.files), names, done.stderr)
        self.assertEqual(done.returncode, 1 if reason else 0, done.stderr)
        for unit, (where, options) in mounts.items():
            self.assertEqual(done.files[unit], (
                f"[Unit]\nDescription=Mount {where} in temporary memory for this boot\n"
                "After=tungral-memory-wipe.service\nBefore=local-fs.target\n\n"
                f"[Mount]\nWhat={SOURCE}\nWhere={where}\nType=tmpfs\n"
                f"Options=nosuid,nodev,noswap,{options}\n"))
        target = dict(line.split("=", 1) for line in done.files[TARGET].splitlines() if "=" in line)
        self.assertEqual(target["DefaultDependencies"], "no")
        self.assertEqual(sorted(target["Requires"].split()), sorted(mounts))
        self.assertEqual(sorted(target["After"].split()), sorted(mounts))
        self.assertEqual(target["Wants"], "tungral-memory-wipe.service")
        self.assertEqual(target["Conflicts"], "umount.target")
        self.assertEqual(sorted(target["Before"].split()), ["local-fs.target", "umount.target"])
        self.assertEqual(done.files[ACTIVATION], f"-> ../{TARGET}")
        self.assertEqual(done.files[DROP_IN], DROP_IN_TEXT)
        if reason:
            self.assert_marker(done, reason)

    def assert_marker(self, done, reason):
        self.assertEqual(done.files[WANTED], f"-> ../{MARKER}")
        lines = done.files[MARKER].splitlines()
        for line in ("DefaultDependencies=no", "Type=oneshot", "StandardOutput=journal+console",
                     "ExecStart=/usr/bin/false"):
            self.assertIn(line, lines)
        said = [line for line in lines if line.startswith("ExecStart=/usr/bin/echo ")]
        self.assertEqual(len(said), 1)
        self.assertIn(reason, said[0])
        for special in "%$\\'":
            self.assertNotIn(special, said[0])

    def test_no_config(self):
        self.assert_nothing(self.host())
        self.assert_nothing(self.host(wipe=False, passwd=""))

    def test_recovery_token(self):
        for line in ("tungral.recovery=1", "ro tungral.recovery=1 quiet", "ro\ttungral.recovery=1"):
            for text in (config("alice 1000 1001"), "broken\n"):
                with self.subTest(cmdline=line, config=text):
                    self.assert_nothing(self.host(text, cmdline=line))

    def test_similar_tokens_do_not_skip(self):
        for token in ("tungral.recovery=10", "xtungral.recovery=1", "tungral.recovery=1x",
                      "tungralXrecovery=1", "foo.tungral.recovery=1", "tungral.recovery=0",
                      "systemd.setenv=tungral.recovery=1", "tungral.recovery=1,2"):
            with self.subTest(token=token):
                self.assert_set(self.host(config(), cmdline=f"ro {token} quiet").run())

    def test_valid_config(self):
        self.assert_set(self.host(config()).run())
        self.assert_set(self.host(config("alice 1000 1001")).run(), ("alice", 1000, 1001))
        for uid, gid in ((65533, 0), (1000, 4294967295)):
            with self.subTest(uid=uid, gid=gid):
                row = f"Bob_2:x:{uid}:{gid}::/home/Bob_2:\n"
                done = self.host(config(f"Bob_2 {uid} {gid}"), passwd=PASSWD + row).run()
                self.assert_set(done, ("Bob_2", uid, gid))
        done = self.host(config("alice 1000 1001"), passwd=ALICE.rstrip("\n")).run()
        self.assert_set(done, ("alice", 1000, 1001))

    def test_two_line_form(self):
        self.assert_set(self.host(config(boot=None)).run())
        self.assert_set(self.host(config("alice 1000 1001", boot=None)).run(), ("alice", 1000, 1001))

    def test_saved_during_this_boot(self):
        for host in (self.host(config(boot=BOOT)),
                     self.host(config("alice 1000 1001", boot=BOOT)),
                     self.host(config("alice 1000 1001", boot=BOOT), passwd="", wipe=False)):
            self.assert_nothing(host)

    def assert_rejected(self, host):
        done = host.run()
        self.assert_set(done, reason=BAD_CONFIG)
        self.assertNotIn("INJECTED", "".join(done.files.values()))

    def test_malformed_content(self):
        good = config("alice 1000 1001")
        cases = {
            "empty": "", "header only": HEADER, "wrong header": "# Managed by INJECTED\nnone\n",
            "extra line": good + "INJECTED\n", "extra blank line": good + "\n",
            "extra field": config("alice 1000 1001 INJECTED"), "missing field": config("alice 1000"),
            "uid 999": config("low 999 999"), "uid 65534": config("high 65534 65534"),
            "uid 0": config("root 0 0"), "uid leading zero": config("alice 01000 1001"),
            "gid too large": config("big 1000 4294967296"), "gid signed": config("alice 1000 -1"),
            "name with dash": config("a-b 1000 1001"), "name with path": config("../x 1000 1001"),
            "shell in name": config("$(INJECTED) 1000 1001"), "two spaces": config("alice  1000 1001"),
            "trailing space": config("none "), "unknown boot line": HEADER + "none\nINJECTED x\n",
            "upper boot id": config(boot="ABCDEF00-0000-4000-8000-000000000000"),
            "short boot id": config(boot="0000"), "no newline": good.rstrip("\n"),
            "carriage returns": good.replace("\n", "\r\n"), "nul byte": good + "\0",
            "embedded nul": good.replace("alice", "al\0ice"), "oversized": HEADER + "a" * 300 + " 1000 1\n",
        }
        rows = ("low:x:999:999::/home/low:\nhigh:x:65534:65534::/home/high:\n"
                "big:x:1000:4294967296::/home/big:\n")
        for label, text in cases.items():
            with self.subTest(label):
                self.assert_rejected(self.host(text, passwd=PASSWD + rows))

    def test_unsafe_file(self):
        for mode in (0o664, 0o646, 0o666, 0o600, 0o755, 0o4644):
            with self.subTest(mode=oct(mode)):
                host = self.host()
                host.write(config("alice 1000 1001"), mode)
                self.assert_rejected(host)
        for label in ("symlink", "dangling symlink", "directory", "fifo"):
            with self.subTest(label):
                host = self.host()
                if label == "symlink":
                    (host.cfg.parent / "real").write_text(config())
                    host.cfg.symlink_to("real")
                elif label == "dangling symlink":
                    host.cfg.symlink_to("/nonexistent")
                elif label == "directory":
                    host.cfg.mkdir(mode=0o644)
                else:
                    os.mkfifo(host.cfg, 0o644)
                self.assert_rejected(host)

    @unittest.skipUnless(os.geteuid() == 0, ROOT_ONLY)
    def test_foreign_owner(self):
        host = self.host(config("alice 1000 1001"))
        os.chown(host.cfg, 1000, 1000)
        self.assert_rejected(host)

    def test_account_mismatch(self):
        cases = {
            "absent": "root:x:0:0::/root:/bin/sh\n",
            "renamed": "alicia:x:1000:1001::/home/alice:/bin/sh\n",
            "changed uid": "alice:x:1002:1001::/home/alice:\n",
            "changed gid": "alice:x:1000:1002::/home/alice:\n",
            "home elsewhere": "alice:x:1000:1001::/var/home/alice:\n",
            "home of another": "alice:x:1000:1001::/home/bob:\n",
            "home suffix": "alice:x:1000:1001::/home/alice/:\n",
            "duplicate rows": ALICE + ALICE,
            "duplicate then changed": ALICE + "alice:x:1002:1001::/home/alice:\n",
            "changed then duplicate": "alice:x:1002:1001::/home/alice:\n" + ALICE,
            "name prefix": "alice2:x:1000:1001::/home/alice:\n",
        }
        for label, rows in cases.items():
            with self.subTest(label):
                done = self.host(config("alice 1000 1001"), passwd=rows).run()
                self.assert_set(done, reason=BAD_ACCOUNT)

    def test_scrub_unit_missing(self):
        self.assert_set(self.host(config(), wipe=False).run(), reason=NO_SCRUB)
        done = self.host(config("alice 1000 1001"), wipe=False).run()
        self.assert_set(done, ("alice", 1000, 1001), reason=NO_SCRUB)
        done = self.host(config("alice 1000 1001"), wipe=False, passwd="").run()
        self.assert_set(done, reason=BAD_ACCOUNT)

    def test_missing_early_directory(self):
        for count in (0, 1):
            host = self.host(config())
            done = host.run(arguments=["normal"][:count])
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual((done.files, tree(host.normal)), ({}, {}))

    def test_fstab_units_in_normal_directory(self):
        host = self.host(config("alice 1000 1001"))
        (host.normal / "local-fs.target.requires").mkdir()
        (host.normal / "tmp.mount").write_text("[Mount]\nWhat=/dev/sda2\nWhere=/tmp\n")
        (host.normal / "local-fs.target.requires/tmp.mount").symlink_to("../tmp.mount")
        before = tree(host.normal)
        self.assert_set(host.run(), ("alice", 1000, 1001))
        self.assertEqual(tree(host.normal), before)

    def test_occupied_early_path(self):
        # systemd-debug-generator puts masks in the early directory.
        for name, link in (("tmp.mount", "/dev/null"), ("run-user.mount", "/dev/null"),
                           (TARGET, "/nonexistent"), (ACTIVATION, "/dev/null"),
                           ("local-fs.target.requires", None), (DROP_IN, "/dev/null"),
                           ("user-runtime-dir@.service.d", None)):
            with self.subTest(name):
                host = self.host(config())
                path = host.early / name
                path.parent.mkdir(exist_ok=True)
                if link:
                    path.symlink_to(link)
                else:
                    path.write_text("occupied")
                before = tree(host.early)
                done = host.run()
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(set(done.files), {*before, MARKER, WANTED}, done.stderr)
                self.assertEqual({k: done.files[k] for k in before}, before)
                self.assert_marker(done, NO_WRITE)

    def test_unwritable_marker(self):
        for name in (MARKER, "sysinit.target.wants"):
            with self.subTest(name):
                host = self.host("broken\n")
                (host.early / name).write_text("occupied")
                done = host.run()
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(done.files, {name: "occupied"}, done.stderr)

    def test_read_only_output(self):
        for text in (config("alice 1000 1001"), "broken\n"):
            done = self.host(text).run(early="ro")
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(done.files, {}, done.stderr)

    def sweep(self, option, text, **expected):
        outcomes = []
        for limit in range(1, 15):
            with self.subTest(option=option, limit=limit, config=text):
                done = self.host(text).run(early=f"{option}={limit}")
                if ACTIVATION in done.files:
                    self.assert_set(done, **expected)
                    outcomes.append("complete")
                    continue
                self.assertEqual(done.returncode, 1, done.stderr)
                if done.files:
                    self.assertEqual(set(done.files), {MARKER, WANTED}, done.stderr)
                    self.assert_marker(done, NO_WRITE)
                    outcomes.append("marker")
                else:
                    outcomes.append("nothing")
        order = ["nothing", "marker", "complete"]
        self.assertEqual(outcomes, sorted(outcomes, key=order.index), "more room made it worse")
        return set(outcomes)

    def test_inode_exhaustion(self):
        every = {"nothing", "marker", "complete"}
        self.assertEqual(self.sweep("nr_inodes", config("alice 1000 1001"), home=("alice", 1000, 1001)), every)
        self.assertEqual(self.sweep("nr_inodes", "broken\n", reason=BAD_CONFIG), every)

    def test_block_exhaustion(self):
        # Symlinks and directories need no data block, so the marker always fits here.
        every = {"marker", "complete"}
        self.assertEqual(self.sweep("nr_blocks", config("alice 1000 1001"), home=("alice", 1000, 1001)), every)
        self.assertEqual(self.sweep("nr_blocks", "broken\n", reason=BAD_CONFIG), every)

    def assert_marker_only(self, done, reason):
        self.assertEqual(set(done.files), {MARKER, WANTED}, done.stderr)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assert_marker(done, reason)

    def booted(self, spec="none", home=None, passwd=PASSWD):
        """A boot's generator run, followed by its mounts and a login."""
        host = self.host(config(spec), passwd=passwd)
        boot = host.run()
        host.mount_volatile(home)
        host.log_in()
        return host, boot

    def assert_same(self, done, boot):
        self.assertEqual((done.returncode, done.files), (boot.returncode, boot.files), done.stderr)

    def test_reload_of_active_boot(self):
        for user_slice in (False, True):
            with self.subTest(user_slice=user_slice):
                host = self.host(config())
                boot = host.run()
                self.assert_set(boot)
                host.mount_volatile()
                if user_slice:
                    host.log_in()
                self.assert_same(host.reload(), boot)

    def test_off_and_on_again_keep_the_live_set(self):
        host, boot = self.booted()
        host.cfg.unlink()
        self.assert_same(host.reload(), boot)
        host.write(config(boot=BOOT))
        self.assert_same(host.reload(), boot)
        # A home requested only now waits for the reboot and is not a degraded state.
        host.write(config("alice 1000 1001", boot=BOOT))
        self.assert_same(host.reload(), boot)

    def test_saved_in_a_session_without_live_mounts(self):
        for text in (None, config(boot=BOOT)):
            with self.subTest(config=text):
                host = self.host(text)
                host.log_in()
                self.assert_nothing(host)

    def test_written_in_a_live_session(self):
        for text in ("broken\n", config(boot=None), config("alice 1000 1001", boot=None), config()):
            with self.subTest(config=text):
                host = self.host(text)
                host.log_in()
                self.assert_marker_only(host.run(), INCOMPLETE)
        for text in ("broken\n", config("alice 1000 1001", boot=None)):
            with self.subTest(config=text, live=True):
                host, _ = self.booted()
                host.write(text)
                self.assert_set(host.reload(), reason=INCOMPLETE)

    def test_repaired_account(self):
        for user_slice in (False, True):
            with self.subTest(user_slice=user_slice):
                host = self.host(config("alice 1000 1001"), passwd="")
                self.assert_set(host.run(), reason=BAD_ACCOUNT)
                (host.etc / "passwd").write_text(PASSWD)
                host.mount_volatile()
                if user_slice:
                    host.log_in()
                    self.assert_set(host.reload(), reason=INCOMPLETE)
                else:
                    self.assert_set(host.reload(), ("alice", 1000, 1001))

    def test_private_tmpfs_above_ours(self):
        host, boot = self.booted()
        host.mount("/tmp", source="tmpfs")
        self.assert_same(host.reload(), boot)

    def test_foreign_tmpfs_is_not_ours(self):
        for text, reason in ((None, None), (config(), INCOMPLETE)):
            with self.subTest(config=text):
                host = self.host(text)
                for where, source in (("/tmp", "tmpfs"), ("/var/tmp", SOURCE + "-other"),
                                      ("/home/alice", "tmpfs")):
                    host.mount(where, source=source)
                host.log_in()
                if reason:
                    self.assert_marker_only(host.run(), reason)
                else:
                    self.assert_nothing(host)

    def test_recovery_ignores_live_mounts(self):
        host = self.host(config(), cmdline="tungral.recovery=1")
        host.mount_volatile()
        host.log_in()
        self.assert_nothing(host)

    def test_live_set_without_scrub_unit(self):
        host = self.host(wipe=False)
        host.mount_volatile()
        host.log_in()
        self.assert_set(host.run(), reason=NO_SCRUB)

    @unittest.skipUnless(os.geteuid() == 0, ROOT_ONLY)
    def test_live_home(self):
        home = ("alice", 1000, 1001)
        host, boot = self.booted("alice 1000 1001", home)
        self.assert_set(boot, home)
        self.assert_same(host.reload(), boot)
        (host.etc / "passwd").write_text("")
        self.assert_set(host.reload(), home, reason=INCOMPLETE)
        host.cfg.unlink()
        self.assert_same(host.reload(), boot)
        # The kernel omits uid= and gid= from the options when they are 0.
        host = self.host()
        host.mount("/home/alice", "mode=0700,uid=1000")
        host.log_in()
        done = host.run()
        self.assertIn(",uid=1000,gid=0,", done.files["home-alice.mount"])
        self.assertEqual(done.files[TARGET].count("home-alice.mount"), 2)
        self.assertNotIn("tmp.mount", done.files)

    def test_reload_inode_exhaustion(self):
        home = ("alice", 1000, 1001) if os.geteuid() == 0 else None
        spec = "alice 1000 1001" if home else "none"
        outcomes = []
        for limit in range(1, 15):
            with self.subTest(limit=limit):
                host, _ = self.booted(spec, home)
                done = host.reload(early=f"nr_inodes={limit}")
                if ACTIVATION in done.files:
                    self.assert_set(done, home)
                    outcomes.append("complete")
                    continue
                self.assertEqual(done.returncode, 1, done.stderr)
                if done.files:
                    self.assert_marker_only(done, NO_WRITE)
                outcomes.append("marker" if done.files else "nothing")
        order = ["nothing", "marker", "complete"]
        self.assertEqual(outcomes, sorted(outcomes, key=order.index))
        self.assertEqual(set(outcomes), set(order))

    def test_scrub_runs_after_unmount(self):
        # Mounts are ordered after the scrub unit, so shutdown unmounts them before its ExecStop.
        unit = dict(line.split("=", 1) for line in WIPE.read_text().splitlines() if "=" in line)
        self.assertIn("local-fs.target", unit["Before"].split())
        self.assertNotIn("local-fs.target", unit.get("After", "").split())
        self.assertEqual(unit["RequiresMountsFor"], "/usr/local")
        self.assertEqual(unit["ExecStop"], "/usr/local/libexec/tungral/ram-wipe.sh")

    @unittest.skipUnless(shutil.which("systemd-analyze", path="/usr/bin"), "systemd-analyze not installed")
    def test_systemd_accepts_units(self):
        host = self.host(config("alice 1000 1001", boot=None), passwd="")
        self.assert_set(host.run(), reason=BAD_ACCOUNT)
        marker = (host.early / MARKER).read_text()
        shutil.rmtree(host.early)
        host.early.mkdir()
        (host.etc / "passwd").write_text(PASSWD)
        self.assert_set(host.run(), ("alice", 1000, 1001))
        (host.early / MARKER).write_text(marker)
        # /usr/local on its own partition, which RequiresMountsFor= puts ahead of the scrub unit.
        (host.early / "usr-local.mount").write_text(
            "[Unit]\nBefore=local-fs.target\n\n[Mount]\nWhat=/dev/vdz9\nWhere=/usr/local\nType=ext4\n")
        (host.early / "local-fs.target.requires/usr-local.mount").symlink_to("../usr-local.mount")
        units = ["local-fs.target", "sysinit.target", TARGET, "tungral-memory-wipe.service", MARKER,
                 "usr-local.mount", "tmp.mount", "var-tmp.mount", "run-user.mount", "home-alice.mount",
                 "user-runtime-dir@1000.service"]
        verify = ["/usr/bin/env", f"SYSTEMD_UNIT_PATH={host.early}:",
                  "/usr/bin/systemd-analyze", "verify", "--man=no", *units]
        done = host.enter(verify)
        output = done.stdout + done.stderr
        self.assertEqual(done.returncode, 0, output)
        self.assertNotIn("ordering cycle", output)
        self.assertNotIn("tungral", output)
        # The check above means nothing unless real cycles are reported: the previous
        # ordering of the scrub unit, and a /usr/local that waits for a volatile mount.
        for unit, after in (("tungral-memory-wipe.service", "local-fs.target"),
                            ("usr-local.mount", "tmp.mount")):
            with self.subTest(unit=unit, after=after):
                drop_in = host.early / f"{unit}.d"
                drop_in.mkdir()
                (drop_in / "cycle.conf").write_text(f"[Unit]\nAfter={after}\n")
                done = host.enter(verify)
                self.assertIn("ordering cycle", done.stdout + done.stderr)
                shutil.rmtree(drop_in)


def noswap_refused():
    """The kernel accepts noswap only outside user namespaces, so it needs real root."""
    probe = subprocess.run([*MOUNTNS, "mount", "-t", "tmpfs", "-o", "noswap", "tmpfs", "/mnt"],
                           capture_output=True, text=True, timeout=20)
    return probe.stderr.strip() if probe.returncode else ""


class UserRuntime(unittest.TestCase):
    ROWS = PASSWD + "1000:x:2000:2000::/nonexistent:/bin/sh\n"

    def login(self, *arguments, premounted="", twice=False, getent=None):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            (base / "etc").mkdir()
            (base / "etc/passwd").write_text(self.ROWS)
            if getent:
                (base / "getent").write_text(getent)
                (base / "getent").chmod(0o755)
            command = [RUNTIME, *arguments]
            if twice:
                command = ["bash", "-ec", '"$@"; "$@"', "twice", *command]
            namespace = MOUNTNS if os.geteuid() == 0 else USERNS
            done = subprocess.run([*namespace, "bash", "-c", LOGIN, "login", base, premounted, *command],
                                  capture_output=True, text=True, timeout=20,
                                  env={"PATH": "/usr/bin:/usr/sbin"})
            self.assertEqual(done.returncode, 0, done.stderr)
            done.returncode = int((base / "status").read_text())
            done.entries, done.mounts, done.owners = (
                (base / n).read_text().splitlines() for n in ("entries", "mounts", "owners"))
        return done

    def test_rejects_input(self):
        for arguments in ([], [""], ["abc"], ["alice"], ["-1"], ["+1000"], ["01000"], ["1000 "],
                          ["1000/.."], ["../x"], ["1000\n0"], ["1000", "extra"]):
            with self.subTest(arguments=arguments):
                done = self.login(*arguments)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertEqual((done.entries, done.mounts), ([], []))

    def test_unknown_uid(self):
        # getent truncates the second number to 0 and would answer with the root row.
        for uid in ("4242", "4294967296"):
            with self.subTest(uid=uid):
                done = self.login(uid)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertEqual((done.entries, done.mounts), ([], []))

    def test_hanging_lookup_is_bounded(self):
        started = time.monotonic()
        done = self.login("1000", getent="#!/bin/sh\nexec sleep 15\n")
        self.assertLess(time.monotonic() - started, 12)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual((done.entries, done.mounts), ([], []))

    def test_existing_mount_is_left_alone(self):
        done = self.login("1000", premounted="1000")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(len(done.mounts), 1)
        self.assertNotIn("noswap", done.mounts[0])
        self.assertEqual(done.owners, ["/run/user/1000 0 0 755"])

    def test_fresh_mount(self):
        refused = noswap_refused()
        if refused:
            self.skipTest(f"noswap tmpfs unavailable without real root: {refused}")
        memory = int(Path("/proc/meminfo").read_text().split()[1])
        for uid, gid, twice in (("1000", 1001, False), ("0", 0, False), ("1000", 1001, True)):
            with self.subTest(uid=uid, twice=twice):
                done = self.login(uid, twice=twice)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.entries, [uid])
                self.assertEqual(len(done.mounts), 1)
                fields, _, after = done.mounts[0].partition(" - ")
                self.assertEqual(fields.split()[4], f"/run/user/{uid}")
                self.assertLessEqual({"nosuid", "nodev"}, set(fields.split()[5].split(",")))
                fstype, _, options = after.split()
                self.assertEqual(fstype, "tmpfs")
                options = dict(o.partition("=")[::2] for o in options.split(","))
                self.assertIn("noswap", options)
                self.assertAlmostEqual(int(options["size"].rstrip("k")), memory // 10, delta=1024)
                self.assertEqual(int(options["nr_inodes"]), memory // 40)
                self.assertEqual(done.owners, [f"/run/user/{uid} {uid} {gid} 700"])


if __name__ == "__main__":
    unittest.main()
