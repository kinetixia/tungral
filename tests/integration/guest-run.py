#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Runs the guest test cases in QEMU on the disks of guest-image.sh.

usage: guest-run.py [--require-all] [--list] [--self-test] [--logs DIR] WORK [CASE...]

WORK is the directory given to "guest-image.sh disk". Without CASE all cases run. Each case boots
disposable overlays of the built disks with no network card. A case is ok, failed or skipped with
a reason. The exit status is 1 when a case failed, also for a skipped case with --require-all.
The live, rollback and lsm cases read the build of this tree from CARGO_TARGET_DIR and BPF_BUILD.
"""

import argparse
import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2]
LSM = "lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
PANIC = re.compile(rb"Kernel panic - not syncing[^\r\n]*")
FAULT = re.compile(rb"(?:\bBUG: (?!soft lockup)|kernel BUG at |\bOops: |general protection fault|corrupted stack end)[^\r\n]*")
# A slow emulated CPU can report this without a broken kernel. It is reported, not counted as a panic.
LOCKUP = re.compile(rb"[^\r\n]*\bBUG: soft lockup[^\r\n]*")
USER = "runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/1000 HOME=/home/alice"
KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
CASES = {}


class Skip(Exception):
    pass


class Failed(Exception):
    pass


def evidence():
    cpu = "hardware virtualization (KVM)" if KVM else "emulated CPU (QEMU TCG)"
    return (f"evidence: {cpu}; no TPM; radios simulated (mac80211_hwsim, hci_vhci); "
            "synthetic users, files and networks; not a physical machine")


def case(name, **needs):
    def register(function):
        assert name not in CASES, f"two cases are named {name}"
        CASES[name] = (function, needs)
        return function
    return register


class Guest:
    """One disposable disk and the boots on it."""

    def __init__(self, run, disk="test"):
        base, form = run.disks / f"{disk}.raw", "raw"
        if disk == "base":
            base, form = run.disks / "base.qcow2", "qcow2"
        self.run_, self.boots, self.process, self.channel = run, 0, None, None
        self.directory = run.logs / run.case
        self.disk = self.directory / "disk.qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", form, "-b", str(base), str(self.disk)],
                       check=True, timeout=60)

    def serial(self):
        return self.log_path.read_bytes() if self.log_path.exists() else b""

    def scan(self):
        """Keep soft lockups as findings and fail on a panic or another kernel fault."""
        log = self.serial()
        for line in LOCKUP.findall(log):
            finding = (self.run_.case, f"{line.decode(errors='replace')} ({self.log_path})")
            if finding not in self.run_.findings:
                self.run_.findings.append(finding)
                print(f"FINDING {finding[0]}: {finding[1]}", flush=True)
        for pattern, kind in ((PANIC, "panic"), (FAULT, "fault")):
            found = pattern.search(log)
            if found:
                raise Failed(f"guest kernel {kind} ({found[0].decode(errors='replace')}), see {self.log_path}")

    def alive(self, what):
        self.scan()
        if self.process.poll() is not None:
            raise Failed(f"the guest ended during {what}, see {self.log_path}")

    def boot(self, args="", lsm=LSM, cpus=2, memory=2048, drives=(), ready=900, typed=False):
        """With typed, the serial console takes input and the boot is not expected to complete."""
        self.stop()
        self.boots += 1
        self.log_path = self.directory / f"boot-{self.boots}.serial.log"
        command_line = (f"root=/dev/vda rw console=ttyS0 panic=-1 loglevel=4 printk.devkmsg=on log_buf_len=16M "
                        f"audit_backlog_limit=8192 systemd.show_status=1 {lsm} tungral.test=1 {args}").strip()
        self.log_path.write_text(f"# {evidence()}\n# {cpus} CPU, {memory} MiB, {command_line}\n")
        sockets = Path(self.run_.sockets)
        agent, qmp, console = sockets / "agent", sockets / "qmp", sockets / "console"
        for path in (agent, qmp, console):
            path.unlink(missing_ok=True)
        serial = f"file,id=console,path={self.log_path},append=on"
        if typed:
            serial = f"socket,id=console,path={console},server=on,wait=on,logfile={self.log_path},logappend=on"
        qemu = ["qemu-system-x86_64", "-accel", "kvm" if KVM else "tcg,thread=multi", "-cpu", "host" if KVM else "max",
                "-smp", str(cpus), "-m", str(memory), "-display", "none", "-vga", "std", "-monitor", "none",
                "-no-reboot", "-nic", "none", "-audiodev", "none,id=sound", "-device", "qemu-xhci", "-device", "usb-tablet",
                "-chardev", serial, "-serial", "chardev:console",
                "-chardev", f"socket,id=agent,path={agent},server=on,wait=off", "-serial", "chardev:agent",
                "-qmp", f"unix:{qmp},server=on,wait=off",
                "-kernel", str(self.run_.disks / "vmlinuz"), "-initrd", str(self.run_.disks / "initrd.img"),
                "-drive", f"file={self.disk},if=virtio,format=qcow2", "-append", command_line]
        for drive in drives:
            qemu += ["-drive", f"file={drive},if=virtio,format=raw,readonly=on"]
        with open(self.directory / "qemu.log", "ab") as errors:
            self.process = subprocess.Popen(qemu, stdin=subprocess.DEVNULL, stdout=errors, stderr=errors)
        deadline = time.monotonic() + 60
        if typed:
            while not console.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            self.console, self.read = socket.socket(socket.AF_UNIX), 0
            self.console.connect(str(console))
            self.console.settimeout(1)
        while not agent.exists():
            if self.process.poll() is not None or time.monotonic() > deadline:
                raise Failed(f"QEMU did not start, see {self.directory}/qemu.log")
            time.sleep(0.1)
        self.qmp_path = qmp
        self.channel = socket.socket(socket.AF_UNIX)
        self.channel.connect(str(agent))
        self.channel.settimeout(1)
        self.pending, self.sequence = b"", 0
        if not typed:
            self.line(lambda line: line == b"ready", ready, "boot")

    def drain(self):
        """QEMU keeps what the console prints in the log. Reading it here keeps the guest from waiting."""
        try:
            if not self.console.recv(65536):
                time.sleep(1)
        except TimeoutError:
            pass

    def prints(self, text, seconds=600, *, repeated_letters=False):
        """Wait for a text on the console after the last one that was found."""
        deadline = time.monotonic() + seconds
        # The emulated early console can repeat letters. Keep every expected
        # character mandatory and retain exact digits, punctuation and order.
        pattern = re.compile(b"".join(re.escape(bytes([c])) + (b"+" if bytes([c]).isalpha() else b"")
                                      for c in text.encode()) if repeated_letters else re.escape(text.encode()))
        while (match := pattern.search(self.serial(), self.read)) is None:
            self.drain()
            self.alive(f"the wait for {text!r}")
            if time.monotonic() > deadline:
                raise Failed(f"the console does not print {text!r} within {seconds} s, see {self.log_path}")
        self.read = match.end()

    def types(self, text):
        time.sleep(1)
        self.console.sendall(text.encode() + b"\n")

    def closed(self, seconds):
        """No service of the normal boot starts, which the command channel is one of."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.drain()
            self.alive("a stopped boot")
        self.channel.settimeout(0.1)
        try:
            data = self.channel.recv(65536)
        except TimeoutError:
            data = b""
        if data or b"login: " in self.serial():
            raise Failed(f"a boot without its volatile home reached a login or a service, see {self.log_path}")

    def console_down(self, seconds=300):
        deadline = time.monotonic() + seconds
        while self.process.poll() is None:
            self.drain()
            if time.monotonic() > deadline:
                raise Failed(f"the machine did not go down within {seconds} s, see {self.log_path}")
        self.scan()

    def line(self, wanted, seconds, what, watch=None):
        deadline = time.monotonic() + seconds
        while True:
            while b"\n" in self.pending:
                line, self.pending = self.pending.split(b"\n", 1)
                if wanted(line):
                    return line
            try:
                data = self.channel.recv(65536)
                if data:
                    self.pending += data
                    continue
                time.sleep(1)
            except TimeoutError:
                pass
            if watch:
                watch()
            self.alive(what)
            if time.monotonic() > deadline:
                raise Failed(f"time limit of {seconds} s during {what}, see {self.log_path}")

    def sh(self, command, seconds=600, check=True, watch=None):
        self.sequence += 1
        number = str(self.sequence).encode()
        self.channel.sendall(b"%s %d %s\n" % (number, seconds, base64.b64encode(command.encode())))
        line = self.line(lambda found: found.startswith(b"done " + number + b" "), seconds + 60, command, watch)
        words = line.split(b" ")
        status, out = int(words[2]), base64.b64decode(words[3]).decode(errors="replace")
        with open(self.directory / "commands.log", "a") as log:
            log.write(f"$ {command}\n{out}\n[status {status}, boot {self.boots}]\n")
        if status == 77:
            raise Skip(f"the guest reports a missing requirement for: {command}")
        if check and status != 0:
            raise Failed(f"status {status}: {command}: {out.strip()[-300:]} (see {self.directory}/commands.log)")
        return out

    def expect(self, command, marker, seconds=600):
        out = self.sh(command, seconds)
        if marker not in out:
            raise Failed(f"no {marker} from: {command} (see {self.directory}/commands.log)")

    def detached(self, command, stopped=False):
        """Start a command that takes the machine down. Its output goes to the console log.

        With stopped, the shutdown stops the unit of the command as it stops any caller.
        """
        # Without default dependencies the shutdown leaves the unit and its helpers running.
        keep = "" if stopped else "-p DefaultDependencies=no "
        self.sh(f"systemd-run --quiet --collect --unit=tgtest-detached {keep}sh -c '{command} > /dev/console 2>&1'")

    def stopped_caller_report(self):
        """A caller that the shutdown stopped may print no result, but not an untrue one."""
        log = re.sub(rb"\x1b\[[0-9;]*m", b"", self.serial())
        if not re.search(rb"Stopp(ing|ed) tgtest-detached", log):
            raise Failed(f"the shutdown did not stop the caller's unit, see {self.log_path}")
        if b"Shutdown not confirmed" in log:
            raise Failed(f"the machine went down but the caller read 'Shutdown not confirmed', see {self.log_path}")
        for line in re.findall(rb'\{"action":[^\r\n]*"shutdown_requested"[^\r\n]*\}', log):
            report = json.loads(line)
            if (report["shutdown_requested"] is not True or report["shutdown_error"] is not None
                    or report["shutdown_queued"] not in (True, None)):
                raise Failed(f"untrue report of an accepted shutdown: {line.decode()}")

    def down(self, seconds=600, *markers):
        """Wait for the machine to go down, then look for the markers in the console log."""
        try:
            self.process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            raise Failed(f"the machine did not go down within {seconds} s, see {self.log_path}") from None
        self.scan()
        for marker in markers:
            if marker.encode() not in self.serial():
                raise Failed(f"{marker} is not in {self.log_path}")

    def poweroff(self):
        self.detached("systemctl poweroff")
        self.down()

    def qmp(self, command, **arguments):
        with socket.socket(socket.AF_UNIX) as control:
            control.settimeout(30)
            control.connect(str(self.qmp_path))
            stream = control.makefile("rw")
            stream.readline()
            for request in ({"execute": "qmp_capabilities"}, {"execute": command, "arguments": arguments}):
                stream.write(json.dumps(request) + "\n")
                stream.flush()
                while not {"return", "error"} & json.loads(stream.readline()).keys():
                    pass

    def user_manager(self):
        self.sh("loginctl enable-linger alice && timeout 120 sh -c 'until test -S /run/user/1000/bus; do sleep 1; done'")

    def stop(self):
        if self.channel:
            self.channel.close()
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)
        self.channel = self.process = None


class Run:
    def __init__(self, work, logs):
        self.disks, self.logs, self.case, self.guests = work / "disk", logs, "", []
        self.target = Path(os.environ.get("CARGO_TARGET_DIR", SOURCE / "target")).resolve()
        self.bpf = Path(os.environ.get("BPF_BUILD", SOURCE / "ebpf/build")).resolve()
        self.features = json.loads((self.disks / "features.json").read_text())
        self.results, self.findings = [], []

    def guest(self, disk="test"):
        guest = Guest(self, disk)
        self.guests.append(guest)
        return guest

    def booted(self, args="", disk="test", **options):
        guest = self.guest(disk)
        guest.boot(args, **options)
        return guest

    def share(self):
        """A disk with this source tree and its build, for the cases that install inside a guest."""
        disk = self.logs / "share.img"
        if disk.exists():
            return disk
        binaries = [self.target / "release" / name for name in ("tungral", "tungrald", "tungral-sandbox", "tungral-wids")]
        binaries += [self.bpf / "tungral-monitor", self.bpf / "tungral_lsm.bpf.o"]
        missing = [str(path) for path in binaries if not path.is_file()]
        if missing:
            raise Skip(f"not built: {missing[0]}")
        stage = self.logs / "share"
        shutil.copytree(SOURCE, stage / "src", symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "target", "build", "__pycache__"))
        (stage / "target/release").mkdir(parents=True)
        (stage / "bpf").mkdir()
        for path in binaries:
            shutil.copy2(path, stage / ("bpf" if path.parent == self.bpf else "target/release") / path.name)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(stage), str(disk), "512M"], check=True, timeout=300,
                       stdout=subprocess.DEVNULL)
        shutil.rmtree(stage)
        return disk

    def result(self, name, state, reason=""):
        self.results.append((name, state, reason))
        print(f"{state.upper():7} {name}{': ' + reason if reason else ''}", flush=True)

    def execute(self, name):
        function, needs = CASES[name]
        self.case = name
        directory = self.logs / name
        directory.mkdir(parents=True)
        begin = time.monotonic()
        try:
            if needs.get("runsc") and self.features["runsc"] == "none":
                raise Skip("the disks were built without runsc (RUNSC=none)")
            parts = function(self)
            for guest in self.guests:
                if guest.process:
                    guest.scan()
            if parts is None:
                self.result(name, "ok", f"{time.monotonic() - begin:.0f} s")
            else:
                for part, state, reason in parts:
                    self.result(f"{name}:{part}", state, reason)
        except Skip as error:
            self.result(name, "skipped", str(error))
        except (Failed, OSError, subprocess.SubprocessError) as error:
            self.result(name, "failed", str(error))
        finally:
            for guest in self.guests:
                guest.stop()
                guest.disk.unlink(missing_ok=True)
            self.guests = []


def scenario(name, command, marker, seconds=900, user_manager=False, needs=None, **boot):
    def function(run):
        guest = run.booted(**boot)
        if user_manager:
            guest.user_manager()
        guest.expect(command, marker, seconds)
    CASES[name] = (function, needs or {})


scenario("temporary", "guest.sh temporary maintenance", "TEMPORARY_OK")
scenario("execution", "guest.sh execution", "EXECUTION_OK")
scenario("wrappers", "guest.sh wrappers", "WRAPPERS_OK")
# Exercise systrap on TCG with AppArmor enforcement independent of the
# system ptrace hook. The enforcing BPF refusal has its own gvisor-refused case.
scenario("session-armor", "guest.sh session-armor", "SESSION_ARMOR_OK", seconds=1800,
         memory=3072, needs={"runsc": True}, lsm=LSM.removesuffix(",bpf"))
scenario("root-guard", "guest.sh root-guard", "ROOT_GUARD_OK")
scenario("egress", "guest.sh egress", "EGRESS_OK")
scenario("platform", "guest.sh platform", "PLATFORM_OK")
scenario("audit", "guest.sh audit", "AUDIT_OK")
scenario("profiles", "guest.sh profiles", "PROFILES_OK")
scenario("session", "guest.sh session", "SESSION_OK")
scenario("panic", "guest.sh panic", "PANIC_OK")


@case("amnesia")
def amnesia(run):
    """guest.sh mounts twice and restored, over three boots of one disk after "amnesia on"."""
    guest = run.booted()
    guest.sh("SUDO_UID=1000 tungral amnesia on --home-tmpfs")
    guest.poweroff()
    for number, command, marker in ((1, "guest.sh mounts", "AMNESIA_WRITE_OK"),
                                    (2, "guest.sh mounts", "AMNESIA_REBOOT_OK"),
                                    (3, "guest.sh restored", "AMNESIA_RESTORED_OK")):
        guest.boot(f"init_on_free=1 tungral.pass={number}")
        guest.expect(command, marker)
        if number == 2:
            guest.sh("tungral amnesia off")
        guest.poweroff()


STOPPED = "Tungral stopped this boot before anyone can log in."
RECOVERY = "tungral.recovery=1 init_on_free=1"


def emergency(guest, reason):
    """The boot stops with the reason, and the root password opens the emergency console."""
    guest.boot("init_on_free=1", typed=True)
    guest.prints(STOPPED)
    guest.prints(reason)
    guest.prints("enter the root password below")
    guest.prints("Enter root password for system maintenance")
    guest.closed(20)
    guest.types("tungral-test")
    guest.types("guest.sh home stopped")
    guest.prints("HOME_STOPPED_OK", 300)


@case("home-account")
def home_account(run):
    """The account changes after the request. Root repairs the machine at the emergency console."""
    guest = run.booted("init_on_free=1")
    guest.sh("guest.sh home upgrade")
    guest.sh("echo root:tungral-test | chpasswd && guest.sh home writer")
    guest.sh("SUDO_UID=1000 tungral amnesia on --home-tmpfs 2>&1 | tee /run/on && ! grep 'no usable password' /run/on")
    guest.sh("sed -i 's/^alice:x:1000:1000:/alice:x:1000:100:/' /etc/passwd && rm -f /home/alice/written")
    guest.poweroff()
    emergency(guest, "/etc/passwd does not match the account saved for /home/alice")
    guest.types("tungral amnesia off && systemctl reboot")
    guest.console_down()
    guest.boot("init_on_free=1")
    guest.expect("guest.sh home open", "HOME_OPEN_OK")


@case("home-locked")
def home_locked(run):
    """Root is locked, so the emergency console stays closed and tungral.recovery=1 is the way in."""
    guest = run.booted("init_on_free=1")
    guest.sh("passwd --lock root && guest.sh home writer")
    guest.expect("SUDO_UID=1000 tungral amnesia on --home-tmpfs 2>&1", "The root account has no usable password")
    guest.sh("echo '# edited by hand' >> /etc/tungral/amnesia.conf && rm -f /home/alice/written")
    guest.poweroff()
    guest.boot("init_on_free=1", typed=True)
    for _ in range(3):
        for message in (STOPPED, "was not written by Tungral",
                        "restart with the recovery entry, or with tungral.recovery=1",
                        "sudo tungral amnesia off --set-aside", "the root account is locked"):
            guest.prints(message, repeated_letters=True)
        guest.closed(10)
        # sulogin offers Enter to continue, which starts the normal boot again.
        guest.types("")
    guest.prints(STOPPED, repeated_letters=True)
    guest.closed(20)
    guest.boot(RECOVERY)
    guest.expect("tungral amnesia status", '"state":"recovery"')
    guest.sh("! tungral amnesia off && tungral amnesia off --set-aside && "
             "grep 'edited by hand' /etc/tungral/amnesia.conf.set-aside-1")
    guest.poweroff()
    guest.boot("init_on_free=1")
    guest.expect("guest.sh home open", "HOME_OPEN_OK")


@case("home-missing")
def home_missing(run):
    """Without the boot generator, with a mount that fails and without an emergency console."""
    guest = run.booted("init_on_free=1")
    guest.sh("echo root:tungral-test | chpasswd && guest.sh home writer")
    guest.sh("SUDO_UID=1000 tungral amnesia on --home-tmpfs && rm -f /home/alice/written")
    guest.sh("mv /etc/systemd/system-generators/tungral-amnesia /root/generator")
    guest.poweroff()
    emergency(guest, "/home/alice is not a separate mount.")
    # A mount point that is a symbolic link is refused, so the mount unit fails.
    guest.types("mv /root/generator /etc/systemd/system-generators/tungral-amnesia; "
                "mv /home/alice /home/kept; ln -s kept /home/alice; systemctl reboot")
    guest.console_down()
    emergency(guest, "/home/alice is not a separate mount.")
    guest.types("rm /home/alice; mv /home/kept /home/alice; mv /etc/systemd/system-generators/tungral-amnesia /root/generator; "
                "systemctl mask emergency.service; systemctl reboot")
    guest.console_down()
    guest.boot("init_on_free=1", typed=True)
    guest.prints(STOPPED)
    guest.prints("The emergency console is masked or missing.")
    guest.closed(60)
    guest.qmp("send-key", keys=[{"type": "qcode", "data": key} for key in ("ctrl", "alt", "delete")])
    guest.console_down()
    guest.boot(RECOVERY)
    guest.sh("timeout 120 sh -c 'until test -e /home/alice/written; do sleep 1; done'")
    guest.sh("systemctl unmask emergency.service && rm /home/alice/written && "
             "mv /root/generator /etc/systemd/system-generators/tungral-amnesia")
    guest.poweroff()
    guest.boot("init_on_free=1 tungral.pass=1")
    guest.expect("guest.sh mounts", "AMNESIA_WRITE_OK")


@case("firewall")
def firewall(run):
    """The saved policy, its sets and the offline account are back after a boot of the same disk."""
    guest = run.booted()
    guest.sh("useradd -M tgoff && tungral firewall --commit --allow-blocked-sources && "
             "nft add element inet tungral forward_from '{ \"tgbr0\" }' && "
             "tungral firewall --commit --persist --allow-blocked-sources && tungral firewall --offline tgoff")
    guest.poweroff()
    guest.boot()
    guest.sh('systemctl is-active tungral-firewall.service && '
             'nft -n list set inet tungral offline_uids | grep -w "$(id -u tgoff)" && '
             'nft list set inet tungral forward_from | grep -w tgbr0')
    guest.poweroff()


@case("live")
def live(run):
    """install.sh and uninstall.sh on a booted guest that has no installation."""
    guest = run.booted(disk="base", drives=[run.share()])
    guest.sh("mount -o ro /dev/vdb /mnt/share")
    guest.sh("test ! -e /usr/local/bin/tungral")
    guest.sh("cd /mnt/share/src && CARGO_TARGET_DIR=/mnt/share/target BPF_BUILD=/mnt/share/bpf scripts/install.sh", 900)
    guest.sh("cp /usr/local/share/tungral/install.manifest /var/lib/tgtest-manifest")
    guest.poweroff()
    guest.boot()
    guest.sh("timeout 300 systemctl is-system-running --wait || true")
    guest.sh("systemctl is-active tungral-lsm.service tungral-scrub-record.service")
    guest.sh("tungral doctor > /dev/null && tungral status --json > /dev/null")
    guest.sh("findmnt -no ID,OPTIONS -T /tmp >/run/original-mount && tungral mount-policy --commit")
    guest.sh("/usr/local/libexec/tungral/uninstall.sh", 900)
    guest.sh("test ! -e /run/tungral-mounts.json && findmnt -no ID,OPTIONS -T /tmp | cmp - /run/original-mount")
    guest.sh("while read -r kind _ path; do if [ $kind != u ] && [ $kind != d ] && { [ -e $path ] || [ -L $path ]; }; "
             "then echo left: $path; exit 1; fi; done < /var/lib/tgtest-manifest")
    guest.poweroff()
    guest.boot()
    guest.sh("test ! -e /usr/local/bin/tungral && ! systemctl list-unit-files --no-legend 'tungral*' | grep .")


def fault(name):
    def function(run):
        guest = run.booted("tungral.test_reboot=1")
        guest.detached(f"guest.sh panic {name}")
        guest.down(900, f"PANIC_FAULT_OK {name}", "Power down")
        guest.boot()
        guest.expect("guest.sh panic after", f"PANIC_FAULT_AFTER_OK {name}")
    CASES[f"panic-{name}"] = (function, {})


for fault_name in ("ack", "quote-fails", "quote-hangs", "systemctl"):
    fault(fault_name)


def shutdown(how):
    def function(run):
        guest = run.booted()
        guest.sh("SUDO_UID=1000 tungral amnesia on --home-tmpfs")
        guest.poweroff()
        guest.boot("init_on_free=1 tungral.pass=1 tungral.test_reboot=1")
        guest.expect("guest.sh mounts", "AMNESIA_WRITE_OK")
        guest.detached(f"guest.sh shutdown {how}", stopped=True)
        guest.down(900, "Restarting system" if how == "reboot" else "Power down")
        guest.stopped_caller_report()
        guest.boot("init_on_free=1 tungral.pass=2")
        guest.expect("guest.sh mounts", "AMNESIA_REBOOT_OK")
        guest.expect("tungral amnesia status", '"previous_scrub":{')
        guest.expect("tungral amnesia status | grep -o '\"previous_scrub\":{[^}]*}'", '"state":"completed"')
    CASES[f"shutdown-{how}"] = (function, {})


for way in ("default", "poweroff", "reboot"):
    shutdown(way)


@case("scrub")
def scrub(run):
    guest = run.booted()
    guest.sh("tungral amnesia on")
    guest.poweroff()
    guest.boot("init_on_free=1")
    guest.expect("guest.sh scrub", "SCRUB_OK", 900)
    guest.poweroff()
    guest.boot("init_on_free=1")
    guest.expect("guest.sh scrub after", "SCRUB_AFTER_OK")


def kvm_guest(run, args=""):
    """One CPU: with two, emulated KVM under gVisor has panicked the guest kernel."""
    guest = run.booted(args, cpus=1)
    guest.sh("modprobe kvm_amd 2>/dev/null || modprobe kvm_intel 2>/dev/null || true")
    if guest.sh("test -c /dev/kvm && echo yes || echo no").strip() != "yes":
        raise Skip("the guest has no /dev/kvm (nested virtualization is off)")
    guest.user_manager()
    return guest


@case("gvisor", runsc=True)
def gvisor(run):
    kvm_guest(run).expect(f"{USER} guest.sh gvisor", "AUTO_OK", 900)


@case("gvisor-kvm", runsc=True)
def gvisor_kvm(run):
    kvm_guest(run).expect("guest.sh gvisor-kvm", "GVISOR_KVM_OK", 900)


@case("browsers", runsc=True)
def browsers(run):
    kvm_guest(run).expect("guest.sh browsers", "BROWSERS_OK", 900)


@case("gvisor-refused", runsc=True)
def gvisor_refused(run):
    guest = run.booted(cpus=1)
    guest.user_manager()
    guest.sh("modprobe -r kvm_amd kvm_intel 2>/dev/null; rm -f /dev/kvm")
    guest.expect("guest.sh gvisor-refused", "GVISOR_REFUSED_OK", 900)


@case("sandbox")
def sandbox(run):
    """sandbox.py as the test user. Its skipped checks are reported as skipped."""
    # The native memory limit of 2048 MiB must be reached before the guest itself runs out.
    guest = run.booted(cpus=1, memory=3072)
    guest.sh("modprobe kvm_amd 2>/dev/null || modprobe kvm_intel 2>/dev/null || true")
    guest.user_manager()
    out = guest.sh(f"{USER} python3 -I /usr/libexec/tgtest/sandbox.py /usr/local/bin/tungral", 1800, check=False)
    parts = [(name, "ok", "") for name in re.findall(r"^ok (\S+)", out, re.M)]
    parts += [(name, "failed", "") for name in re.findall(r"^FAIL (\w+):", out, re.M)]
    parts += [(what, "skipped", "") for what in re.findall(r"^skip (.*)", out, re.M)]
    parts += [("gvisor runs", "skipped", line) for line in re.findall(r"^gVisor cannot start here.*", out, re.M)]
    if not parts or ("Traceback" in out and not any(state == "failed" for _, state, _ in parts)):
        raise Failed(f"sandbox.py did not report its checks, see {guest.directory}/commands.log")
    return parts


@case("rollback")
def rollback(run):
    guest = run.booted(drives=[run.share()])
    guest.sh("mount -o ro /dev/vdb /mnt/share")
    guest.expect("CARGO_TARGET_DIR=/mnt/share/target BPF_BUILD=/mnt/share/bpf guest.sh rollback /mnt/share/src",
                 "ROLLBACK_OK", 1200)


@case("firewall-net")
def firewall_net(run):
    """firewall.sh and its firewall-net.sh in network namespaces of a guest: the rules against real packets."""
    guest = run.booted(drives=[run.share()])
    guest.sh("mount -o ro /dev/vdb /mnt/share")
    guest.sh("cd /mnt/share/src && tests/integration/firewall.sh", 900)


def announced(guest, times):
    """The line of a boot without enforcement on the console."""
    found = guest.serial().count(b"tungral: the BPF LSM is not enforced on this boot. Run: tungral doctor")
    if found != times:
        raise Failed(f"the console names the unenforced LSM {found} times, expected {times}, see {guest.log_path}")


def retried(guest):
    guest.sh("timeout 300 sh -c 'until [ $(systemctl show -p NRestarts --value tungral-lsm.service) -ge 3 ]; "
             "do sleep 1; done'")


def lsm_mode(mode):
    def function(run):
        guest = run.booted(lsm=LSM.removesuffix(",bpf") if mode == "inactive" else LSM)
        if mode == "monitor":
            guest.sh("mkdir -p /etc/systemd/system/tungral-lsm.service.d && printf '[Service]\\n"
                     "Environment=TUNGRAL_LSM_MODE=monitor\\n' > /etc/systemd/system/tungral-lsm.service.d/10-mode.conf && "
                     "systemctl daemon-reload && systemctl restart tungral-lsm.service")
        if mode == "failing":
            guest.sh("object=/usr/local/libexec/tungral/tungral_lsm.bpf.o; mkdir -p /var/lib/tungral-test && "
                     "cp $object /var/lib/tungral-test/lsm.o && truncate -s 100 $object")
            guest.poweroff()
            guest.boot()
            retried(guest)
        guest.expect(f"guest.sh lsm {mode}", f"LSM_OK {mode}", 1200)
        # The faults that the enforce run injects leave the pinned set in place.
        if mode != "monitor":
            announced(guest, 0 if mode == "enforce" else 1)
    CASES[f"lsm-{mode}"] = (function, {})


for mode_name in ("monitor", "enforce", "inactive", "failing"):
    lsm_mode(mode_name)


@case("lsm-missing")
def lsm_missing(run):
    """Quiet boots without bpf in lsm= and with a loader that keeps failing, then one that enforces."""
    quiet = "quiet systemd.show_status=auto"
    guest = run.booted(quiet, lsm=LSM.removesuffix(",bpf"))
    guest.sh("timeout 300 systemctl is-system-running --wait || true")
    announced(guest, 1)
    guest.user_manager()
    guest.expect("guest.sh lsm missing", "LSM_OK missing")
    guest.sh("object=/usr/local/libexec/tungral/tungral_lsm.bpf.o; mkdir -p /var/lib/tungral-test && "
             "cp $object /var/lib/tungral-test/lsm.o && truncate -s 100 $object")
    guest.poweroff()
    guest.boot(quiet)
    retried(guest)
    announced(guest, 1)
    guest.user_manager()
    guest.expect("guest.sh lsm looping", "LSM_OK looping")
    guest.sh("install -m644 /var/lib/tungral-test/lsm.o /usr/local/libexec/tungral/tungral_lsm.bpf.o")
    guest.poweroff()
    guest.boot(quiet)
    guest.sh("timeout 300 systemctl is-system-running --wait || true")
    announced(guest, 0)
    guest.expect("guest.sh lsm present", "LSM_OK present")


def desktop_steps(guest, steps, seconds, watch=None):
    out = guest.sh(f"desktop.sh {steps}", seconds, check=False, watch=watch)
    parts = []
    for state, name, reason in re.findall(r"^(OK|FAIL|SKIP) (\w+)(?:: (.*))?$", out, re.M):
        parts.append((name, {"OK": "ok", "FAIL": "failed", "SKIP": "skipped"}[state], reason))
    if not re.search(r"^DESKTOP_(OK|INCOMPLETE|FAILED)$", out, re.M):
        parts.append(("run", "failed", f"desktop.sh did not finish, see {guest.directory}/commands.log"))
    guest.sh("cp -r /var/log/tungral-desktop /tmp/desktop-log && tail -n 40 /tmp/desktop-log/*.log", check=False)
    return parts


@case("desktop")
def desktop(run):
    guest = run.booted()
    guest.user_manager()
    return desktop_steps(guest, "", 3600)


@case("desktop-wifi-resume")
def desktop_wifi_resume(run):
    guest = run.booted()
    guest.user_manager()
    sent = []

    def wake():
        if not sent and b"tungral-desktop: suspending, send the power key" in guest.serial():
            sent.append(time.monotonic())
        elif len(sent) == 1 and time.monotonic() - sent[0] > 30:
            guest.qmp("system_powerdown")
            sent.append(time.monotonic())

    return desktop_steps(guest, "wifi_resume", 1800, wake)


# Cases that must not pass, with the state and the words their result needs. --self-test runs them.
def wrong_marker(run):
    run.booted().expect("echo PARTIAL_OK", "COMPLETE_OK")


def silent_guest(run):
    run.booted("systemd.mask=tgagent.service", ready=150)


def panicking_guest(run):
    run.booted().sh("echo 1 > /proc/sys/kernel/sysrq; echo c > /proc/sysrq-trigger", 120)


def missing_kvm(run):
    kvm_guest(run, "module_blacklist=kvm,kvm_amd,kvm_intel").expect("echo PARTIAL_OK", "PARTIAL_OK")


NEGATIVE = {"self-wrong-marker": (wrong_marker, "failed", "no COMPLETE_OK"),
            "self-silent-guest": (silent_guest, "failed", "time limit of 150 s during boot"),
            "self-panic": (panicking_guest, "failed", "guest kernel panic"),
            "self-no-kvm": (missing_kvm, "skipped", "no /dev/kvm")}


def self_test(run):
    CASES.update({name: (function, {}) for name, (function, _, _) in NEGATIVE.items()})
    wrong = []
    for name, (_, state, words) in NEGATIVE.items():
        run.execute(name)
        _, found, reason = run.results[-1]
        if found != state or words not in reason:
            wrong.append(name)
    print(f"runner self-test failed: {', '.join(wrong)}" if wrong else "runner self-test ok: no negative case passed")
    return 1 if wrong else 0


def main():
    parser = argparse.ArgumentParser(usage=__doc__.split("usage: ", 1)[1].split("\n", 1)[0])
    parser.add_argument("work", nargs="?", type=Path)
    parser.add_argument("cases", nargs="*", metavar="CASE")
    parser.add_argument("--require-all", action="store_true")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--self-test", action="store_true", help="check that failing guests are not reported as ok")
    parser.add_argument("--logs", type=Path)
    options = parser.parse_intermixed_args()
    if options.list:
        print("\n".join(CASES))
        return 0
    if not options.work:
        parser.error("WORK is required")
    unknown = [name for name in options.cases if name not in CASES]
    if unknown:
        parser.error(f"unknown case {unknown[0]}, see --list")
    work = options.work.resolve()
    if not (work / "disk/features.json").is_file():
        sys.exit(f"guest-run: no disks in {work}/disk, build them with guest-image.sh")
    for program in ("qemu-system-x86_64", "qemu-img", "mke2fs"):
        if not shutil.which(program):
            sys.exit(f"guest-run: {program} is missing")
    logs = (options.logs or work / "logs" / time.strftime("%Y%m%dT%H%M%S")).resolve()
    logs.mkdir(parents=True)
    run = Run(work, logs)
    print(f"{evidence()}\nlogs: {logs}", flush=True)
    with tempfile.TemporaryDirectory(prefix="tgrun-") as sockets:
        run.sockets = sockets
        if options.self_test:
            return self_test(run)
        for name in options.cases or list(CASES):
            run.execute(name)
    (logs / "share.img").unlink(missing_ok=True)
    count = {state: sum(1 for _, found, _ in run.results if found == state) for state in ("ok", "failed", "skipped")}
    summary = [evidence()] + [f"{state.upper():7} {name}{': ' + reason if reason else ''}"
                              for name, state, reason in run.results]
    summary += [f"FINDING {name}: {line}" for name, line in run.findings]
    summary.append(f"ok {count['ok']}, failed {count['failed']}, skipped {count['skipped']}, findings {len(run.findings)}"
                   + (", skipped counts as failure (--require-all)" if options.require_all and count["skipped"] else ""))
    (logs / "summary.txt").write_text("\n".join(summary) + "\n")
    print(summary[-1])
    return 1 if count["failed"] or (options.require_all and count["skipped"]) else 0


if __name__ == "__main__":
    sys.exit(main())
