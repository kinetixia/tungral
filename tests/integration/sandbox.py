#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Launcher checks of the native sandbox. Needs an ordinary user with a systemd user manager.

Usage: sandbox.py PATH_TO_TUNGRAL, with tungral-sandbox in the same directory.
"""

import json
import os
import pty
import pwd
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

if len(sys.argv) != 2 or os.getuid() == 0:
    sys.exit("usage: sandbox.py PATH_TO_TUNGRAL, as an ordinary user")
TUNGRAL = str(Path(sys.argv[1]).resolve())
ENV = dict(os.environ, XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}")
GVISOR = ["--profile", "developer", "--vm", "gvisor"]


def command(args, program):
    profile = [] if "--profile" in args else ["--profile", "balanced"]
    return [TUNGRAL, "sandbox", "run"] + profile + args + ["--"] + program


def run(args, program, **kwargs):
    return subprocess.run(command(args, program), env=ENV, capture_output=True, timeout=60, **kwargs)


def terminal(args, program, send=None):
    """Run with all three streams on a new pseudo-terminal."""
    pid, master = pty.fork()
    if pid == 0:
        os.execve(TUNGRAL, command(args, program), ENV)
    output, deadline, sent = b"", time.monotonic() + 60, False
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.1)[0]:
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            output += data
        elif send and not sent:
            os.write(master, send)
            sent = True
    else:
        os.kill(pid, signal.SIGKILL)
    status = os.waitpid(pid, 0)[1]
    os.close(master)
    return os.waitstatus_to_exitcode(status), output


def processes(marker):
    found = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit() and int(entry.name) != os.getpid():
            try:
                argv = (entry / "cmdline").read_bytes().split(b"\0")[:-1]
            except OSError:
                continue
            if any(marker.encode() in word for word in argv):
                found.append((int(entry.name), argv))
    return found


def units():
    out = subprocess.run(
        ["systemctl", "--user", "list-units", "--type=service", "--no-legend", "--plain",
         "tungral-sandbox-*", "run-*"],
        env=ENV, capture_output=True, text=True, timeout=30, check=True,
    )
    return [line.split()[0] for line in out.stdout.splitlines() if line.strip()]


def wait_for(condition, seconds):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def clean(marker):
    for pid, _ in processes(marker):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    for unit in units():
        subprocess.run(["systemctl", "--user", "stop", unit], env=ENV, timeout=60, check=False)


def end_by(number, marker, ignore_term=False, keyboard=False):
    sleeper = ["/usr/bin/sleep", marker]
    program = ["/usr/bin/sh", "-c", f"trap '' TERM; exec {' '.join(sleeper)}"] if ignore_term else sleeper
    try:
        pid, master = pty.fork()
        if pid == 0:
            os.execve(TUNGRAL, command([], program), ENV)
        started = wait_for(lambda: any(a == [s.encode() for s in sleeper] for _, a in processes(marker)), 60)
        assert started, "the program did not start"
        if keyboard:
            os.write(master, b"\x03")
        else:
            os.kill(pid, number)
        status = []

        def ended():
            try:
                while select.select([master], [], [], 0)[0] and os.read(master, 4096):
                    pass
            except OSError:
                pass
            done, value = os.waitpid(pid, os.WNOHANG)
            if done:
                status.append(os.waitstatus_to_exitcode(value))
            return bool(done)

        assert wait_for(ended, 15), "the launcher did not end"
        assert status[0] == -number, f"launcher status {status[0]}"
        assert wait_for(lambda: not processes(marker), 3), f"left behind: {processes(marker)}"
        assert wait_for(lambda: not units(), 3), f"units left: {units()}"
        os.close(master)
    finally:
        clean(marker)


def frozen():
    out = subprocess.run(["systemctl", "--user", "show", "--value", "-p", "ControlGroup", *units()],
                         env=ENV, capture_output=True, text=True, timeout=30, check=True)
    events = Path("/sys/fs/cgroup" + out.stdout.strip()) / "sandbox/cgroup.events"
    return "frozen 1" in events.read_text().splitlines()


def stopped_launcher():
    """A stopped launcher freezes the sandbox, and killing it then still ends everything."""
    pid, master = pty.fork()
    if pid == 0:
        os.execve(TUNGRAL, command([], ["/usr/bin/sleep", "3007"]), ENV)
    try:
        assert wait_for(lambda: any(a == [b"/usr/bin/sleep", b"3007"] for _, a in processes("3007")), 60)
        assert not frozen()
        for _ in range(2):
            os.kill(pid, signal.SIGSTOP)
            assert wait_for(frozen, 5), "still running"
            os.kill(pid, signal.SIGCONT)
            assert wait_for(lambda: not frozen(), 5), "still frozen"
        os.kill(pid, signal.SIGSTOP)
        assert wait_for(frozen, 5)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        assert wait_for(lambda: not processes("3007"), 3), f"left behind: {processes('3007')}"
        assert wait_for(lambda: not units(), 3), f"units left: {units()}"
    finally:
        os.close(master)
        clean("3007")


def refused(path, reason):
    done = run(["--project", str(path)], ["/usr/bin/true"])
    error = done.stderr.decode(errors="replace")
    assert done.returncode != 0 and reason in error, f"{path}: {done.returncode} {error!r}"


def project_links():
    refused(WORK / "repo/docs", "is a symbolic link")
    refused(WORK / "repo/docs/sub", "is a symbolic link")


def project_home():
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    refused(home, "your home directory")
    refused(home.parent, "your home directory")
    refused("/etc", "system tree")


def project_mounted():
    done = run(["--project", str(WORK / "repo/../sibling")], ["/usr/bin/cat", "/work/sub/file"])
    assert done.returncode == 0 and done.stdout == b"content\n", done
    assert f"Project directory: {WORK}/sibling".encode() in done.stderr, done.stderr
    done = run(["--project", str(WORK / "sibling")], ["/usr/bin/sh", "-c", ": > /work/new"])
    assert done.returncode != 0 and not (WORK / "sibling/new").exists(), done


def terminal_not_inherited():
    code, output = terminal([], ["/usr/bin/stat", "-L", "-c", "%F", "/proc/self/fd/0",
                                 "/proc/self/fd/1", "/proc/self/fd/2"])
    assert code == 0 and output.split() == [b"fifo"] * 3, (code, output)
    for fd in "012":
        code, output = terminal([], ["/usr/bin/test", "-t", fd])
        assert code == 1, (fd, code, output)


def raw_terminal():
    code, output = terminal(["--raw-terminal"], ["/usr/bin/stat", "-L", "-c", "%F", "/proc/self/fd/0"])
    assert code == 0 and b"character special file" in output, (code, output)


def terminal_output_is_escaped():
    code, output = terminal([], ["/usr/bin/printf", r"\033]52;c;eA==\007"])
    assert code == 0 and b"\x1b" not in output and b"\x07" not in output, output
    assert rb"\x1b]52;c;eA==\x07" in output, output


def terminal_input_and_tail():
    code, output = terminal([], ["/usr/bin/cat"], send=b"typed line\n\x04")
    assert code == 0 and output.count(b"typed line") == 2, (code, output)
    code, output = terminal([], ["/usr/bin/seq", "20000"])
    assert code == 0 and output.endswith(b"\r\n20000\r\n"), (code, output[-100:])


def exit_status():
    for status in (0, 7, 42):
        done = run([], ["/usr/bin/sh", "-c", f"exit {status}"])
        assert done.returncode == status, (status, done)
    assert terminal([], ["/usr/bin/sh", "-c", "exit 9"])[0] == 9


def outcome_of(backend):
    """A program's own status is reported as such, also the values that runsc uses itself."""
    for status in (1, 128, 137):
        done = run(backend, ["/usr/bin/sh", "-c", f"exit {status}"])
        said = f"ran in the sandbox and ended with status {status}".encode()
        assert done.returncode == status and said in done.stderr, done
        assert b"failed to start" not in done.stderr, done
    done = run(backend, ["/usr/bin/tungral-no-such-program"])
    assert done.returncode != 0 and b"failed to start" in done.stderr, done
    assert b"ran in the sandbox" not in done.stderr, done


def memory_limit(backend=(), mebibytes=2048, marker="86417"):
    """A program that exceeds the limit is named as such and nothing is left behind."""
    program = "d = []\nwhile True: d.append(bytearray(b'x') * (64 << 20))\n"
    done = run(list(backend), ["/usr/bin/python3", "-c", program, marker])
    said = f"The memory limit of {mebibytes} MiB was reached".encode()
    assert done.returncode != 0 and said in done.stderr, done
    assert wait_for(lambda: not left_behind(), 5), left_behind()
    assert not processes(marker), processes(marker)


def gvisor_memory_limit():
    memory_limit(["--profile", "tinfoil-max", "--vm", "gvisor"], 1024, "86418")


def program_outcome():
    outcome_of([])


def raised_limit(backend=(), marker="86413", restore=False):
    """Raising a limit of the running unit ends the sandbox and leaves nothing behind."""
    process = subprocess.Popen(command(list(backend), ["/usr/bin/sleep", marker]), env=ENV,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        assert wait_for(lambda: len(units()) == 1, 60), units()
        time.sleep(2)
        assert process.poll() is None, process.stderr.read()
        unit = units()[0]
        shown = ["systemctl", "--user", "show", unit, "--value", "-p"]
        group = Path("/sys/fs/cgroup" + subprocess.run(shown + ["ControlGroup"], env=ENV, check=True, timeout=30,
                                                        capture_output=True, text=True).stdout.strip())
        limit = (group / "memory.max").read_text()
        if restore:
            # Both writes happen within one period of the periodic check.
            start = time.monotonic()
            (group / "memory.max").write_text("max")
            time.sleep(0.05)
            try:
                (group / "memory.max").write_text(limit)
            except FileNotFoundError:
                pass  # The sandbox has already ended.
            assert time.monotonic() - start < 0.9
        else:
            subprocess.run(["systemctl", "--user", "set-property", "--runtime", unit, "MemoryMax=infinity"],
                           env=ENV, check=True, timeout=30)
        _, error = process.communicate(timeout=20)
        assert process.returncode != 0 and b"A limit changed during the run" in error, error
        assert wait_for(lambda: not left_behind(), 5), left_behind()
        assert not processes(marker), processes(marker)
        assert not group.exists(), group
    finally:
        process.kill()
        clean(marker)


def restored_limit():
    raised_limit(marker="86415", restore=True)


def gvisor_restored_limit():
    raised_limit(GVISOR, "86416", restore=True)


def gvisor_raised_limit():
    raised_limit(GVISOR, "86414")


def gvisor_program_outcome():
    outcome_of(GVISOR)


def check():
    out = subprocess.run([TUNGRAL, "sandbox", "check", "--profile", "developer"], env=ENV,
                         capture_output=True, text=True, timeout=120)
    return out.returncode, json.loads(out.stdout)


def left_behind():
    bundles = Path(ENV["XDG_RUNTIME_DIR"]) / "tungral-sandbox"
    return units() + (os.listdir(bundles) if bundles.is_dir() else []) + processes("tungral-sandbox-")


def gvisor_check():
    code, report = check()
    assert code == 0 and report["result"] == "ok", report
    assert wait_for(lambda: not left_behind(), 5), left_behind()


def gvisor_refused():
    """Where gVisor cannot start, both commands say so and why, and nothing stays."""
    code, report = check()
    assert code != 0 and report["result"] == "failed" and report["cause"], report
    done = run(GVISOR, ["/usr/bin/echo", "started"])
    assert done.returncode != 0 and b"started" not in done.stdout, done
    assert b"failed to start, the program did not run" in done.stderr, done
    if report["platform"] == "systrap" and report["ptrace_attach_restricted"]:
        assert report["cause"] == "attach_denied" and b"ptrace attach" in done.stderr, (report, done)
    assert wait_for(lambda: not left_behind(), 5), left_behind()


def pipes_are_exact():
    data = os.urandom(1 << 20) + b"\x1b\r\n\0"
    done = run([], ["/usr/bin/cat"], input=data)
    assert done.returncode == 0 and done.stdout == data, (done.returncode, len(done.stdout))


def files_are_not_handed_over():
    log, data = WORK / "log", WORK / "data"
    log.write_text("kept\n")
    with log.open("ab") as out:
        done = subprocess.run(command([], ["/usr/bin/truncate", "-s", "0", "/proc/self/fd/1"]), env=ENV,
                              stdout=out, stderr=subprocess.PIPE, timeout=60)
    assert log.read_text() == "kept\n", done
    with log.open("ab") as out:
        subprocess.run(command([], ["/usr/bin/echo", "added"]), env=ENV, stdout=out, timeout=60, check=True)
    assert log.read_text() == "kept\nadded\n"
    data.write_bytes(os.urandom(3 << 20))
    with data.open("rb") as source, (WORK / "copy").open("wb") as out:
        subprocess.run(command([], ["/usr/bin/cat"]), env=ENV, stdin=source, stdout=out, timeout=60, check=True)
    assert (WORK / "copy").read_bytes() == data.read_bytes()
    with data.open("rb") as source:
        done = run([], ["/usr/bin/head", "-c", "5"], stdin=source)
        assert done.stdout == data.read_bytes()[:5] and os.lseek(source.fileno(), 0, os.SEEK_CUR) == 5, done
    ours, theirs = socket.socketpair()
    done = subprocess.run(command([], ["/usr/bin/stat", "-L", "-c", "%F", "/proc/self/fd/0"]), env=ENV,
                          stdin=theirs, capture_output=True, timeout=60)
    ours.close()
    theirs.close()
    assert done.stdout == b"fifo\n", done


def later_mounts_stay_out(backend=("--profile", "balanced")):
    """A directory mounted below the project after the start does not reach the sandbox."""
    project, source = WORK / "late", WORK / "late-source"
    (project / "sub").mkdir(parents=True, exist_ok=True)
    source.mkdir(exist_ok=True)
    (source / "secret").write_text("x")
    script = 'echo ready; read go; set -- /work/sub/*; echo "$*"'
    job = subprocess.Popen(command(list(backend) + ["--project", str(project)], ["/usr/bin/sh", "-c", script]),
                           env=ENV, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    mounted = False
    try:
        assert job.stdout.readline() == b"ready\n"
        subprocess.run(["bindfs", "--no-allow-other", str(source), str(project / "sub")], check=True, timeout=30)
        mounted = True
        out, err = job.communicate(b"go\n", timeout=60)
        assert out == b"/work/sub/*\n", (out, err)
    finally:
        job.kill()
        if mounted:
            subprocess.run(["fusermount3", "-u", str(project / "sub")], check=True, timeout=30)


def gvisor_later_mounts_stay_out():
    later_mounts_stay_out(GVISOR)


def interrupt():
    end_by(signal.SIGINT, "3001")


def terminate():
    end_by(signal.SIGTERM, "3002", ignore_term=True)


def hangup():
    end_by(signal.SIGHUP, "3003")


def quit_signal():
    end_by(signal.SIGQUIT, "3004")


def keyboard_interrupt():
    end_by(signal.SIGINT, "3005", keyboard=True)


def killed_launcher():
    end_by(signal.SIGKILL, "3006", ignore_term=True)


def bundle_of():
    for _, argv in processes("--bundle"):
        if b"--bundle" in argv[:-1]:
            return Path(os.fsdecode(argv[argv.index(b"--bundle") + 1]))
    return None


def gvisor_project():
    done = run(GVISOR + ["--project", str(WORK / "sibling")],
               ["/usr/bin/cat", "/work/sub/file"])
    assert done.returncode == 0 and done.stdout == b"content\n", done


def gvisor_task_limit():
    """The program gets the threads of its profile, whatever the runtime itself needs."""
    (WORK / "sibling/threads.py").write_text(
        "import threading\nhold, made = threading.Event(), 0\ntry:\n    for _ in range(300):\n"
        "        threading.Thread(target=hold.wait, daemon=True).start()\n        made += 1\n"
        "except RuntimeError:\n    pass\nprint(made, flush=True)\nimport os\nos._exit(0)\n")
    done = run(["--profile", "tinfoil-max", "--vm", "gvisor", "--project", str(WORK / "sibling")],
               ["/usr/bin/python3", "/work/threads.py"])
    assert done.returncode == 0 and done.stdout == b"63\n", done


def gvisor_end_by(number):
    args = GVISOR + ["--project", str(WORK / "sibling")]
    pid, master = pty.fork()
    if pid == 0:
        os.execve(TUNGRAL, command(args, ["/usr/bin/sh", "-c", "echo ready; exec sleep 300"]), ENV)
    try:
        output, deadline = b"", time.monotonic() + 60
        while b"ready" not in output and time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                output += os.read(master, 4096)
        bundle = bundle_of()
        assert b"ready" in output and bundle, output
        os.kill(pid, number)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -number
        assert wait_for(lambda: not processes(str(bundle)), 3), f"left behind: {processes(str(bundle))}"
        assert wait_for(lambda: not units(), 3), f"units left: {units()}"
        assert wait_for(lambda: not bundle.exists(), 3), f"{bundle} remains"
    finally:
        os.close(master)
        clean("--bundle")


def gvisor_interrupt():
    gvisor_end_by(signal.SIGINT)


def gvisor_killed_launcher():
    gvisor_end_by(signal.SIGKILL)


def gvisor_available():
    out = subprocess.run([TUNGRAL, "sandbox", "runtimes"], capture_output=True, text=True, timeout=30,
                         check=True).stdout
    return bool((json.loads(out)["gvisor"] or {}).get("supported"))


WORK = Path(tempfile.mkdtemp(prefix="tungral-sandbox-test."))
(WORK / "sibling/sub").mkdir(parents=True)
(WORK / "sibling/sub/file").write_text("content\n")
(WORK / "repo").mkdir()
(WORK / "repo/docs").symlink_to("../sibling")
tests = [project_links, project_home, project_mounted, terminal_not_inherited, raw_terminal,
         terminal_output_is_escaped, terminal_input_and_tail, exit_status, pipes_are_exact,
         files_are_not_handed_over,
         interrupt, terminate, hangup, quit_signal, keyboard_interrupt, killed_launcher,
         stopped_launcher, program_outcome, raised_limit, restored_limit, memory_limit]
failed = []
fuse = bool(shutil.which("bindfs")) and os.access("/dev/fuse", os.W_OK)
try:
    if fuse:
        tests.append(later_mounts_stay_out)
    else:
        print("skip later mount checks: no bindfs or /dev/fuse", flush=True)
    if not gvisor_available():
        print("skip gVisor checks: no supported runsc", flush=True)
    elif check()[1]["result"] != "ok":
        print(f"gVisor cannot start here, only the refusal is checked: {check()[1]}", flush=True)
        tests.append(gvisor_refused)
    else:
        if fuse:
            tests.append(gvisor_later_mounts_stay_out)
        tests += [gvisor_check, gvisor_program_outcome, gvisor_project, gvisor_task_limit,
                  gvisor_interrupt, gvisor_killed_launcher, gvisor_raised_limit,
                  gvisor_restored_limit, gvisor_memory_limit]
    for test in tests:
        try:
            test()
            print(f"ok {test.__name__}", flush=True)
        except Exception:
            failed.append(test.__name__)
            print(f"FAIL {test.__name__}: {traceback.format_exc(limit=2)[-600:]}", flush=True)
finally:
    shutil.rmtree(WORK)
sys.exit(f"failed: {', '.join(failed)}" if failed else 0)
