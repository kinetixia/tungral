#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Check Grid entry, terminal handling and GPG decryption in private terminals.

All keys and data are synthetic and live in a temporary directory."""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path

import pexpect

BIN = str(Path(sys.argv[1]).resolve())
PASSPHRASE = "x7!Qa"
SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT)
ENTER_SCREEN, LEAVE_SCREEN = "\x1b[?1049h", "\x1b[?1049l"
ROW = re.compile(r"(?m)^[0-9] \| ([^\r\n]+)")


def spawn(command, args, env):
    return pexpect.spawn(command, args, encoding="utf-8", codec_errors="surrogateescape",
                         timeout=20, env=env, dimensions=(40, 100))


def prompt(process):
    """Wait for a prompt and return the layout that goes with it."""
    process.expect_exact("Row and column")
    rows = ROW.findall(process.before)
    cells = "".join(row[::2] for row in rows[-10:])
    assert len(cells) == 95, process.before
    return cells


def choose(process, cells, char):
    process.sendline(f"{cells.index(char):02}")


def enter(process, value):
    cells = prompt(process)
    for char in value:
        choose(process, cells, char)
        cells = prompt(process)
    return cells


def finish(process):
    process.expect(pexpect.EOF)
    process.close()
    return process.exitstatus, process.signalstatus


def endpoint_pid(env):
    sockets = list((Path(env["XDG_RUNTIME_DIR"]) / "tungral").glob("grid-*.sock"))
    assert len(sockets) == 1, sockets
    return int(sockets[0].stem.split("-")[1])


def check_entry(env):
    process = spawn(BIN, ["grid", "setup"], env)
    for _ in range(2):
        enter(process, "x7!")
        process.sendline("")
    process.expect_exact("No data was saved.")
    assert finish(process) == (0, None)


def check_cancel(env):
    process = spawn(BIN, ["grid", "setup"], env)
    enter(process, "x7!")
    endpoint = Path(env["XDG_RUNTIME_DIR"]) / "tungral" / f"grid-{process.pid}.sock"
    assert endpoint.parent.stat().st_mode & 0o777 == 0o700
    limits = Path(f"/proc/{process.pid}/limits").read_text()
    assert re.search(r"Max core file size\s+0\s+0\s+bytes", limits)
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(5)
        peer.connect(str(endpoint))
        assert peer.recv(1) == b"\x01"
    process.expect_exact("Grid entry cancelled and cleared")
    assert finish(process)[0] != 0 and not endpoint.exists()


def check_screen(env):
    """The layouts stay on the alternate screen and history is never erased."""
    process = spawn(BIN, ["grid", "setup"], env)
    output = []
    for _ in range(2):
        cells = prompt(process)
        output.append(process.before)
        choose(process, cells, "x")
        prompt(process)
        output.append(process.before)
        process.sendline("")
    process.expect_exact("No data was saved.")
    output.append(process.before)
    assert finish(process) == (0, None)
    text = "".join(output)
    assert ENTER_SCREEN in text and LEAVE_SCREEN in text, repr(text[-300:])
    assert text.index(ENTER_SCREEN) < text.index("0 | ")
    assert text.rindex(LEAVE_SCREEN) > text.rindex("0 | ")
    assert "\x1b[3J" not in text


def check_scrollback(env):
    if not shutil.which("tmux"):
        print("SKIP: tmux unavailable, scrollback not checked", file=sys.stderr)
        return
    server = ["tmux", "-S", str(Path(env["XDG_RUNTIME_DIR"]) / "tmux.sock"), "-f", "/dev/null"]

    def tmux(*args):
        return subprocess.run([*server, *args], env=env, check=True, text=True,
                              capture_output=True, timeout=10).stdout

    def screen(predicate):
        for _ in range(200):
            text = tmux("capture-pane", "-p", "-t", "g")
            if predicate(text):
                return text
            time.sleep(0.05)
        raise AssertionError(tmux("capture-pane", "-p", "-t", "g"))

    tmux("new-session", "-d", "-s", "g", "-x", "100", "-y", "30", "sh")
    try:
        tmux("send-keys", "-t", "g", "-l", f"echo earlier-output; '{BIN}' grid setup; echo RC=$?")
        tmux("send-keys", "-t", "g", "Enter")
        previous = None
        for char in ["x", "7", "", "x", "7", ""]:
            text = screen(lambda t: "Row and column" in t and len(ROW.findall(t)) == 10
                          and ROW.findall(t) != previous)
            previous = ROW.findall(text)
            cells = "".join(row.ljust(20 if n < 9 else 10)[::2] for n, row in enumerate(previous))
            if char:
                tmux("send-keys", "-t", "g", "-l", f"{cells.index(char):02}")
            tmux("send-keys", "-t", "g", "Enter")
        screen(lambda t: "RC=0" in t)
        history = tmux("capture-pane", "-p", "-S", "-", "-t", "g")
        assert "earlier-output" in history, history
        assert not ROW.findall(history), f"{len(ROW.findall(history))} layout rows left in history"
    finally:
        tmux("kill-server")


def check_input(env):
    process = spawn(BIN, ["grid", "setup"], env)
    cells = prompt(process)
    assert "printable ASCII" in process.before

    def rejected(code, count):
        nonlocal cells
        process.sendline(code)
        cells = prompt(process)
        assert f"Code not accepted. Characters entered: {count}." in process.before, (code, process.before)

    rejected("97", 0)
    rejected("-", 0)
    choose(process, cells, "x")
    cells = prompt(process)
    assert "Code not accepted" not in process.before
    for code in ("95", "99", "7", "123", "1x", "ab"):
        rejected(code, 1)
    # Arrows, function keys, keypad, modifiers, Alt and a bracketed paste with an Enter inside.
    for sequence in ("\x1b[A", "\x1b[D", "\x1bOP", "\x1b[15~", "\x1b[1;5C", "\x1b[[A", "\x1bf",
                     "\x1b\x1b[B", "\x1b[200~42\r\x0300\r\x1b[201~"):
        process.send(sequence)
        time.sleep(0.05)
    choose(process, cells, "7")
    cells = prompt(process)
    assert "Code not accepted" not in process.before, process.before
    process.sendline("")
    enter(process, "x7")
    process.sendline("")
    process.expect_exact("No data was saved.")
    assert finish(process) == (0, None)

    process = spawn(BIN, ["grid", "setup"], env)
    enter(process, "x")
    process.send("\x1b")
    process.expect_exact("Grid entry cancelled")
    assert finish(process)[0] == 1


def signalled(env, number, args, redirect=""):
    """Send one signal to a waiting prompt and compare the terminal settings around it."""
    script = f'stty -g; "$@" {redirect}; echo "rc=$?"; stty -g'
    process = spawn("sh", ["-c", script, "sh", BIN, *args], env)
    settings = r"([0-9a-f]+(?::[0-9a-f]*){10,})\r\n"
    process.expect(settings)
    before = process.match.group(1)
    enter(process, "x7")
    os.kill(endpoint_pid(env), number)
    process.expect(r"rc=(\d+)\r\n")
    output, status = process.before, int(process.match.group(1))
    process.expect(settings)
    after = process.match.group(1)
    finish(process)
    name = signal.Signals(number).name
    assert status == 128 + number, (name, status)
    assert after == before, f"{name} left the terminal changed"
    assert LEAVE_SCREEN in output, repr(output)


def check_signals(env):
    for number in SIGNALS:
        signalled(env, number, ["grid", "setup"])


class Gpg:
    """A synthetic key pair in its own GnuPG home."""

    def __init__(self, root, env):
        self.root = root
        self.env = dict(env, GNUPGHOME=str(root / "gnupg"))
        os.mkdir(self.env["GNUPGHOME"], 0o700)
        Path(self.env["GNUPGHOME"], "gpg.conf").write_text("quiet\n")
        self.run("--pinentry-mode", "loopback", "--passphrase", PASSPHRASE,
                 "--quick-generate-key", "grid@example.invalid", "future-default", "default", "never")

    def run(self, *args, ok=True):
        process = subprocess.run(["gpg", "--batch", *args], env=self.env,
                                 capture_output=True, timeout=60)
        assert not ok or process.returncode == 0, process.stderr
        return process

    def encrypt(self, name, data):
        plain, sealed = self.root / name, self.root / f"{name}.gpg"
        plain.write_bytes(data)
        self.run("--trust-model", "always", "-r", "grid@example.invalid", "--compress-algo", "none",
                 "--output", str(sealed), "--encrypt", str(plain))
        return str(sealed)

    def unlocked(self, sealed):
        """True when the file opens without a passphrase."""
        return self.run("--pinentry-mode", "error", "--decrypt", sealed, ok=False).returncode == 0

    def warm(self, sealed):
        self.run("--pinentry-mode", "loopback", "--passphrase", PASSPHRASE, "--decrypt", sealed)
        assert self.unlocked(sealed), "the agent did not cache the passphrase"

    def agent_pid(self):
        reply = subprocess.run(["gpg-connect-agent", "getinfo pid", "/bye"], env=self.env,
                               check=True, capture_output=True, text=True, timeout=10).stdout
        return int(re.search(r"(?m)^D (\d+)", reply).group(1))

    def kill(self):
        subprocess.run(["gpgconf", "--kill", "all"], env=self.env, timeout=30)


def decrypt(gpg, sealed, passphrase, redirect=""):
    process = spawn("sh", ["-c", f'exec "$0" grid decrypt "$1" {redirect}', BIN, sealed], gpg.env)
    enter(process, passphrase)
    process.sendline("")
    return process


def check_cache(gpg):
    secret = gpg.encrypt("secret", b"synthetic plaintext\n\x1b\x00\xff\r\n")
    plain = (gpg.root / "secret").read_bytes()
    out = gpg.root / "out"

    # A redirected stdout receives the exact bytes and no key stays unlocked.
    assert finish(decrypt(gpg, secret, PASSPHRASE, f'>"{out}"')) == (0, None)
    assert out.read_bytes() == plain
    assert not gpg.unlocked(secret), "the passphrase stayed cached after decryption"

    piped = gpg.root / "piped"
    assert finish(decrypt(gpg, secret, PASSPHRASE, f'| cat >"{piped}"')) == (0, None)
    assert piped.read_bytes() == plain

    gpg.warm(secret)
    process = decrypt(gpg, secret, "wrong", f'>"{out}"')
    assert finish(process)[0] != 0, "a cached key hid a wrong passphrase"
    assert out.read_bytes() == b"" and not gpg.unlocked(secret)

    gpg.warm(secret)
    process = spawn(BIN, ["grid", "decrypt", secret], gpg.env)
    enter(process, "x7")
    process.send("\x1b")
    process.expect_exact("Grid entry cancelled")
    assert finish(process)[0] == 1
    assert not gpg.unlocked(secret), "cancellation left the passphrase cached"

    for number in SIGNALS:
        gpg.warm(secret)
        signalled(gpg.env, number, ["grid", "decrypt", secret], ">/dev/null")
        assert not gpg.unlocked(secret), f"{signal.Signals(number).name} left the passphrase cached"


def check_terminal_output(gpg):
    # Long runs of three and four byte characters are split across pipe reads.
    wide = "a" + "\u6f22" * 3000 + "\U0001f642" * 2000 + "\n"
    hostile = (b"BEGIN\nosc \x1b]52;c;eHl6\x07\x1b]0;title\x07\n"
               b"csi \x1b[2J del\x7f nul\x00 bs\x08 cr\rX crlf\r\n"
               + "tab\tc1 \u009b bidi \u202e\u2066\u200f\u061c ok \u017c\u00f3\u0142\u0107\n".encode()
               + b"bad \x9b\xff\xc3 end\n" + wide.encode() + b"END\r")
    expected = (b"BEGIN\nosc \\x1b]52;c;eHl6\\x07\\x1b]0;title\\x07\n"
                b"csi \\x1b[2J del\\x7f nul\\x00 bs\\x08 cr\\x0dX crlf\n"
                + "tab\tc1 \\u{9b} bidi \\u{202e}\\u{2066}\\u{200f}\\u{61c} ok \u017c\u00f3\u0142\u0107\n".encode()
                + b"bad \\x9b\\xff\\xc3 end\n" + wide.encode() + b"END\\x0d")
    sealed = gpg.encrypt("hostile", hostile)
    # Without a running agent GPG starts one, which must not hold the output pipe open.
    gpg.kill()
    process = decrypt(gpg, sealed, PASSPHRASE)
    process.expect(pexpect.EOF)
    output = process.before.encode("utf-8", "surrogateescape")
    process.close()
    assert process.exitstatus == 0, output[-500:]
    shown = output[output.index(b"BEGIN"):].replace(b"\r\n", b"\n")
    assert shown == expected, (len(shown), len(expected), shown[:200])


def running(path):
    """GPG processes that still work on the given file."""
    found = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if argv[0] == b"/usr/bin/gpg" and path.encode() in argv:
            found.append(entry.name)
    return found


def check_interrupted_output(gpg):
    """Act while GPG still has plaintext for a terminal that is not being read."""
    large = gpg.encrypt("large", b"BEGIN\n" + (b"x" * 79 + b"\n") * 20000)

    process = decrypt(gpg, large, PASSPHRASE)
    process.expect_exact("BEGIN")
    time.sleep(0.5)
    assert running(large), "GPG finished too early for this check"
    process.kill(signal.SIGTERM)
    for _ in range(100):
        if not process.isalive():
            break
        time.sleep(0.1)
    assert not process.isalive() and process.signalstatus == signal.SIGTERM, "SIGTERM did not end Grid"
    assert not running(large), "GPG outlived Grid"
    assert not gpg.unlocked(large), "the passphrase stayed cached after SIGTERM"

    # An agent that stops answering after decryption makes the whole command fail.
    process = decrypt(gpg, large, PASSPHRASE)
    process.expect_exact("BEGIN")
    agent = gpg.agent_pid()
    os.kill(agent, signal.SIGSTOP)
    try:
        process.expect(pexpect.EOF)
        output = process.before
        process.close()
    finally:
        os.kill(agent, signal.SIGCONT)
    assert process.exitstatus == 1, (process.exitstatus, output[-500:])
    assert "gpg-agent cache was not cleared" in output, output[-500:]


def check_stuck_agent(gpg):
    secret = gpg.encrypt("stuck", b"synthetic\n")
    gpg.warm(secret)
    agent = gpg.agent_pid()
    os.kill(agent, signal.SIGSTOP)
    try:
        process = spawn(BIN, ["grid", "decrypt", secret], gpg.env)
        process.expect(pexpect.EOF)
        output = process.before
        process.close()
    finally:
        os.kill(agent, signal.SIGCONT)
    assert process.exitstatus == 1 and "Row and column" not in output, output[-500:]
    assert "Cannot clear the gpg-agent cache" in output, output[-500:]


def wait_for(done):
    deadline = time.monotonic() + 15
    while not done():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.1)


def cooked(process):
    flags = termios.tcgetattr(process.child_fd)[3]
    return flags & termios.ECHO and flags & termios.ICANON


# A child of Grid, or a service of the user manager where one runs.
def guards():
    found = set()
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            args = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if args[1:] == [b"grid", b"guard", b""]:
            found.add(int(entry.name))
    return found


def check_killed(gpg):
    secret = gpg.encrypt("killed", b"synthetic\n" * 100000)
    # The shell stays the session leader, as at a real prompt.
    command = ["-c", '"$0" grid decrypt "$1" >"$2"; sleep 20', BIN, secret]

    # During entry. Another program unlocks the key while it is typed.
    process = spawn("sh", [*command, "/dev/null"], gpg.env)
    enter(process, "x7")
    gpg.warm(secret)
    os.kill(endpoint_pid(gpg.env), signal.SIGKILL)
    process.expect_exact(LEAVE_SCREEN)
    wait_for(lambda: cooked(process) and not gpg.unlocked(secret))
    process.terminate(force=True)
    for stale in (Path(gpg.env["XDG_RUNTIME_DIR"]) / "tungral").glob("grid-*.sock"):
        stale.unlink()

    # The terminal is gone together with Grid, as after a logout or a killed scope.
    before = guards()
    process = spawn("sh", [*command, "/dev/null"], gpg.env)
    enter(process, "x7")
    pid = endpoint_pid(gpg.env)
    started = list(guards() - before)
    assert len(started) == 1, started
    gpg.warm(secret)
    os.kill(started[0], signal.SIGSTOP)
    os.kill(pid, signal.SIGKILL)
    process.close(force=True)
    os.kill(started[0], signal.SIGCONT)
    wait_for(lambda: not gpg.unlocked(secret))
    for stale in (Path(gpg.env["XDG_RUNTIME_DIR"]) / "tungral").glob("grid-*.sock"):
        stale.unlink()

    # During GPG, which blocks on an output nobody reads and holds an unlocked key.
    fifo = gpg.root / "fifo"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        process = spawn("sh", [*command, str(fifo)], gpg.env)
        enter(process, PASSPHRASE)
        pid = endpoint_pid(gpg.env)
        process.sendline("")
        wait_for(lambda: gpg.unlocked(secret))
        child = [int(found) for found in
                 Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
        decrypting = [c for c in child if Path(f"/proc/{c}/comm").read_text() == "gpg\n"]
        assert decrypting, child
        os.kill(pid, signal.SIGKILL)
        wait_for(lambda: not Path(f"/proc/{decrypting[0]}/exe").exists())
        wait_for(lambda: not gpg.unlocked(secret))
        assert cooked(process)
        process.terminate(force=True)
    finally:
        os.close(reader)


def ask_to_stop(directory, pid):
    """Send the request that panic sends to one prompt and return its answer."""
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(10)
        peer.connect(str(Path(directory) / "tungral" / f"grid-{pid}.sock"))
        return peer.recv(1)


def check_two_prompts(env):
    other = Path(env["XDG_RUNTIME_DIR"]) / "other"
    other.mkdir(mode=0o700)
    # Two prompts share a runtime directory, the third one has its own.
    runtimes = [env["XDG_RUNTIME_DIR"], env["XDG_RUNTIME_DIR"], str(other)]
    prompts = []
    for directory in runtimes:
        process = spawn(BIN, ["grid", "setup"], dict(env, XDG_RUNTIME_DIR=directory))
        enter(process, "x7")
        prompts.append((directory, process))
    for directory, process in prompts:
        assert ask_to_stop(directory, process.pid) == b"\x01"
        process.expect_exact("Grid entry cancelled and cleared")
        assert finish(process) == (1, None)


def check_cancel_during_gpg(gpg):
    secret = gpg.encrypt("cancelled", b"synthetic\n" * 100000)
    # GPG has the passphrase and blocks on an output that nobody reads.
    fifo = gpg.root / "fifo"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        process = spawn("sh", ["-c", 'exec "$0" grid decrypt "$1" >"$2"', BIN, secret, str(fifo)],
                        gpg.env)
        enter(process, PASSPHRASE)
        process.sendline("")
        wait_for(lambda: gpg.unlocked(secret))
        children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
        decrypting = [c for c in children if Path(f"/proc/{c}/comm").read_text() == "gpg\n"]
        assert decrypting, children
        assert ask_to_stop(gpg.env["XDG_RUNTIME_DIR"], process.pid) == b"\x01"
        # The answer follows the end of GPG and the flush.
        assert not Path(f"/proc/{decrypting[0]}").exists()
        assert not gpg.unlocked(secret)
        process.expect_exact("GPG was ended")
        assert finish(process) == (1, None)
    finally:
        os.close(reader)


CHECKS = [check_entry, check_cancel, check_screen, check_scrollback, check_input, check_signals,
          check_two_prompts]
GPG_CHECKS = [check_cache, check_terminal_output, check_interrupted_output, check_stuck_agent,
              check_killed, check_cancel_during_gpg]

# Optional check names after the binary select a subset.
names = [check.__name__ for check in CHECKS + GPG_CHECKS]
selected = sys.argv[2:] or names
if unknown := sorted(set(selected) - set(names)):
    sys.exit(f"Unknown checks: {', '.join(unknown)}")
for check in CHECKS + GPG_CHECKS:
    if check.__name__ not in selected:
        continue
    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, XDG_RUNTIME_DIR=directory, TERM="xterm")
        env.pop("TMUX", None)
        if check in CHECKS:
            check(env)
        else:
            gpg = Gpg(Path(directory), env)
            try:
                check(gpg)
            finally:
                gpg.kill()
print("Grid OK")
