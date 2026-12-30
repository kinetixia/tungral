#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Command channel of a test guest on the second serial port, installed by guest-image.sh.

A request is "SEQUENCE SECONDS BASE64-COMMAND", an answer "done SEQUENCE STATUS BASE64-OUTPUT".
"""

import base64
import os
import signal
import subprocess
import tty

port = os.open("/dev/ttyS1", os.O_RDWR | os.O_NOCTTY)
tty.setraw(port)


def send(data):
    while data:
        data = data[os.write(port, data):]


def run(command, seconds):
    child = subprocess.Popen(["bash", "-c", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=dict(os.environ, HOME="/root"), start_new_session=True)
    try:
        return child.communicate(timeout=seconds)[0], child.returncode
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        try:
            out = child.communicate(timeout=10)[0]
        except subprocess.TimeoutExpired:
            out = b""
        return out + b"\n[time limit]\n", 124


send(b"\nready\n")
pending = b""
while True:
    pending += os.read(port, 4096)
    while b"\n" in pending:
        line, pending = pending.split(b"\n", 1)
        try:
            number, seconds, data = line.split()
            out, status = run(base64.b64decode(data).decode(), int(seconds))
        except ValueError:
            continue
        send(b"done %s %d %s\n" % (number, status, base64.b64encode(out)))
