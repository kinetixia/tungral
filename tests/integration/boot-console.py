#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Drive the serial console and monitor of a guest of boot-qemu.sh.

boot-console.py SERIAL QMP SECONDS [PATTERN ACTION]...

Each PATTERN is awaited in order. ACTION is text to type, followed by a newline, or
"@wake", which presses the guest's power button until it resumes, or "@quit", which stops the guest.
"""
import json
import socket
import sys
import time


def connect(path):
    deadline = time.monotonic() + 30
    while True:
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(path)
            return sock
        except OSError:
            sock.close()
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def wake(serial, qmp, deadline):
    """Press the power button until the kernel reports the resume. A press before the
    system sleeps is consumed without effect."""
    seen = b""
    while b"suspend exit" not in seen and time.monotonic() < deadline:
        pause = time.monotonic() + 15
        while b"suspend exit" not in seen and time.monotonic() < pause:
            try:
                seen += serial.recv(65536)
            except socket.timeout:
                pass
        if b"suspend exit" not in seen:
            qmp.sendall(b'{"execute":"system_powerdown"}\n')


def main():
    serial_path, qmp_path, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3])
    steps = list(zip(sys.argv[4::2], sys.argv[5::2]))
    serial, qmp = connect(serial_path), connect(qmp_path)
    qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
    serial.settimeout(1)
    seen = b""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            data = serial.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            break
        if not data:
            break
        seen += data
        while steps and steps[0][0].encode() in seen:
            pattern, action = steps.pop(0)
            seen = seen.split(pattern.encode(), 1)[1]
            time.sleep(1)
            if action == "@wake":
                wake(serial, qmp, deadline)
            elif action == "@quit":
                qmp.sendall(b'{"execute":"quit"}\n')
            else:
                serial.sendall(action.encode() + b"\n")
    if steps:
        sys.exit(f"console pattern not seen: {steps[0][0]}")


if __name__ == "__main__":
    main()
