#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Wireless monitor checks with synthetic frames. Run as root: each case has its own mount namespace.

wids.py reader TUNGRAL_WIDS   publication by time, without further frames
wids.py fields TUNGRAL_WIDS   frames through TShark with the options of scripts/wids.sh
wids.py pcap FILE             write the synthetic frames to a file
"""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

# Locally administered addresses and documentation ranges only.
AP, AP2, STA, ROGUE = ("02:00:00:00:00:01", "02:00:00:00:00:03", "02:00:00:00:00:10", "02:00:00:00:00:66")
GATEWAY, ALL = "02:00:00:00:00:02", "ff:ff:ff:ff:ff:ff"
SSID = b"test"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def element(kind, body):
    return bytes([kind, len(body)]) + body


def rsn(*suites):
    ccmp = b"\x00\x0f\xac\x04"
    akms = b"".join(b"\x00\x0f\xac" + bytes([s]) for s in suites)
    return element(48, struct.pack("<H", 1) + ccmp + struct.pack("<H", 1) + ccmp
                   + struct.pack("<H", len(suites)) + akms + b"\x00\x00")


WPA1 = element(221, bytes.fromhex("0050f20101000050f20201000050f20201000050f202"))


def header(subtype, kind, da, sa, bssid, flags=0):
    return bytes([subtype << 4 | kind << 2, flags, 0, 0]) + mac(da) + mac(sa) + mac(bssid) + b"\x00\x00"


def announce(bssid, security=rsn(8), ssid=SSID, subtype=8, privacy=True, da=ALL):
    fixed = struct.pack("<QHH", 0, 100, 0x0411 if privacy else 0x0401)
    ssid_element = b"" if ssid is None else element(0, ssid)
    return header(subtype, 0, da, bssid, bssid) + fixed + ssid_element + element(1, b"\x8c") + security


def leave(subtype, da, sa, bssid):
    return header(subtype, 0, da, sa, bssid) + struct.pack("<H", 7)


def data(payload, ethertype):
    # From the access point to the station, unencrypted.
    return header(0, 2, STA, AP, GATEWAY, flags=2) + b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + payload


def arp(sender_mac, sender_ip):
    return data(struct.pack(">HHBBH", 1, 0x800, 6, 4, 2) + mac(sender_mac) + bytes(sender_ip)
                + mac(STA) + bytes([192, 0, 2, 9]), 0x806)


def dhcp_offer(server, *more):
    boot = struct.pack(">BBBBIHH", 2, 1, 6, 0, 1, 0, 0) + bytes(4) + bytes([192, 0, 2, 9]) + bytes(8)
    boot += mac(STA) + bytes(10 + 192) + b"\x63\x82\x53\x63" + element(53, b"\x02") + b"".join(element(54, bytes(s)) for s in (server, *more))
    boot += b"\xff"
    udp = struct.pack(">HHHH", 67, 68, 8 + len(boot), 0) + boot
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0) + bytes(server) + bytes([192, 0, 2, 9])
    return data(ip + udp, 0x800)


def radiotap(frequency):
    if frequency is None:
        return struct.pack("<BBHI", 0, 0, 8, 0)
    return struct.pack("<BBHIHH", 0, 0, 12, 1 << 3, frequency, 0x0140)


def pcap(path, frames):
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for number, (frequency, frame) in enumerate(frames):
            packet = radiotap(frequency) + frame
            out.write(struct.pack("<IIII", number, 0, len(packet), len(packet)) + packet)


# name: (frames, frequency, expected event), judged against a baseline of one network with PSK and SAE.
BOTH = rsn(2, 8)
CASES = {
    "transition mode": ([announce(AP, BOTH)], 5180, None),
    "suites in another order": ([announce(AP, rsn(8, 2))], 5180, None),
    "second suite changed": ([announce(AP, rsn(2, 6))], 5180, "security-change"),
    "second suite removed": ([announce(AP, rsn(2))], 5180, "security-change"),
    "suite added": ([announce(AP, rsn(2, 8, 9))], 5180, "security-change"),
    "roaming between listed access points": ([announce(AP, BOTH), announce(AP2, BOTH)], 5180, None),
    "other band": ([announce(AP, BOTH)], 2412, "channel-change"),
    "no frequency": ([announce(AP, BOTH)], None, None),
    "unknown access point": ([announce(ROGUE, BOTH)], 5180, "unknown-bssid"),
    "hidden name, listed": ([announce(AP, BOTH, ssid=b"")], 5180, None),
    "hidden name as zeros, weaker": ([announce(AP, rsn(2), ssid=bytes(4))], 5180, "security-change"),
    "hidden name, unlisted": ([announce(ROGUE, BOTH, ssid=b"")], 5180, None),
    "RSN without suites": ([announce(AP, rsn())], 5180, "security-change"),
    "WPA1 only": ([announce(AP, WPA1)], 5180, "security-change"),
    "open copy": ([announce(AP, b"", privacy=False)], 5180, "security-change"),
    "open copy, unlisted": ([announce(ROGUE, b"", privacy=False)], 5180, "unknown-bssid"),
    "name with tab and newline": ([announce(AP, BOTH, ssid=b"te\tst\n,x")], 5180, None),
    "other name in probe response": ([announce(AP, BOTH, ssid=b"other", subtype=5, da=STA)], 5180,
                                     "unexpected-probe-response"),
    "deauthentication by the access point": ([leave(12, STA, AP, AP)] * 10, 5180, "deauth-storm"),
    "deauthentication to the access point": ([leave(12, AP, STA, AP)] * 10, 5180, "deauth-storm"),
    "deauthentication naming the station": ([leave(12, AP, STA, STA)] * 10, 5180, "deauth-storm"),
    "disassociation from the access point": ([leave(10, STA, AP, STA)] * 10, 5180, "deauth-storm"),
    "deauthentication of another network": ([leave(12, STA, ROGUE, ROGUE)] * 10, 5180, None),
    "second address server": ([dhcp_offer([192, 0, 2, 1], [192, 0, 2, 66])], 5180, "unknown-dhcp"),
    "gateway address": ([arp(GATEWAY, [192, 0, 2, 1])], 5180, None),
    "gateway address moved": ([arp(ROGUE, [192, 0, 2, 1])], 5180, "gateway-mac-change"),
    "address server": ([dhcp_offer([192, 0, 2, 1])], 5180, None),
    "other address server": ([dhcp_offer([192, 0, 2, 66])], 5180, "unknown-dhcp"),
    "truncated beacon": ([announce(AP, BOTH)[:30]], 5180, None),
    "truncated header": ([announce(AP, BOTH)[:9]], 5180, None),
}

BASELINE = {"ssid_hex": SSID.hex(), "bssids": [AP, AP2], "frequency_mhz": 5180, "akm": ["psk", "sae"],
            "gateway_ip": "192.0.2.1", "gateway_mac": GATEWAY, "dhcp": "192.0.2.1"}


def isolate(baseline):
    """Private tmpfs over /etc/tungral and /run, so that nothing on the system changes."""
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    if not Path("/etc/tungral").is_dir():
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/etc"], check=True)
        Path("/etc/tungral").mkdir()
    else:
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/etc/tungral"], check=True)
    Path("/etc/tungral/wids.json").write_text(json.dumps(baseline))
    Path("/run/tungral-wids/mon0").mkdir(parents=True)


def published():
    for path in (Path("/run/tungral-wids/mon0/status.json"), Path("/run/tungral-wids/status.json")):
        if path.is_file():
            return json.loads(path.read_text())
    return {}


def wait_for(seconds, ready, what):
    end = time.monotonic() + seconds
    while not ready():
        assert time.monotonic() < end, f"{what}: {published()}"
        time.sleep(0.02)


def reader(binary):
    isolate({**BASELINE, "akm": "sae"})
    process = subprocess.Popen([binary, "mon0"], stdin=subprocess.PIPE)
    unknown = f"0x0008\t74657374\t{ROGUE}\t8\t5180\t\t\t\t{ROGUE}\t{ALL}\n".encode()
    plain = f"0x0008\t74657374\t{AP}\t8\t5180\t\t\t\t{AP}\t{ALL}\n".encode()
    try:
        os.write(process.stdin.fileno(), unknown)
        wait_for(3, lambda: published().get("alerts") == 1, "first alert")
        # Inside the rate limit, and no further frame follows.
        os.write(process.stdin.fileno(), unknown)
        wait_for(1.5, lambda: published().get("alerts") == 2, "alert held back by the rate limit")
        os.write(process.stdin.fileno(), plain)
        wait_for(4, lambda: published().get("frames") == 3, "frame count held back")
        before = published()["written_ms"]
        wait_for(8, lambda: published()["written_ms"] > before, "no heartbeat on a silent channel")
        os.write(process.stdin.fileno(), b"x" * 9000 + b"\n" + b"\xff\n" + unknown)
        wait_for(3, lambda: published().get("alerts") == 3, "a long line ended the reader")
        assert published()["invalid_lines"] == 2 and process.poll() is None, published()
        record = published()
        assert set(record) == {"interface", "boot_id", "started_ms", "written_ms", "frame_ms", "alert_ms",
                               "suspended_ms", "suspends", "frames", "alerts", "last", "invalid_lines"}, record
    finally:
        process.kill()
        process.wait()


def options():
    script = (Path(__file__).resolve().parents[2] / "scripts/wids.sh").read_text()
    command = re.search(r"/usr/bin/tshark (.*?) \|\n", script.replace("\\\n", " ")).group(1).split()
    return command[command.index("-T"):]


def fields(binary):
    failed = 0
    for name, (frames, frequency, expected) in CASES.items():
        child = os.fork()
        if child:
            failed += os.waitpid(child, 0)[1] != 0
            continue
        try:
            os.unshare(os.CLONE_NEWNS)
            isolate(BASELINE)
            pcap("/run/frames.pcap", [(frequency, frame) for frame in frames])
            lines = subprocess.run(["tshark", "-n", "-r", "/run/frames.pcap", *options()], check=True,
                                   capture_output=True).stdout
            subprocess.run([binary, "mon0"], input=lines, capture_output=True)
            record = published()
            got = record.get("last")
            assert record.get("frames") == len(frames), f"{record} {lines!r}"
            assert got == expected, f"expected {expected}, got {got}: {lines!r}"
            print(f"ok {name}")
        except Exception as err:
            print(f"FAIL {name}: {err}")
            sys.stdout.flush()
            os._exit(1)
        sys.stdout.flush()
        os._exit(0)
    assert not failed, f"{failed} of {len(CASES)} cases failed"


if __name__ == "__main__":
    mode, target = sys.argv[1], sys.argv[2]
    if mode == "pcap":
        pcap(target, [(f, frame) for frames, f, _ in CASES.values() for frame in frames])
        sys.exit()
    if mode == "reader":
        os.unshare(os.CLONE_NEWNS)
        reader(os.path.abspath(target))
    else:
        fields(os.path.abspath(target))
    print("WIDS OK")
