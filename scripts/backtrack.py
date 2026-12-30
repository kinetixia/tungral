#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Change one rule after checking its current value."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import stat
import resource

CONFIG = Path("/usr/local/share/tungral/configs/sysctl/99-tungral.conf")
LOG = Path("/var/lib/tungral/changes.jsonl")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
NFT = "/usr/sbin/nft"
TUNGRAL = "/usr/local/bin/tungral"


def settings():
    return dict(tuple(map(str.strip, line.split("=", 1))) for line in CONFIG.read_text().splitlines())


def login_uid():
    try:
        return Path("/proc/self/loginuid").read_text().strip()
    except OSError:
        return None


def earlier_boot(record, boot):
    if "boot_id" in record:
        return record["boot_id"] != boot
    # Records without a boot ID carry a time, which is compared with the start of this boot.
    for line in Path("/proc/stat").read_text().splitlines():
        if line.startswith("btime "):
            return record["time"] < int(line.split()[1])
    raise ValueError("Cannot tell whether the recorded change is from this boot")


def last_change(entries, key, live):
    """The latest record of a change that happened. A record without a completed outcome
    counts only when the live value shows its result."""
    finished = {e.get("id") for e in entries if e.get("phase") == "outcome"}
    for entry in reversed(entries):
        if entry.get("key") != key or entry.get("phase") == "begin" and entry["id"] in finished:
            continue
        if entry.get("result", "complete") == "complete" or entry["new"] == live:
            return entry
    return None


def change(key, undo, entries, journal=lambda entry: None):
    if key.startswith("uid/"):
        uid = int(key[4:])
        if not 0 < uid < 2**32 - 1 or key != f"uid/{uid}":
            raise ValueError("Invalid UID")

        def read():
            result = subprocess.check_output(
                [NFT, "-j", "list", "set", "inet", "tungral", "offline_uids"], text=True, timeout=30
            )
            rules = next(item["set"] for item in json.loads(result)["nftables"] if "set" in item)
            return uid in [item for item in rules.get("elem", []) if isinstance(item, int)]

        old = read()
        new = True

        def write(value):
            # The command also covers the saved policy and the local services.
            subprocess.run([TUNGRAL, "firewall", "--offline" if value else "--online", str(uid)], check=True)
    else:
        new = settings()[key]
        if key in {"kernel.yama.ptrace_scope", "kernel.unprivileged_bpf_disabled"}:
            raise ValueError("This setting requires a reboot to undo")
        path = Path("/proc/sys") / key.replace(".", "/")

        def read():
            return path.read_text().strip()

        old = read()
        if key == "vm.mmap_min_addr" and int(old) > int(new) and not undo:
            raise ValueError("The active policy is stricter")

        def write(value):
            path.write_text(value + "\n")

    boot = BOOT_ID.read_text().strip()
    if undo:
        last = last_change(entries, key, old)
        # The offline state is saved and survives a reboot, a sysctl value does not.
        if last and not key.startswith("uid/") and earlier_boot(last, boot):
            raise ValueError(
                f"The recorded change of {key} is from an earlier boot and a reboot resets this value. "
                f"Nothing was changed, the live value stays {old}"
            )
        if not last or last["undo"] or last["new"] != old:
            raise ValueError("No matching change to undo")
        new = last["old"]
    if new == old:
        raise ValueError("Rule already active")
    entry = dict(id=f"{time.time_ns()}-{os.getpid()}", boot_id=boot, uid=os.geteuid(),
                 login_uid=login_uid(), key=key, old=old, new=new, undo=undo, time=int(time.time()))
    journal(dict(entry, phase="begin", result="begin"))
    error = None
    try:
        write(new)
    except (OSError, subprocess.SubprocessError) as failure:
        error = failure
    try:
        found = read()
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, StopIteration):
        found = None
    readback = "unknown" if found is None else "confirmed" if found == new else "mismatch"
    result = "failed" if error or readback == "mismatch" else "unknown" if found is None else "complete"
    entry.update(phase="outcome", result=result, readback=readback)
    journal(entry)
    if error:
        raise error
    if result != "complete":
        raise ValueError(f"The change of {key} could not be confirmed: read-back {readback}")
    return entry


def append(stream, row):
    fd = stream.fileno()
    size = os.fstat(fd).st_size
    data = (json.dumps(row) + "\n").encode()
    # A line that a power loss cut off must not swallow this one.
    if size and os.pread(fd, 1, size - 1) != b"\n":
        data = b"\n" + data
    while data:
        data = data[os.write(fd, data):]
    os.fsync(fd)


def records(stream):
    stream.seek(0)
    found = []
    for number, line in enumerate(stream, 1):
        try:
            found.append(json.loads(line))
        except ValueError:
            print(f"Skipped unreadable line {number} of {LOG}", file=sys.stderr)
    return found


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser()
    parser.add_argument("key", help="sysctl key or uid/NUMBER")
    parser.add_argument("--undo", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Administrator privileges required")
    os.umask(0o077)
    LOG.parent.mkdir(mode=0o700, exist_ok=True)
    folder = LOG.parent.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != 0 or folder.st_mode & 0o022:
        parser.error("Unsafe state directory")

    def private_file(path, flags):
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != 0:
            os.close(fd)
            raise ValueError("Unsafe log file")
        if info.st_gid:
            os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o600)
        return fd

    with open(LOG.with_name("audit.jsonl"), "a+", opener=private_file) as audit, open(LOG, "a+", opener=private_file) as log:
        fcntl.flock(log, fcntl.LOCK_EX)
        # The firewall command locks the audit log itself, so it is free while that runs.
        offline = args.key.startswith("uid/")
        if not offline:
            fcntl.flock(audit, fcntl.LOCK_EX)

        def journal(entry):
            if offline:
                fcntl.flock(audit, fcntl.LOCK_EX)
            append(audit, dict(
                {k: entry[k] for k in ("id", "boot_id", "uid", "login_uid", "old", "new", "undo", "phase", "result")},
                operation="backtrack", keys=[entry["key"]], unix_time=int(time.time()),
                sudo_uid=os.environ.get("SUDO_UID"), readback=entry.get("readback"),
            ))
            if offline:
                fcntl.flock(audit, fcntl.LOCK_UN)
            append(log, entry)

        entry = change(args.key, args.undo, records(log), journal)
        if args.undo:
            print(f"Restored {args.key} from {entry['old']} to {entry['new']}.", file=sys.stderr)
        print(json.dumps(entry))


if __name__ == "__main__":
    main()
