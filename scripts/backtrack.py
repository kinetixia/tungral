#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""Change one rule after checking its current value."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import time
import stat
import resource

CONFIG = Path("/usr/local/share/tungral/configs/sysctl/99-tungral.conf")
LOG = Path("/var/lib/tungral/changes.jsonl")
NFT = "/usr/sbin/nft"
TUNGRAL = "/usr/local/bin/tungral"


def settings():
    return dict(tuple(map(str.strip, line.split("=", 1))) for line in CONFIG.read_text().splitlines())


def change(key, undo, entries):
    if key.startswith("uid/"):
        uid = int(key[4:])
        if not 0 < uid < 2**32 - 1 or key != f"uid/{uid}":
            raise ValueError("Invalid UID")
        result = subprocess.check_output(
            [NFT, "-j", "list", "set", "inet", "tungral", "offline_uids"], text=True
        )
        rules = next(item["set"] for item in json.loads(result)["nftables"] if "set" in item)
        old = uid in [item for item in rules.get("elem", []) if isinstance(item, int)]
        new = True

        def write(value):
            # The command also covers the saved policy and the local services.
            subprocess.run([TUNGRAL, "firewall", "--offline" if value else "--online", str(uid)], check=True)
    else:
        new = settings()[key]
        if key in {"kernel.yama.ptrace_scope", "kernel.unprivileged_bpf_disabled"}:
            raise ValueError("This setting requires a reboot to undo")
        path = Path("/proc/sys") / key.replace(".", "/")
        old = path.read_text().strip()
        if key == "vm.mmap_min_addr" and int(old) > int(new) and not undo:
            raise ValueError("The active policy is stricter")

        def write(value):
            path.write_text(value + "\n")

    if undo:
        last = next((e for e in reversed(entries) if e["key"] == key), None)
        if not last or last["undo"] or last["new"] != old:
            raise ValueError("No matching change to undo")
        new = last["old"]
    if new == old:
        raise ValueError("Rule already active")
    write(new)
    return dict(key=key, old=old, new=new, undo=undo, time=int(time.time()))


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

    with open(LOG.with_name("audit.jsonl"), "a", opener=private_file) as audit, open(LOG, "a+", opener=private_file) as log:
        fcntl.flock(audit, fcntl.LOCK_EX)
        fcntl.flock(log, fcntl.LOCK_EX)
        log.seek(0)
        entry = change(args.key, args.undo, [json.loads(row) for row in log])
        print(json.dumps(entry), file=log, flush=True)
        os.fsync(log.fileno())
        print(json.dumps(entry))


if __name__ == "__main__":
    main()
