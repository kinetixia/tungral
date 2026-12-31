# SPDX-License-Identifier: MPL-2.0
"""Stage one verified, disposable systemd-boot trial. Invoked by the installed CLI."""
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import uuid

TOOLS = Path("/usr/local/libexec/tungral")
STATE = Path("/var/lib/tungral")
BASE = STATE / "update-base"
RECORD = STATE / "trial.json"
KEYS = Path("/etc/tungral/update")
ESP = Path("/boot/efi")
IMAGES = ESP / "EFI/Linux"
VARS = Path("/sys/firmware/efi/efivars")
GUID = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
VG = "tungral"
RESERVE = 32 * 1024 * 1024


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args, step=None, capture=False):
    """Keep package output, certificate details and helper arguments out of logs."""
    name = step or Path(args[0]).name
    output = subprocess.PIPE if capture or args[0] in ("findmnt", "vgs", "lvs") else subprocess.DEVNULL
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL)
    require(result.returncode == 0, f"{name} failed (exit {result.returncode})")
    return (result.stdout or b"").decode("utf-8").strip()


def trusted(path, private=False, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not (info.st_uid or info.st_mode & 0o022),
                "Unsafe parent directory for update inputs")
    info = path.lstat()
    valid_type = stat.S_ISDIR if directory else stat.S_ISREG
    require(valid_type(info.st_mode) and info.st_uid == 0
            and not info.st_mode & (0o077 if private else 0o022),
            "Unsafe owner, type or mode for update input")
    if not directory:
        require(info.st_nlink == 1 and info.st_size > 0, "Empty or multiply linked input")
    return path


def signing():
    try:
        key = trusted(KEYS / "db.key", private=True)
        cert = trusted(KEYS / "db.crt")
    except FileNotFoundError:
        raise RuntimeError("Missing UKI signing key or certificate in /etc/tungral/update") from None
    pcr = []
    if (any(Path("/sys/class/tpm").glob("tpm[0-9]*")) or (KEYS / "pcr.key").exists()
            or (KEYS / "pcr.pub").exists()):
        try:
            pcr = ["--signed-pcr", trusted(KEYS / "pcr.key", private=True), trusted(KEYS / "pcr.pub")]
        except FileNotFoundError:
            raise RuntimeError("Supply the previously authorized PCR signing pair") from None
    return key, cert, pcr


def variable(name):
    try:
        data = (VARS / f"Loader{name}-{GUID}").read_bytes()
    except FileNotFoundError:
        return None
    value = data[4:].decode("utf-16-le").rstrip("\x00")
    require(value and "\x00" not in value, "Invalid EFI loader variable")
    return value


def loader():
    require((variable("Info") or "").startswith("systemd-boot "), "Requires systemd-boot")
    part = variable("DevicePartUUID")
    require(part and run("findmnt", "-rn", "-o", "PARTUUID", "--mountpoint", ESP).lower() == part.lower()
            and run("findmnt", "-rn", "-o", "FSTYPE", "--mountpoint", ESP) == "vfat",
            "Mount the current loader ESP at /boot/efi")
    trusted(IMAGES, directory=True)
    default = variable("EntryDefault")
    require(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.efi", default or "")
            and (IMAGES / default).is_file(), "Pin an existing UKI with bootctl set-default first")
    return default, variable("EntrySelected"), variable("EntryOneShot")


def space(size):
    require(shutil.disk_usage(ESP).free >= size + RESERVE, "Insufficient free space on the ESP")


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def journal(record):
    with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as out:
        out.write(json.dumps(record).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, RECORD)
    sync_dir(STATE)


def pending():
    try:
        trusted(RECORD, private=True)
    except FileNotFoundError:
        return None
    data = json.loads(RECORD.read_text())
    require(re.fullmatch(r"tg[0-9a-f]{32}", data["id"]), "Invalid trial identifier")
    return data


def prepare():
    require(pending() is None, "A trial already exists. Inspect update --status")
    keys = signing()
    default, selected, once = loader()
    require(default == selected and not once, "Boot the pinned default with no pending trial first")
    require(not os.statvfs(ESP).f_flag & os.ST_RDONLY, "The current loader ESP is read-only")
    space((IMAGES / default).stat().st_size)
    trusted(BASE, directory=True)
    require(BASE.stat().st_mode & 0o005 == 0o005, "The image root must be traversable")
    require(not os.path.lexists(BASE / "etc/tungral/update"),
            "The offline tree must not contain update credentials")
    for tool in ("systemd-nspawn", "bootctl", "mksquashfs", "veritysetup", "ukify", "sbverify",
                 "vgs", "lvs", "lvcreate", "lvremove", "udevadm", "objcopy"):
        require(shutil.which(tool), f"Missing update dependency: {tool}")
    require(run("vgs", "--noheadings", "-o", "vg_name", VG) == VG, "Missing update volume group")
    return keys, default


def upgrade(guest):
    run(*guest, "/usr/bin/apt-get", "--no-download", "--no-remove", "--with-new-pkgs",
        "-y", "upgrade", step="Offline apt upgrade")
    # apt-get can exit successfully with held or unsatisfied upgrades. Inspect
    # candidates independently before running dracut or accessing signing keys.
    listing = run(*guest, "/usr/bin/apt", "list", "--upgradable", capture=True,
                  step="Check pending upgrades")
    pending_packages = set()
    for line in listing.splitlines():
        if line == "Listing...":
            continue
        match = re.match(r"^([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?)/", line)
        require(match, "Unexpected pending upgrade list")
        pending_packages.add(match[1])
    require(not pending_packages, "Pending upgrades: " + ", ".join(sorted(pending_packages)))


def build(work, name, keys):
    root, image, meta = work / "tree", work / "system.raw", work / "verity"
    run("cp", "-ax", "--reflink=auto", BASE, root, step="Copy offline Debian tree")
    # Keep package scripts away from host boot files, sockets and signing keys.
    guest = ["systemd-nspawn", "--quiet", "--settings=no", "--register=no", "--private-network",
             "--resolv-conf=off", "--setenv=DEBIAN_FRONTEND=noninteractive", "--setenv=LC_ALL=C",
             "-D", root, "--"]
    upgrade(guest)
    require(not os.path.lexists(root / "etc/tungral/update"),
            "The updated tree contains a signing directory")
    boot = trusted(root / "boot", directory=True)
    kernels = [f.name[8:] for f in boot.glob("vmlinuz-*")
               if re.fullmatch(r"vmlinuz-[0-9][a-zA-Z0-9.+_-]*", f.name)]
    require(kernels, "The updated tree contains no kernel")
    version = kernels[0]
    for other in kernels[1:]:
        result = subprocess.run(["dpkg", "--compare-versions", other, "gt", version])
        require(result.returncode in (0, 1), "Invalid kernel version")
        if result.returncode == 0:
            version = other
    kernel = trusted(boot / f"vmlinuz-{version}")
    initrd = boot / f"tungral-{name}.img"
    run(*guest, "/usr/bin/dracut", "--no-hostonly", "--add", "systemd-veritysetup lvm",
        "--add-drivers", "squashfs dm_verity", f"/boot/{initrd.name}", version, step="Build trial initrd")
    trusted(initrd)
    run("mksquashfs", root, image, "-noappend", "-no-progress", "-wildcards", "-e", "boot/*")
    run(TOOLS / "build-verity.sh", image, meta)
    cmdline = meta / "cmdline-root"
    cmdline.write_text(cmdline.read_text().strip() + " root=/dev/mapper/root rootfstype=squashfs"
                       f" rd.lvm.lv={VG}/{name}d rd.lvm.lv={VG}/{name}h rd.timeout=180"
                       f" systemd.verity_root_data=/dev/{VG}/{name}d"
                       f" systemd.verity_root_hash=/dev/{VG}/{name}h\n")
    key, cert, pcr = keys
    uki = work / "trial.efi"
    run(TOOLS / "build-uki.sh", *pcr, kernel, initrd, cmdline, key, cert, uki, step="Sign and verify UKI")
    if pcr:
        run("objcopy", "--dump-section", f".pcrsig={work}/policy", uki, work / "inspect.efi")
        policy = json.loads((work / "policy").read_bytes().rstrip(b"\0"))
        require(any(11 in row["pcrs"] and row["sig"] for row in policy["sha256"]),
                "Missing signed PCR 11 policy")
    return image, meta, uki


def volume(name, suffix):
    return Path("/dev") / VG / (name + suffix)


def volumes(name):
    rows = run("lvs", "--noheadings", "-o", "lv_name,lv_tags", "--separator", ":", VG)
    found = {}
    for line in rows.splitlines():
        lv, tags = line.strip().split(":", 1)
        lv = lv.strip()
        if lv in (name + "d", name + "h"):
            require(tags.strip() == name, "Refusing an unrecognized trial volume")
            found[lv[-1]] = volume(name, lv[-1])
    return found


def provision(name, image, meta):
    require(not volumes(name), "Trial volume already exists")
    for suffix, source in (("d", image), ("h", meta / "root.verity")):
        size = (source.stat().st_size + 511) // 512
        run("lvcreate", "--yes", "--wipesignatures", "y", "--addtag", name, "--size", f"{size}s",
            "--name", name + suffix, VG)
        run("udevadm", "settle", "--timeout=15")
        target = volumes(name)[suffix]
        require(target.is_block_device(), "Missing trial block device")
        run("dd", f"if={source}", f"of={target}", "bs=4M", "conv=fsync,nocreat,notrunc")
    run("veritysetup", "verify", f"--root-hash-file={meta}/roothash",
        volume(name, "d"), volume(name, "h"))


def publish(record, uki):
    temp = IMAGES / (record["id"] + ".part")
    final = temp.with_suffix(".efi")
    with uki.open("rb") as source, temp.open("xb") as dest:
        shutil.copyfileobj(source, dest)
        dest.flush()
        os.fsync(dest.fileno())
    require(checksum(temp) == record["sha256"], "UKI copy mismatch")
    # No replacement, including an entry created concurrently by a different installer.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    require(rename(-100, os.fsencode(temp), -100, os.fsencode(final), 1) == 0,
            "Cannot publish a new, distinct EFI entry")
    sync_dir(IMAGES)
    require(loader() == (record["previous"], record["previous"], None), "Loader selection changed")
    run("bootctl", "set-oneshot", final.name)
    require(trial_status(record)["state"] == "queued", "One-shot selection did not read back")


def trial_status(record):
    if record is None:
        return {"state": "no_record"}
    default, selected, once = loader()
    name = record["id"]
    entry = IMAGES / (name + ".efi")
    intact = entry.is_file() and checksum(entry) == record["sha256"] and len(volumes(name)) == 2
    state = "incomplete"
    if intact and default == record["previous"]:
        if selected == entry.name:
            state = "selected"
        elif selected == default:
            if once == entry.name:
                state = "queued"
            elif not once:
                state = "not_selected"
    return dict(state=state, entry=entry.name, default=default, selected=selected, one_shot=once)


def cancel(record):
    if record is None:
        return
    name = record["id"]
    entry = IMAGES / (name + ".efi")
    default, selected, once = loader()
    require(default == selected == record["previous"] and default.lower() != entry.name,
            "Return to the previous pinned boot first")
    require(once in (None, entry.name), "A different trial is pending")
    if once:
        run("bootctl", "set-oneshot", "")
    require(loader() == (default, default, None), "Could not confirm cancellation")
    if entry.exists():
        require(checksum(entry) == record["sha256"], "Changed UKI retained for manual inspection")
        entry.unlink()
    partial = entry.with_suffix(".part")
    if partial.exists():
        require(checksum(partial) == record["sha256"], "Partial UKI retained for manual inspection")
        partial.unlink()
    sync_dir(IMAGES)
    for dev in volumes(name).values():
        run("lvremove", "--yes", dev)
    require(not volumes(name), "Trial volumes remain")
    RECORD.unlink()
    sync_dir(STATE)


def stage():
    keys, default = prepare()
    name = "tg" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        image, meta, uki = build(Path(folder), name, keys)
        space(uki.stat().st_size)
        require(not volumes(name) and not any(os.path.lexists(IMAGES / (name + ext))
                for ext in (".efi", ".part")), "Trial identifier collision")
        record = {"id": name, "previous": default, "sha256": checksum(uki)}
        journal(record)
        try:
            provision(name, image, meta)
            publish(record, uki)
        except BaseException:
            try:
                cancel(record)
            except Exception:
                raise RuntimeError("Incomplete trial cleanup. Inspect update --status and retry --rollback") from None
            raise


def interrupted(_sig, _frame):
    raise InterruptedError("Interrupted update")


def main(action):
    require(os.geteuid() == 0, "Administrator privileges required")
    os.umask(0o077)
    if action == "preview":
        print("Offline apt upgrade on a copy, fresh LVM data and hash volumes, verified signed UKI, "
              "one boot only. Existing boot default and disk unlock slots stay unchanged.")
        keys, _ = prepare()
        print("PCR 11 policy signing enabled" if keys[2] else "No PCR signing pair or TPM detected")
        return
    if action == "status":
        print(json.dumps(trial_status(pending())))
        return
    if action == "check-stage":
        require(trial_status(pending())["state"] == "queued", "Trial was not queued")
        return
    if action == "check-cancel":
        require(pending() is None, "Trial record remains")
        return
    trusted(STATE, private=True, directory=True)
    fd = os.open(STATE / "update.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, interrupted)
        if action == "rollback":
            cancel(pending())
        elif action == "stage":
            stage()
        else:
            raise RuntimeError("Invalid update operation")
        print(json.dumps(trial_status(pending())))


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except RuntimeError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        sys.exit(f"Boot update failed ({type(error).__name__}). Check tools, storage and trial state.")
