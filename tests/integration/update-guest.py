# SPDX-License-Identifier: MPL-2.0
"""Fault injection for the installed update helper inside the disposable swtpm guest."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def refused(operation, message):
    try:
        operation()
    except RuntimeError as error:
        assert message in str(error), error
    else:
        raise AssertionError(f"Expected refusal: {message}")


def build_sequence(update, work):
    calls = []

    listing = "Listing..."

    def external(command, *args, step=None, capture=False):
        calls.append(Path(command).name)
        if command == "cp":
            boot = args[-1] / "boot"
            boot.mkdir(parents=True)
            (boot / "vmlinuz-6.12").write_bytes(b"kernel")
        elif command == "systemd-nspawn":
            assert "--private-network" in args and "--settings=no" in args
            if "/usr/bin/apt-get" in args:
                assert "--no-download" in args and "--no-remove" in args and "--with-new-pkgs" in args
            elif "/usr/bin/apt" in args:
                assert capture and args[-2:] == ("list", "--upgradable") and "--setenv=LC_ALL=C" in args
                return listing
            else:
                assert "/usr/bin/dracut" in args and "systemd-veritysetup lvm" in args
                (work / "tree" / args[-2].lstrip("/")).write_bytes(b"initrd")
        elif command == "mksquashfs":
            args[1].write_bytes(b"image")
        elif command == update.TOOLS / "build-verity.sh":
            args[1].mkdir()
            (args[1] / "cmdline-root").write_text("roothash=" + "a" * 64 + " ro")
        elif command == update.TOOLS / "build-uki.sh":
            assert args[0] == "--signed-pcr"
            line = args[-4].read_text()
            for word in ("root=/dev/mapper/root", "systemd.verity_root_data=/dev/tungral/exampled",
                         "systemd.verity_root_hash=/dev/tungral/exampleh"):
                assert word in line.split()
            # Stop before touching credentials or producing any signature.
            raise RuntimeError("signature refused")
        else:
            raise AssertionError(f"Unexpected build step {command}")

    update.run = external
    refused(lambda: update.build(work, "example", (None, None, ["--signed-pcr", None, None])),
            "signature refused")
    assert calls == ["cp", "systemd-nspawn", "systemd-nspawn", "systemd-nspawn",
                     "mksquashfs", "build-verity.sh", "build-uki.sh"]
    calls.clear()
    listing += "\nlinux-image-amd64/stable 2 amd64\nkmeta/stable 2 amd64"
    refused(lambda: update.build(work / "held", "example", ()), "Pending upgrades: kmeta, linux-image-amd64")
    assert calls == ["cp", "systemd-nspawn", "systemd-nspawn"]
    listing = "invalid output"
    refused(lambda: update.upgrade(["systemd-nspawn", "--private-network", "--settings=no", "--setenv=LC_ALL=C"]),
            "Unexpected pending upgrade list")


def reuse_extents(update, root):
    """Two real provisioning attempts on a new loop device in a disposable guest."""
    if "tungral.test=1" not in Path("/proc/cmdline").read_text().split():
        raise RuntimeError("The LVM test requires the disposable guest kernel flag")
    update.VG = "tgtest" + uuid.uuid4().hex
    source = root / "source"
    source.mkdir()
    (source / "data").write_bytes(b"test" * 8192)
    image = root / "system.raw"
    meta = root / "verity"
    subprocess.run(["mksquashfs", source, image, "-noappend", "-no-progress", "-processors", "1",
                    "-noD", "-no-duplicates"], check=True)
    subprocess.run([update.TOOLS / "build-verity.sh", image, meta], check=True)
    disk = root / "disk"
    with disk.open("xb") as f:
        f.truncate(96 * 1024 * 1024)
    loop = subprocess.check_output(["losetup", "--find", "--show", disk], text=True).strip()
    try:
        subprocess.run(["vgcreate", update.VG, loop], check=True)
        try:
            previous = None
            for _ in range(2):
                name = "tg" + uuid.uuid4().hex
                update.provision(name, image, meta)
                current = update.run("lvs", "--noheadings", "-o", "devices", update.VG)
                assert current and (previous is None or previous == current)
                previous = current
                for target in update.volumes(name).values():
                    update.run("lvremove", "-f", target)
                assert not update.volumes(name)
        finally:
            subprocess.run(["vgremove", "-f", update.VG], check=True)
    finally:
        subprocess.run(["losetup", "-d", loop], check=True)
    print("TG| UPDATE_LVM_REUSE_OK")


def exercise(root):
    spec = importlib.util.spec_from_file_location("update", "/usr/local/libexec/tungral/update.py")
    update = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(update)
    if sys.argv[1:] == ["--lvm"]:
        original_vg = update.VG
        reuse_extents(update, root)
        update.VG = original_vg
    elif sys.argv[1:]:
        raise ValueError("Expected --lvm or no arguments")
    update.STATE = root
    update.KEYS = root / "no-keys"
    update.RECORD = root / "trial.json"
    update.ESP = root
    update.IMAGES = root / "images"
    update.IMAGES.mkdir()
    original = update.IMAGES / "stable.efi"
    original.write_bytes(b"existing boot entry")
    refused(update.prepare, "Missing UKI signing key")
    refused(lambda: update.space(1 << 60), "Insufficient free space")
    build_sequence(update, root / "build")

    # Mock only the hardware-facing operations. Exercise journal writes, checksums,
    # publication without replacement and cleanup on a real guest filesystem.
    firmware = [original.name, original.name, None]
    lvs = {}
    update.prepare = lambda: ((None, None, []), original.name)
    update.loader = lambda: tuple(firmware)
    update.volumes = lambda name: dict(lvs)

    fail_after_write = False

    def fake_run(command, *args):
        if command == "bootctl":
            assert args[0] == "set-oneshot"
            firmware[2] = args[1] or None
            if firmware[2] and fail_after_write:
                raise RuntimeError("selection failed after write")
        elif command == "lvremove":
            del lvs[args[1].name[-1]]
        else:
            raise AssertionError("Unexpected external command")

    def build(work, name, keys):
        uki = work / "staged"
        uki.write_bytes(b"test data")
        return None, None, uki

    def provision(name, image, meta):
        lvs["d"] = root / (name + "d")
        if interrupt:
            raise InterruptedError()
        lvs["h"] = root / (name + "h")

    update.run = fake_run
    update.build = build
    update.provision = provision
    interrupt = True
    try:
        update.stage()
    except InterruptedError:
        pass
    else:
        raise AssertionError("Interrupted update succeeded")
    assert not lvs and not update.pending() and firmware == [original.name, original.name, None]
    interrupt = False
    fail_after_write = True
    refused(update.stage, "selection failed after write")
    assert not lvs and not update.pending() and firmware == [original.name, original.name, None]
    assert list(update.IMAGES.iterdir()) == [original]
    fail_after_write = False
    update.stage()
    record = update.pending()
    assert update.trial_status(record)["state"] == "queued"
    firmware[1] = firmware[2]
    firmware[2] = None
    assert update.trial_status(record)["state"] == "selected"
    refused(lambda: update.cancel(record), "previous pinned boot")
    # Model a failed boot after the firmware consumed the one-shot variable.
    firmware[1] = original.name
    assert update.trial_status(record)["state"] == "not_selected"
    entry = update.IMAGES / (record["id"] + ".efi")
    content = entry.read_bytes()
    entry.write_bytes(b"administrative change")
    refused(lambda: update.cancel(record), "Changed UKI")
    entry.write_bytes(content)
    update.cancel(record)
    assert not update.pending() and not lvs
    assert list(update.IMAGES.iterdir()) == [original]
    assert original.read_bytes() == b"existing boot entry"
    assert firmware == [original.name, original.name, None]


if __name__ == "__main__":
    assert Path("/dev/tpmrm0").is_char_device()
    assert Path("/sys/class/tpm/tpm0/tpm_version_major").read_text().strip() == "2"
    assert "hypervisor" in Path("/proc/cpuinfo").read_text()
    with tempfile.TemporaryDirectory(dir="/run") as folder:
        exercise(Path(folder))
    print("TG| UPDATE_GUARDS_OK")
