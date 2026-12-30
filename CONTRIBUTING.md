# Contributing

Explain changes to security controls in the threat model. Cover success, refusal and missing hardware in tests. Use safe Rust interfaces. Review dependency versions and checksums in both lockfiles.

## Public text

Write commit subjects, documentation, interface labels and diagnostics in English. Use a short description of the change as the commit subject. GitHub displays it beside each affected path. Use version numbers for release headings. Describe what each control checks and what the result can establish.

## Local checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --workspace
make -C ebpf
shellcheck scripts/*.sh tests/integration/*.sh
python3 tests/integration/cli.py target/debug/tungral
python3 tests/integration/grid.py target/debug/tungral
python3 tests/integration/backtrack.py
python3 tests/integration/packaging.py
python3 tests/integration/amnesia.py
tests/integration/dbus-restart.sh target/debug/tungrald
dbus-run-session -- tests/integration/dbus.sh target/debug/tungrald
dbus-run-session -- xvfb-run -a /usr/bin/python3 tests/integration/panel.py target/debug/tungral
tests/integration/firewall.sh
tests/integration/swtpm.sh target/debug/tungral
```

Integration dependencies include Python 3.11+, pexpect, D-Bus, libglib2.0-bin, GTK4 with PyGObject, Xvfb, xauth, nftables, unshare, swtpm, tpm2-tools, GnuPG and gpgv. The scrollback check of the Grid test needs tmux and is skipped without it. Grid requires a pseudo-terminal, Unix sockets and permission to lock one page of memory. The firewall test creates a private network namespace. The storage generator test uses private user and mount namespaces and reports skipped cases when run without root. The TPM test provisions a disposable emulator and temporary signing keys.

Use a test system with a current kernel, a systemd user session and the required isolation facilities for the following checks. Supply local kernel and initrd paths. The sandbox test runs as an ordinary user and adds gVisor cases when a supported runsc is installed. With bindfs and `/dev/fuse` it also checks later mounts. Where gVisor cannot start, for example without KVM while the LSM enforces its ptrace policy, only the refusal is checked. The UKI test creates a temporary certificate and test images and needs `ukify`, `sbsign`, `veritysetup`, `cpio` and `lsinitramfs` or `lsinitrd`.

```sh
tests/integration/boot.sh "$KERNEL" "$INITRD"
work=$(mktemp -d)
cc -Wall -Wextra -Werror tests/integration/isolation.c -o "$work/probe"
target/debug/tungral sandbox run --profile balanced --project "$work" -- /work/probe
python3 tests/integration/sandbox.py target/debug/tungral
cargo test --locked -p tungral-sandbox runsc_smoke -- --ignored
```

## BPF LSM checks

Use a disposable guest with BTF, BPF LSM and a kernel policy that permits a parent to trace its own child. Compile `cc -Wall -Wextra -Werror tests/integration/lsm.c -o /tmp/lsm-probe`. For each [LSM mode](docs/hardening-guide.md#bpf-lsm-policy), restart the service and run `/tmp/lsm-probe MODE` as root and as a regular user. The probe only targets its own child and loads then closes a two-instruction socket filter without attaching it. Check the next status sample. Both denial counters should stay at zero in monitor mode and increase for the regular user in enforce mode. Other kernel policies can reject the operation before the hook. An error code alone does not establish which policy denied it.

## Fuzzing

Use cargo-fuzz with nightly Rust and a working corpus outside the source tree.

```sh
work=$(mktemp -d)
mkdir "$work/policy" "$work/observations"
cp profiles/*.toml "$work/policy/"
cp configs/wids.json "$work/observations/"
cargo +nightly fuzz run --fuzz-dir tests/fuzz policy "$work/policy" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz observations "$work/observations" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz attachments "$work/attachments" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz visible "$work/visible" -- -max_total_time=60
```

The policy target parses TOML and compiles seccomp filters. Landlock and seccomp share typed profile data. The observations target processes WIDS baselines, frame fields and modem observations. Use synthetic traffic. Turn minimized failures into regression tests.

## Disposable guest matrix

Run `python3 tests/integration/release.py` to test the dry run without a signing key. Use an isolated QEMU image with Linux 6.12+, systemd, securityfs, AppArmor, BTF, cgroup v2, the installed binaries and a local test user with UID 1000. Boot only this image with `tungral.test=1`. Install `tests/integration/guest.sh` as `/usr/bin/guest.sh`, compile `guest-probe.c` as `/usr/bin/guest-probe` and `lsm.c` as `/usr/bin/probe`.

- Run `guest.sh audit` as root on an image installed with the default profile set in which no other profile names the eight programs. On Debian 13 the installer disables the unchanged `/etc/apparmor.d/Xorg` itself. The case changes kptr_restrict temporarily, starts tungrald without its profile, expects `TG-AA-01` to fail until the daemon is restarted and expects a test root without verity. `guest.sh profiles` only checks that the installed profiles are loaded in enforce mode.
- Install `tests/integration/desktop.sh` as `/usr/bin/desktop.sh` and run it as root after a boot with the BPF LSM enforcing and all eight profiles installed, with no display manager running. It exercises NetworkManager, hwsim Wi-Fi, vhci Bluetooth, PipeWire, Xorg, Weston and the Tungral programs, keeps the output and kernel log of each step in `/var/log/tungral-desktop` and ends in `DESKTOP_OK`, `DESKTOP_INCOMPLETE` when a program or module is missing, or `DESKTOP_FAILED`. Step names as arguments run only those steps.
- On a fresh manager without pre-existing session files use `guest.sh session`. It checks PAM logins and user units for the account with UID 1000.
- Run `guest.sh lsm monitor` or `guest.sh lsm enforce` after starting the loader in that mode with no concurrent tracing activity. It kills the loader, waits for the restart and repeats the probe. Then boot with an `lsm=` list that has no `bpf` and run `guest.sh lsm inactive`.
- Run `guest.sh gvisor` as the test user with a user bus and delegated cgroup limits. Test KVM with enforce, or systrap with an explicit monitor override. With systrap and enforce expect refusal on attach. Confirm no native retry.
- Run `guest.sh gvisor-kvm` as root with the LSM enforcing, `/dev/kvm` present, the UID 1000 account in the `kvm` group and its user manager running. It expects `sandbox check` to succeed on the KVM platform and a program status of 128 to be reported as the program's own. `-cpu max` of QEMU without acceleration emulates AMD SVM, enough for `kvm_amd` in the guest.
- Run `guest.sh browsers` as root in the same guest with `chromium` or `firefox-esr` installed. Each must render a page through `tungral-wrap-browser` with the default `tinfoil-max` profile.
- Run `guest.sh gvisor-refused` as root with the LSM enforcing, that user manager running and no `/dev/kvm`, for example after `modprobe -r kvm_amd` and removing the node. It expects `check` to fail with `attach_denied` and `run` to refuse, then moves runsc aside and expects `not_tested` and a refused run. No unit, bundle or process may remain.
- Run `amnesia on` in the guest and reboot the same disk three times. Boot with `init_on_free=1 tungral.pass=1` and run `guest.sh mounts` as root. Keep `init_on_free=1` on the later boots. It requires the active state and writes volatile markers and a persistent control file. Boot with `tungral.pass=2` and repeat it. It requires a new boot ID, the control file and no markers. Run `amnesia off`, boot with `tungral.pass=3` and run `guest.sh restored` to compare the original home. A missing or repeated pass number fails.
- Run `guest.sh scrub` as root in a guest with volatile storage active. It stops the scrub unit with a failing, hanging and missing sdmem, with low memory and with a read-only record directory, and checks each record. It restores sdmem and starts the unit again. Reboot and run `guest.sh scrub after`, which requires a completed scrub in `previous_scrub`.
- Run `guest.sh panic` as root in a guest with polkit. It opens a login for the UID 1000 user, checks that this user can lock their own sessions and cannot shut down, starts the panic service, sends a request to a stopped Grid prompt and sends ten requests at once. Nothing reboots. With `tungral.test_reboot=1`, `guest.sh panic ack`, `quote-fails`, `quote-hangs` or `systemctl` runs `panic --full-wipe` with a silent Grid prompt, a failing or hanging `tpm2_quote`, or a `systemctl` that hangs on the reboot target. Each reboots the guest; run `guest.sh panic after` in the next boot. The quote cases need a guest without an attestation baseline.
- On a separate disposable image only, `tungral.test_reboot=1` permits `guest.sh shutdown` to request an actual reboot after pass 1, and `guest.sh shutdown poweroff` to power off. The test user holds a shutdown block lock and runs no locker. Capture serial output and check independently that the machine went down and that the volatile paths were unmounted before the scrub.
