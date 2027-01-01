# Contributing

Explain changes to security controls in the threat model. Cover success, refusal and missing hardware in tests. Use safe Rust interfaces. Review dependency versions and checksums in both lockfiles.

## Public text

Write commit subjects, documentation, interface labels and diagnostics in English. Use a short description of the change as the commit subject. GitHub displays it beside each affected path. Use version numbers for release headings. Describe what each control checks and what the result can establish.

## Source files

Keep explanations in the documentation and in commit messages. Source files, scripts and configuration templates contain no explanatory comments. SPDX lines, linter directives and `Managed by Tungral` markers are required and stay. Command line help belongs in attributes.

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

`tests/fuzz/seeds` holds small synthetic inputs for each target, and `cargo test` replays them through the same checks (`tests/fuzz/checks`) without cargo-fuzz. To fuzz, use cargo-fuzz with nightly Rust and a copy of the seeds outside the source tree as the working corpus.

```sh
work=$(mktemp -d)
cp -r tests/fuzz/seeds/. "$work/"
cargo +nightly fuzz run --fuzz-dir tests/fuzz policy "$work/policy" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz observations "$work/observations" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz attachments "$work/attachments" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz visible "$work/visible" -- -max_total_time=60
```

The policy target parses TOML and compiles seccomp filters. Landlock and seccomp share typed profile data. The observations target processes WIDS baselines, frame fields and modem observations. Use synthetic traffic. Turn minimized failures into regression tests.

## Disposable guest matrix

Run `python3 tests/integration/release.py` to test the dry run without a signing key.

The guest cases run in QEMU on Debian 13 disks built from pinned packages. On a Debian 13 host with Rust 1.88 or newer (Debian 13 ships 1.85, so install it with rustup), `clang`, `bpftool`, `libbpf-dev`, `gcc`, `libc6-dev`, `make`, `sudo`, `debootstrap`, `curl`, `dpkg`, `e2fsprogs`, `qemu-system-x86` and `qemu-utils`, one command builds this tree, the disks and runs every case:

```sh
tests/integration/guest-test.sh WORK                     # or: WORK --require-all, WORK audit live
RUNSC=none tests/integration/guest-test.sh WORK          # without gVisor
```

`WORK` needs about 8 GB. `guest-image.sh tree guest WORK` downloads the packages of `guest-packages/guest.lock`, checks every SHA-256 and installs exactly those versions. A version that neither the mirror nor snapshot.debian.org serves is named and the build stops. `guest-image.sh lock` resolves `guest-packages/*.list` again against the Debian indexes with apt's signature check and rewrites the lock files. Review that change like a dependency update. The gVisor package is downloaded from the gVisor release repository at the version, URL and SHA-256 in `guest.lock`. `RUNSC` names a local copy of it instead, and `RUNSC=none` builds disks without gVisor, whose cases are then skipped. `tree` and `disk` run as root in a private mount namespace and write only below `WORK`.

`guest-run.py --self-test WORK` checks that a wrong marker, a silent guest, a guest panic and a missing `/dev/kvm` never read `ok`. `guest-run.py WORK [CASE...]` boots disposable overlays with no network card, gives every case its own disk and keeps one serial log per boot, the commands with their output and `summary.txt` in `WORK/logs/`. A case is `ok`, `failed` or `skipped` with a reason, and a skip is not a pass. `--require-all` turns skips into a failure. A guest kernel panic or fault fails the case without a retry. A soft lockup, which a slow emulated CPU can report, is listed as a finding with its log line. `--list` prints the cases. The summary and every serial log name the kind of evidence: an emulated CPU or KVM, no TPM, simulated radios and synthetic data. None of it replaces the [physical checklist](tests/hardware/README.md).

| Case | What it proves |
| --- | --- |
| `audit` | `guest.sh audit` changes kptr_restrict, starts tungrald without its profile, expects `TG-AA-01` to fail until the daemon is restarted and expects a test root without verity. |
| `profiles` | The installed AppArmor profiles are loaded in enforce mode. |
| `session` | PAM logins and user units of the account with UID 1000 get the session policy, and rollback removes it. |
| `amnesia` | Three boots of one disk after `amnesia on --home-tmpfs`: the volatile mounts and markers, no markers after a reboot with a new boot ID, and the original home after `amnesia off`. |
| `firewall` | The saved firewall policy, its sets and an offline account are back after a boot. |
| `live` | `install.sh` on a booted guest without Tungral, a reboot with the services up, `uninstall.sh`, and none of the listed files or units left. |
| `panic` | A user locks their own sessions and cannot shut down, the panic service locks, a stopped Grid prompt is named and ten requests at once end. Nothing reboots. |
| `panic-ack`, `panic-quote-fails`, `panic-quote-hangs`, `panic-systemctl` | `panic --full-wipe` with a silent prompt, a failing or hanging `tpm2_quote`, or a hanging `systemctl` still powers the machine off, and the next boot reports a completed scrub. |
| `shutdown-default`, `shutdown-poweroff`, `shutdown-reboot` | `panic --full-wipe` powers off without an option and with `--power-off`, and reboots with `--reboot`, despite a shutdown block lock. The caller's unit is stopped by the shutdown and never prints that the shutdown was not confirmed. The serial log shows the shutdown, and the next boot requires no markers and a completed scrub. |
| `scrub` | Each outcome of the shutdown scrub with a failing, hanging and missing sdmem, low memory and a read-only record directory, then a completed scrub after a reboot. |
| `gvisor`, `gvisor-kvm` | gVisor on the KVM platform under the enforcing LSM, with one CPU. `check` succeeds and a program status of 128 is reported as the program's own. |
| `gvisor-refused` | Without `/dev/kvm` the check fails with `attach_denied`, without runsc it reads `not_tested`, the run is refused and nothing remains. |
| `browsers` | Chromium and Firefox render a page through `tungral-wrap-browser` with the `strict` profile. |
| `sandbox` | `sandbox.py` as an ordinary user. Its skipped checks are listed as skipped. |
| `firewall-net` | `firewall.sh`, which runs `firewall-net.sh`: the rule sets against packets between network namespaces. |
| `rollback` | A profile load that fails during an upgrade leaves the earlier profiles and files in place. |
| `lsm-monitor`, `lsm-enforce` | The loader is killed, hung, stopped, started without BTF and given a damaged object, and the unprivileged probes get the same decision throughout. |
| `lsm-inactive`, `lsm-failing` | Without `bpf` in the `lsm=` list, and with a damaged object at boot, the state is reported as failed and never as enforced. |
| `home-account`, `home-locked`, `home-missing` | A requested volatile home that is missing stops the boot before a login or a user service, with the reason on the console: after a change of the account, with an edited request, without the boot generator, with a mount that fails and with a masked emergency console. The machine is repaired with the root password at the emergency console, or with `tungral.recovery=1` when root is locked. |
| `lsm-missing` | Quiet boots without `bpf` in the `lsm=` list and with a loader that keeps failing complete with a user session, name the state once on the console and report `degraded` in `status`, `doctor` and the daemon. The next boot with `bpf` is `enforced`. |
| `desktop` | `desktop.sh`: NetworkManager, hwsim Wi-Fi, vhci Bluetooth, PipeWire, Xorg, Weston and the Tungral programs under enforced profiles with no denial, one result per step. It also runs the `wifi` command up to Suite B 192, firewall trials and DHCP renewal under the firewall. |
| `desktop-wifi-resume` | NetworkManager reconnects after s2idle. The runner ends the suspend with the QMP power key. |

With KVM on the host, the gVisor cases need nested virtualization, and without it they are skipped. To debug one case by hand, the guest needs the kernel flag `tungral.test=1`, which every script requires before it changes anything.

The Secure Boot, verity and TPM guests use a second tree:

```sh
sudo tests/integration/guest-image.sh tree boot WORK
sudo tests/integration/boot-qemu.sh WORK/boot "$PWD/target"
```

`boot-qemu.sh` needs the release build in `target`, and on the host `veritysetup` (package `cryptsetup-bin`), `mke2fs`, `gpg`, `openssl` and `python3`. It names a missing command before it starts and prints the end of the last log if the images cannot be built.
