# Contributing

Explain changes to security controls in the threat model. Cover success, refusal and missing hardware in tests. Use safe Rust interfaces. Review dependency versions and checksums in both lockfiles.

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
tests/integration/dbus-restart.sh target/debug/tungrald
dbus-run-session -- tests/integration/dbus.sh target/debug/tungrald
dbus-run-session -- xvfb-run -a /usr/bin/python3 tests/integration/panel.py target/debug/tungral
tests/integration/firewall.sh
tests/integration/swtpm.sh target/debug/tungral
```

Integration dependencies include Python 3.11+, pexpect, D-Bus, libglib2.0-bin, GTK4 with PyGObject, Xvfb, xauth, nftables, unshare, swtpm, tpm2-tools, GnuPG and gpgv. Grid requires a pseudo-terminal, Unix sockets and permission to lock one page of memory. The firewall test creates a private network namespace. The TPM test provisions a disposable emulator and temporary signing keys.

Use a test system with a current kernel, a systemd user session and the required isolation facilities for the following checks. Supply local kernel and initrd paths. The UKI test creates a temporary certificate and test images.

```sh
tests/integration/boot.sh "$KERNEL" "$INITRD"
work=$(mktemp -d)
cc -Wall -Wextra -Werror tests/integration/isolation.c -o "$work/probe"
target/debug/tungral sandbox run --profile balanced --project "$work" -- /work/probe
cargo test --locked -p tungral-sandbox runsc_smoke -- --ignored
```

## BPF LSM checks

Use a disposable guest with BTF, BPF LSM and a kernel policy that permits a parent to trace its own child. Compile `cc -Wall -Wextra -Werror tests/integration/lsm.c -o /tmp/lsm-probe`. For each [LSM mode](docs/hardening-guide.md#bpf-lsm-policy), restart the service and run `/tmp/lsm-probe MODE` as root and as a regular user. The probe only targets its own child and submits an empty program request. Check the next status sample. Both denial counters should stay at zero in monitor mode and increase for the regular user in enforce mode. Other kernel policies can reject the operation before the hook. An error code alone does not establish which policy denied it.

## Fuzzing

Use cargo-fuzz with nightly Rust and a working corpus outside the source tree.

```sh
work=$(mktemp -d)
mkdir "$work/policy" "$work/observations"
cp profiles/*.toml "$work/policy/"
cp configs/wids.json "$work/observations/"
cargo +nightly fuzz run --fuzz-dir tests/fuzz policy "$work/policy" -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir tests/fuzz observations "$work/observations" -- -max_total_time=60
```

The policy target parses TOML and compiles seccomp filters. Landlock and seccomp share typed profile data. The observations target processes WIDS baselines, frame fields and modem observations. Use synthetic traffic. Turn minimized failures into regression tests.
