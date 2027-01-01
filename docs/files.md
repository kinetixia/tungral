# Repository map

Paths are relative to the repository root. See the [hardening guide](hardening-guide.md) for installed paths.

## Top level

| File | Purpose |
| --- | --- |
| [`.gitignore`](../.gitignore) | Build and test exclusions |
| [`CHANGELOG.md`](../CHANGELOG.md) | Change history |
| [`CONTRIBUTING.md`](../CONTRIBUTING.md) | Local checks and fuzzing |
| [`Cargo.lock`](../Cargo.lock) | Locked versions and checksums |
| [`Cargo.toml`](../Cargo.toml) | Workspace or package manifest |
| [`LICENSE`](../LICENSE) | Mozilla Public License 2.0 |
| [`README.md`](../README.md) | Overview, first run, profiles and limits |
| [`SECURITY.md`](../SECURITY.md) | Private vulnerability reporting |
| [`TRADEMARK.md`](../TRADEMARK.md) | Branding rules and attribution |

## configs

Deployment templates. Review each policy before activation.

| File | Purpose |
| --- | --- |
| [`configs/NetworkManager/99-tungral-wifi.conf`](../configs/NetworkManager/99-tungral-wifi.conf) | NetworkManager defaults |
| [`configs/apparmor/tungral-profiles/NetworkManager`](../configs/apparmor/tungral-profiles/NetworkManager) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/Xorg`](../configs/apparmor/tungral-profiles/Xorg) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/bluetoothd`](../configs/apparmor/tungral-profiles/bluetoothd) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/pipewire`](../configs/apparmor/tungral-profiles/pipewire) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/tungral-panel`](../configs/apparmor/tungral-profiles/tungral-panel) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/tungral-wids`](../configs/apparmor/tungral-profiles/tungral-wids) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/tungrald`](../configs/apparmor/tungral-profiles/tungrald) | Default-deny AppArmor template |
| [`configs/apparmor/tungral-profiles/weston`](../configs/apparmor/tungral-profiles/weston) | Default-deny AppArmor template |
| [`configs/bluetooth/bluetooth.allow`](../configs/bluetooth/bluetooth.allow) | Trusted Bluetooth addresses |
| [`configs/bluetooth/tungral.main.conf.fragment`](../configs/bluetooth/tungral.main.conf.fragment) | BlueZ settings to merge into `main.conf` |
| [`configs/dbus/io.github.kinetixia.Tungral1.conf`](../configs/dbus/io.github.kinetixia.Tungral1.conf) | System bus permissions |
| [`configs/kernel/cmdline-tungral.txt`](../configs/kernel/cmdline-tungral.txt) | UKI boot flags and audit baseline |
| [`configs/kernel/hardening.config`](../configs/kernel/hardening.config) | Kernel configuration fragment |
| [`configs/modprobe.d/60-tungral-ipsec.conf`](../configs/modprobe.d/60-tungral-ipsec.conf) | Optional ESP block of `module-harden --block-ipsec` |
| [`configs/modprobe.d/60-tungral.conf`](../configs/modprobe.d/60-tungral.conf) | Blocked kernel modules, installed by `module-harden` |
| [`configs/nftables/closed.nft`](../configs/nftables/closed.nft) | Loopback-only fallback when the saved policy does not load |
| [`configs/nftables/tungral.nft`](../configs/nftables/tungral.nft) | Host firewall |
| [`configs/nftables/tunnel.nft`](../configs/nftables/tunnel.nft) | WireGuard egress rules |
| [`configs/pam/tungral-recovery`](../configs/pam/tungral-recovery) | PAM stack of the administrator login in the recovery image |
| [`configs/resolved/99-tungral.conf`](../configs/resolved/99-tungral.conf) | Encrypted DNS and DNSSEC |
| [`configs/security/limits.d/60-tungral.conf`](../configs/security/limits.d/60-tungral.conf) | Core file limits for PAM sessions, installed by `session-harden` |
| [`configs/sudoers.d/99-tungral`](../configs/sudoers.d/99-tungral) | Authenticated profile selection |
| [`configs/sysctl/50-coredump.conf`](../configs/sysctl/50-coredump.conf) | Core dumps off for every process, installed by `session-harden` |
| [`configs/sysctl/99-tungral.conf`](../configs/sysctl/99-tungral.conf) | Kernel runtime baseline |
| [`configs/systemd/user@.service.d/60-tungral.conf`](../configs/systemd/user@.service.d/60-tungral.conf) | User manager hardening drop-in |
| [`configs/sysusers/tungral.conf`](../configs/sysusers/tungral.conf) | Monitor and attestation accounts |
| [`configs/usbguard/rules.conf`](../configs/usbguard/rules.conf) | USBGuard final block rule |
| [`configs/wids.json`](../configs/wids.json) | Synthetic wireless baseline |

## crates

Rust workspace. Each crate has a manifest and one or more targets.

| File | Purpose |
| --- | --- |
| [`crates/tungral-amnesia/Cargo.toml`](../crates/tungral-amnesia/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-amnesia/src/lib.rs`](../crates/tungral-amnesia/src/lib.rs) | Session protection library |
| [`crates/tungral-amnesia/src/panic.rs`](../crates/tungral-amnesia/src/panic.rs) | Session lock, gpg-agent flush and acknowledged Grid cancellation |
| [`crates/tungral-amnesia/src/scrub.rs`](../crates/tungral-amnesia/src/scrub.rs) | Bounded anonymous memory scrub and its record |
| [`crates/tungral-attest/Cargo.toml`](../crates/tungral-attest/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-attest/src/lib.rs`](../crates/tungral-attest/src/lib.rs) | Attestation library |
| [`crates/tungral-attest/src/tpm.rs`](../crates/tungral-attest/src/tpm.rs) | Hardware quote and isolated simulator verification |
| [`crates/tungral-cli/Cargo.toml`](../crates/tungral-cli/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-cli/src/armor.rs`](../crates/tungral-cli/src/armor.rs) | Runtime session profiles and user manager diagnostics |
| [`crates/tungral-cli/src/audit.rs`](../crates/tungral-cli/src/audit.rs) | Evidence, statuses and topic mappings |
| [`crates/tungral-cli/src/audit/files.rs`](../crates/tungral-cli/src/audit/files.rs) | Account database modes and ACLs |
| [`crates/tungral-cli/src/audit/ssh.rs`](../crates/tungral-cli/src/audit/ssh.rs) | Effective SSH server settings |
| [`crates/tungral-cli/src/execution.rs`](../crates/tungral-cli/src/execution.rs) | LSM runtime policy changes and readback |
| [`crates/tungral-cli/src/local.rs`](../crates/tungral-cli/src/local.rs) | Temporary mount controls and startup file inventories |
| [`crates/tungral-cli/src/platform.rs`](../crates/tungral-cli/src/platform.rs) | Debian release and boot requirements |
| [`crates/tungral-cli/src/launchers.rs`](../crates/tungral-cli/src/launchers.rs) | Launcher coverage in `doctor` |
| [`crates/tungral-cli/src/banner.txt`](../crates/tungral-cli/src/banner.txt) | Terminal wordmark |
| [`crates/tungral-cli/src/boot.rs`](../crates/tungral-cli/src/boot.rs) | Boot evidence for `doctor` |
| [`crates/tungral-cli/src/measured.rs`](../crates/tungral-cli/src/measured.rs) | PCR 11 value of a UKI compared with the TPM |
| [`crates/tungral-cli/src/diagnostics.rs`](../crates/tungral-cli/src/diagnostics.rs) | Runtime evidence for `doctor` |
| [`crates/tungral-cli/src/emergency.rs`](../crates/tungral-cli/src/emergency.rs) | Best-effort preparation and shutdown request |
| [`crates/tungral-cli/src/main.rs`](../crates/tungral-cli/src/main.rs) | Command parser and execution |
| [`crates/tungral-grid/Cargo.toml`](../crates/tungral-grid/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-grid/src/decoy.rs`](../crates/tungral-grid/src/decoy.rs) | Time-limited synthetic workload and telemetry |
| [`crates/tungral-grid/src/guard.rs`](../crates/tungral-grid/src/guard.rs) | Cleanup process for a killed Grid |
| [`crates/tungral-grid/src/lib.rs`](../crates/tungral-grid/src/lib.rs) | Locked entry buffers and GPG input |
| [`crates/tungral-grid/src/output.rs`](../crates/tungral-grid/src/output.rs) | Decrypted text on a terminal with control characters escaped |
| [`crates/tungral-kernel/Cargo.toml`](../crates/tungral-kernel/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-kernel/src/apparmor.rs`](../crates/tungral-kernel/src/apparmor.rs) | AppArmor profile, process and conflict checks |
| [`crates/tungral-kernel/src/apparmor/activate.rs`](../crates/tungral-kernel/src/apparmor/activate.rs) | Restart of unconfined services and withdrawal of a failing profile |
| [`crates/tungral-kernel/src/apparmor/attach.rs`](../crates/tungral-kernel/src/apparmor/attach.rs) | Attachment paths of declared and loaded profiles |
| [`crates/tungral-kernel/src/cgroup.rs`](../crates/tungral-kernel/src/cgroup.rs) | Required cgroup limits of sandbox and workload units |
| [`crates/tungral-kernel/src/deployment.rs`](../crates/tungral-kernel/src/deployment.rs) | Runtime changes, audit journal and recovery |
| [`crates/tungral-kernel/src/deployment/history.rs`](../crates/tungral-kernel/src/deployment/history.rs) | Begin and outcome records of administrative operations and the ones without an outcome |
| [`crates/tungral-kernel/src/deployment/managed.rs`](../crates/tungral-kernel/src/deployment/managed.rs) | Audited changes to managed files: session policy, module rules and saved sysctls |
| [`crates/tungral-kernel/src/deployment/sessions.rs`](../crates/tungral-kernel/src/deployment/sessions.rs) | Which running processes have the session policy, and where core dumps go |
| [`crates/tungral-kernel/src/deployment/kernel_args.rs`](../crates/tungral-kernel/src/deployment/kernel_args.rs) | Kernel command line baseline for GRUB |
| [`crates/tungral-kernel/src/evidence.rs`](../crates/tungral-kernel/src/evidence.rs) | Binding of a TPM result to the device instance, boot and uptime |
| [`crates/tungral-kernel/src/host.rs`](../crates/tungral-kernel/src/host.rs) | Persistence and exposure observations for `doctor` |
| [`crates/tungral-kernel/src/deployment/storage.rs`](../crates/tungral-kernel/src/deployment/storage.rs) | Volatile storage requests and live state |
| [`crates/tungral-kernel/src/lib.rs`](../crates/tungral-kernel/src/lib.rs) | Profiles, boot audit and score |
| [`crates/tungral-kernel/src/probe.rs`](../crates/tungral-kernel/src/probe.rs) | Time and output limits of helper programs, failed checks of a report |
| [`crates/tungral-kernel/src/visible.rs`](../crates/tungral-kernel/src/visible.rs) | Visible escaping of untrusted terminal text |
| [`crates/tungral-kernel/tests/corpus.rs`](../crates/tungral-kernel/tests/corpus.rs) | Replay of the escaping and attachment seeds |
| [`crates/tungral-net/Cargo.toml`](../crates/tungral-net/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-net/src/bin/tungral-wids.rs`](../crates/tungral-net/src/bin/tungral-wids.rs) | Frame reader and aggregate status |
| [`crates/tungral-net/src/apt.rs`](../crates/tungral-net/src/apt.rs) | Apt sources that the firewall would block |
| [`crates/tungral-net/src/bluetooth.rs`](../crates/tungral-net/src/bluetooth.rs) | BlueZ controls and idle monitoring |
| [`crates/tungral-net/src/firewall/egress.rs`](../crates/tungral-net/src/firewall/egress.rs) | Account egress trials and cgroup binding |
| [`crates/tungral-net/src/firewall.rs`](../crates/tungral-net/src/firewall.rs) | Firewall load, persistence and portal exception |
| [`crates/tungral-net/src/firewall/remote.rs`](../crates/tungral-net/src/firewall/remote.rs) | Detection of a login from the network |
| [`crates/tungral-net/src/firewall/trial.rs`](../crates/tungral-net/src/firewall/trial.rs) | Time-limited load with automatic restore |
| [`crates/tungral-net/src/cached.rs`](../crates/tungral-net/src/cached.rs) | Kept answers of system services |
| [`crates/tungral-net/src/cellular.rs`](../crates/tungral-net/src/cellular.rs) | Modem observation checks |
| [`crates/tungral-net/src/lib.rs`](../crates/tungral-net/src/lib.rs) | Local status and radio operations |
| [`crates/tungral-net/src/lsm.rs`](../crates/tungral-net/src/lsm.rs) | Judged state of the BPF LSM |
| [`crates/tungral-net/src/monitor.rs`](../crates/tungral-net/src/monitor.rs) | Wireless monitor evidence and state |
| [`crates/tungral-net/src/radios.rs`](../crates/tungral-net/src/radios.rs) | Radio switches and service state |
| [`crates/tungral-net/src/offline.rs`](../crates/tungral-net/src/offline.rs) | Offline accounts: firewall set, bus policy and socket access |
| [`crates/tungral-net/src/wids.rs`](../crates/tungral-net/src/wids.rs) | Wireless baseline parser and passive detector |
| [`crates/tungral-net/src/wifi.rs`](../crates/tungral-net/src/wifi.rs) | NetworkManager radio, profile settings and their undo |
| [`crates/tungral-net/tests/corpus.rs`](../crates/tungral-net/tests/corpus.rs) | Replay of the frame and modem seeds |
| [`crates/tungral-sandbox/Cargo.toml`](../crates/tungral-sandbox/Cargo.toml) | Workspace or package manifest |
| [`crates/tungral-sandbox/src/lib.rs`](../crates/tungral-sandbox/src/lib.rs) | Native and gVisor isolation |
| [`crates/tungral-sandbox/src/main.rs`](../crates/tungral-sandbox/src/main.rs) | Sandbox helper entry point |
| [`crates/tungral-sandbox/src/bundle.rs`](../crates/tungral-sandbox/src/bundle.rs) | Sandbox runtime directory and leftovers |
| [`crates/tungral-sandbox/src/check.rs`](../crates/tungral-sandbox/src/check.rs) | gVisor launch check and failure causes |
| [`crates/tungral-sandbox/src/outcome.rs`](../crates/tungral-sandbox/src/outcome.rs) | Whether the program ran or the sandbox failed |
| [`crates/tungral-sandbox/src/project.rs`](../crates/tungral-sandbox/src/project.rs) | Project directory checks |
| [`crates/tungral-sandbox/src/relay.rs`](../crates/tungral-sandbox/src/relay.rs) | Terminal relay and launcher signals |
| [`crates/tungral-sandbox/src/runsc.rs`](../crates/tungral-sandbox/src/runsc.rs) | runsc lookup and minimum release |
| [`crates/tungral-sandbox/src/supervise.rs`](../crates/tungral-sandbox/src/supervise.rs) | Main process of the sandbox unit |
| [`crates/tungral-sandbox/tests/corpus.rs`](../crates/tungral-sandbox/tests/corpus.rs) | Replay of the profile seeds |
| [`crates/tungrald/Cargo.toml`](../crates/tungrald/Cargo.toml) | Workspace or package manifest |
| [`crates/tungrald/src/main.rs`](../crates/tungrald/src/main.rs) | D-Bus snapshot monitor |

## docs

Operations, limitations and verification procedures.

| File | Purpose |
| --- | --- |
| [`docs/architecture.md`](../docs/architecture.md) | Data flow and D-Bus contract |
| [`docs/commands.md`](../docs/commands.md) | Effects and limits of each command |
| [`docs/comparison.md`](../docs/comparison.md) | Scope of platform comparisons |
| [`docs/files.md`](../docs/files.md) | Repository map |
| [`docs/hardening-guide.md`](../docs/hardening-guide.md) | Installation, refusal conditions and recovery |
| [`docs/images/banner-still.webp`](../docs/images/banner-still.webp) | Static terminal example for readers who prefer reduced motion |
| [`docs/images/banner.webp`](../docs/images/banner.webp) | Animated wordmark and command descriptions |
| [`docs/opsec-score.md`](../docs/opsec-score.md) | Kernel and boot score calculation |
| [`docs/release.md`](../docs/release.md) | Release checklist |
| [`docs/threat-model.md`](../docs/threat-model.md) | Controls and residual risks |

## ebpf

The BPF LSM service defaults to enforcement with an explicit monitoring override.

| File | Purpose |
| --- | --- |
| [`ebpf/Makefile`](../ebpf/Makefile) | BPF and loader build |
| [`ebpf/monitor.c`](../ebpf/monitor.c) | Kernel checks, LSM attachment, self-test, pinning, detach and counter publication |
| [`ebpf/policy.h`](../ebpf/policy.h) | Shared policy modes and counter indices |
| [`ebpf/tungral_lsm.bpf.c`](../ebpf/tungral_lsm.bpf.c) | Six hooks and two enforced restrictions |

## profiles

Policies embedded at compile time.

| File | Purpose |
| --- | --- |
| [`profiles/amnesia.toml`](../profiles/amnesia.toml) | Offline workload profile for volatile sessions |
| [`profiles/balanced.toml`](../profiles/balanced.toml) | Default native sandbox |
| [`profiles/developer.toml`](../profiles/developer.toml) | Larger gVisor sandbox |
| [`profiles/tinfoil-max.toml`](../profiles/tinfoil-max.toml) | Smaller gVisor sandbox and stricter alert thresholds |

## scripts

Local build, deployment and maintenance utilities.

| File | Purpose |
| --- | --- |
| [`scripts/audit.sh`](../scripts/audit.sh) | JSON and Markdown audit wrapper |
| [`scripts/backtrack.py`](../scripts/backtrack.py) | Single-rule change and undo |
| [`scripts/build-uki.sh`](../scripts/build-uki.sh) | Signed UKI builder |
| [`scripts/build-verity.sh`](../scripts/build-verity.sh) | Root hash and verity tree |
| [`scripts/install.sh`](../scripts/install.sh) | Staged or local installation |
| [`scripts/profile-set.sh`](../scripts/profile-set.sh) | AppArmor profile changes, the loaded policy saved before them and their way back |
| [`scripts/integrity.sh`](../scripts/integrity.sh) | Signed inventory verification |
| [`scripts/ram-wipe.sh`](../scripts/ram-wipe.sh) | Bounded shutdown scrub and its outcome record |
| [`scripts/recovery-login.sh`](../scripts/recovery-login.sh) | Local recovery authentication |
| [`scripts/recovery-session.sh`](../scripts/recovery-session.sh) | Authenticated recovery prompt |
| [`scripts/record.sh`](../scripts/record.sh) | Administrative records of the installer, uninstaller and profile scripts |
| [`scripts/release.sh`](../scripts/release.sh) | Release archive, inventories and signatures |
| [`scripts/verify-release.sh`](../scripts/verify-release.sh) | Signature, file list and version of a release directory |
| [`scripts/sbom.py`](../scripts/sbom.py) | Locked graph to CycloneDX conversion |
| [`scripts/sbom.sh`](../scripts/sbom.sh) | Workspace inventory from the locked graph |
| [`scripts/uninstall.sh`](../scripts/uninstall.sh) | Removal of an installation |
| [`scripts/tungral-amnesia-generator.sh`](../scripts/tungral-amnesia-generator.sh) | Volatile mount units at boot and on reload |
| [`scripts/tungral-isolated.sh`](../scripts/tungral-isolated.sh) | Managed offline launcher |
| [`scripts/tungral-wrap.sh`](../scripts/tungral-wrap.sh) | Browser and agent wrappers |
| [`scripts/update.py`](../scripts/update.py) | Offline package updates and signed boot trials |
| [`scripts/user-runtime.sh`](../scripts/user-runtime.sh) | Per-user runtime directory without swap |
| [`scripts/wids.sh`](../scripts/wids.sh) | Passive capture and decoding pipeline |

## systemd

System services, timers and a user slice for the panel and optional Grid workload.

| File | Purpose |
| --- | --- |
| [`systemd/tungral-attest-resume.service`](../systemd/tungral-attest-resume.service) | New TPM quote after a resume |
| [`systemd/tungral-attest.service`](../systemd/tungral-attest.service) | Hardware verification and cached result |
| [`systemd/tungral-attest.timer`](../systemd/tungral-attest.timer) | Hourly quote schedule |
| [`systemd/tungral-firewall.service`](../systemd/tungral-firewall.service) | Opt-in load of the saved firewall policy |
| [`systemd/tungral-integrity.service`](../systemd/tungral-integrity.service) | File verification |
| [`systemd/tungral-integrity.timer`](../systemd/tungral-integrity.timer) | File verification schedule |
| [`systemd/tungral-lsm.service`](../systemd/tungral-lsm.service) | BPF LSM mode and loader |
| [`systemd/tungral-memory-wipe.service`](../systemd/tungral-memory-wipe.service) | Arm a shutdown scrub |
| [`systemd/tungral-scrub-record.service`](../systemd/tungral-scrub-record.service) | Keep the previous boot's scrub record |
| [`systemd/tungral-panic.service`](../systemd/tungral-panic.service) | System session lock only |
| [`systemd/tungral-volatile-home.service`](../systemd/tungral-volatile-home.service) | Stop a boot without the requested volatile home |
| [`systemd/tungral-recovery.service`](../systemd/tungral-recovery.service) | Recovery console |
| [`systemd/tungral-recovery.target`](../systemd/tungral-recovery.target) | Signed recovery boot target |
| [`systemd/tungral-wids@.service`](../systemd/tungral-wids@.service) | Passive monitor for one interface |
| [`systemd/tungrald.service`](../systemd/tungrald.service) | Read-only D-Bus service |
| [`systemd/user/tungral-grid-decoy.service`](../systemd/user/tungral-grid-decoy.service) | Optional resource-limited user workload |
| [`systemd/user/tungral-panel.service`](../systemd/user/tungral-panel.service) | Optional hardened panel |
| [`systemd/user/tungral.slice`](../systemd/user/tungral.slice) | Resource accounting for session services |

## tests

Fuzz targets and local integration checks.

| File | Purpose |
| --- | --- |
| [`tests/fuzz/Cargo.lock`](../tests/fuzz/Cargo.lock) | Locked versions and checksums |
| [`tests/fuzz/Cargo.toml`](../tests/fuzz/Cargo.toml) | Workspace or package manifest |
| [`tests/fuzz/fuzz_targets/observations.rs`](../tests/fuzz/fuzz_targets/observations.rs) | Frame and modem parser fuzzing |
| [`tests/fuzz/fuzz_targets/policy.rs`](../tests/fuzz/fuzz_targets/policy.rs) | Profile and seccomp fuzzing |
| [`tests/fuzz/fuzz_targets/attachments.rs`](../tests/fuzz/fuzz_targets/attachments.rs) | AppArmor attachment parser fuzz target |
| [`tests/fuzz/fuzz_targets/visible.rs`](../tests/fuzz/fuzz_targets/visible.rs) | Terminal escaping fuzz target |
| [`tests/fuzz/checks/attachments.rs`](../tests/fuzz/checks/attachments.rs) | AppArmor attachment properties |
| [`tests/fuzz/checks/observations.rs`](../tests/fuzz/checks/observations.rs) | Frame and modem parser properties |
| [`tests/fuzz/checks/policy.rs`](../tests/fuzz/checks/policy.rs) | Profile and seccomp properties |
| [`tests/fuzz/checks/visible.rs`](../tests/fuzz/checks/visible.rs) | Terminal escaping properties |
| [`tests/fuzz/checks`](../tests/fuzz/checks) | Properties that the fuzz targets and the seed tests share |
| [`tests/fuzz/seeds`](../tests/fuzz/seeds) | Synthetic inputs for each fuzz target |
| [`tests/hardware/README.md`](../tests/hardware/README.md) | Physical validation checklist |
| [`tests/integration/amnesia.py`](../tests/integration/amnesia.py) | Storage generator output, write failures and reloads |
| [`tests/integration/backtrack.py`](../tests/integration/backtrack.py) | Mock firewall rollback test |
| [`tests/integration/boot.sh`](../tests/integration/boot.sh) | Signed image and verity checks |
| [`tests/integration/boot-console.py`](../tests/integration/boot-console.py) | Serial console and monitor driver for the boot guests |
| [`tests/integration/boot-guest.sh`](../tests/integration/boot-guest.sh) | Checks inside the boot guests |
| [`tests/integration/boot-qemu.sh`](../tests/integration/boot-qemu.sh) | Secure Boot, verity, emulated TPM and recovery boots in QEMU |
| [`tests/integration/cli.py`](../tests/integration/cli.py) | Read-only CLI and banner tests |
| [`tests/integration/dbus.sh`](../tests/integration/dbus.sh) | Private bus test |
| [`tests/integration/dbus-restart.sh`](../tests/integration/dbus-restart.sh) | Reconnection after a private bus restart |
| [`tests/integration/desktop.sh`](../tests/integration/desktop.sh) | Guest checks of the confined desktop services and programs |
| [`tests/integration/firewall.sh`](../tests/integration/firewall.sh) | Private network namespace test |
| [`tests/integration/firewall-net.sh`](../tests/integration/firewall-net.sh) | Firewall checks across private namespaces |
| [`tests/integration/firewall-peer.py`](../tests/integration/firewall-peer.py) | Server and probes for the firewall checks |
| [`tests/integration/grid.py`](../tests/integration/grid.py) | Terminal entry, signals, agent cache and terminal output |
| [`tests/integration/guest-probe.c`](../tests/integration/guest-probe.c) | Guest kernel and TPM visibility probe |
| [`tests/integration/guest-agent.py`](../tests/integration/guest-agent.py) | Command channel inside a guest |
| [`tests/integration/guest-image.sh`](../tests/integration/guest-image.sh) | Guest trees and disks from pinned Debian packages |
| [`tests/integration/guest-lib.sh`](../tests/integration/guest-lib.sh) | Shell functions of the guest image builder |
| [`tests/integration/guest-packages`](../tests/integration/guest-packages) | Package lists and lock files with SHA-256 values |
| [`tests/integration/guest-run.py`](../tests/integration/guest-run.py) | Runner of the guest cases |
| [`tests/integration/guest-test.sh`](../tests/integration/guest-test.sh) | Build, disks and guest cases in one command |
| [`tests/integration/guest.sh`](../tests/integration/guest.sh) | Disposable guest checks |
| [`tests/integration/isolation.c`](../tests/integration/isolation.c) | Landlock and seccomp probe |
| [`tests/integration/lsm.c`](../tests/integration/lsm.c) | Guest checks for BPF and ptrace decisions |
| [`tests/integration/packaging.py`](../tests/integration/packaging.py) | Staged install, AppArmor, LSM unit and recovery checks |
| [`tests/integration/panel.py`](../tests/integration/panel.py) | Headless GTK4 checks |
| [`tests/integration/release.py`](../tests/integration/release.py) | Release contents, inventory, signature and refusal checks |
| [`tests/integration/reproducible.sh`](../tests/integration/reproducible.sh) | Comparison of two release builds |
| [`tests/integration/sandbox.py`](../tests/integration/sandbox.py) | Sandbox paths, terminal, signal and gVisor checks in a user session |
| [`tests/integration/swtpm.sh`](../tests/integration/swtpm.sh) | Disposable simulated TPM and negative tests |
| [`tests/integration/update-guest.py`](../tests/integration/update-guest.py) | Trial failure tests and optional LVM extent reuse check |
| [`tests/integration/wids.py`](../tests/integration/wids.py) | Synthetic frames and reader timing for the wireless monitor |

## ui

Desktop panel, launcher and theme.

| File | Purpose |
| --- | --- |
| [`ui/assets/obsidian.css`](../ui/assets/obsidian.css) | Panel theme |
| [`ui/tungral-panel.py`](../ui/tungral-panel.py) | GTK4 interface |
| [`ui/tungral.desktop`](../ui/tungral.desktop) | Desktop launcher |
