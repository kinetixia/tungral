```text
████████╗██╗   ██╗███╗   ██╗ ██████╗ ██████╗  █████╗ ██╗
╚══██╔══╝██║   ██║████╗  ██║██╔════╝ ██╔══██╗██╔══██╗██║
   ██║   ██║   ██║██╔██╗ ██║██║  ███╗██████╔╝███████║██║
   ██║   ██║   ██║██║╚██╗██║██║   ██║██╔══██╗██╔══██║██║
   ██║   ╚██████╔╝██║ ╚████║╚██████╔╝██║  ██║██║  ██║███████╗
   ╚═╝    ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
```

**Functional Paranoia Engine — Linux x86_64**

[![License MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-16836b)](LICENSE)
[![Build verified locally](https://img.shields.io/badge/build-verified%20locally-267149)](CONTRIBUTING.md)

Tungral audits a Linux workstation, runs individual programs in isolation and helps administrators deploy selected controls. Start with a read-only audit. Test boot, USB and network changes on a separate installation with a local console and recovery media.

## First run

Build as an ordinary user with Rust 1.88 or later, Cargo and a C linker. On Debian 13, install `build-essential`.

```sh
cargo build --locked --release --workspace
target/release/tungral banner
target/release/tungral status
target/release/tungral audit
target/release/tungral apply --profile balanced
```

The JSON audit lists each expected value, observation and result. A missing measurement appears as `null`. With `--strict` the command fails if any scored control lacks confirmation. The [score](docs/opsec-score.md) covers kernel and boot settings. Check the TPM, network and monitoring fields separately.

## Choose a profile

| Profile | Isolation | RAM / tasks | Bluetooth idle | WIDS threshold in 10 s |
| --- | --- | ---: | ---: | ---: |
| `balanced` (default) | Bubblewrap, Landlock ABI 6, seccomp | 2048 MiB / 128 | 60 s | 10 |
| `developer` | gVisor | 4096 MiB / 256 | 60 s | 10 |
| `tinfoil-max` | gVisor | 1024 MiB / 64 | 20 s | 4 |

```sh
target/release/tungral sandbox run --profile balanced -- /usr/bin/echo ready
target/release/tungral sandbox run --project ./docs -- /usr/bin/ls /work
target/release/tungral grid setup
```

Both backends isolate applications from external networks. The native backend supports a small set of system calls for a single process. gVisor requires `runsc` and a working cgroup setup. Launch fails if the requested backend cannot enforce isolation.

## What changes the host

- `apply --profile NAME` previews the selection. Adding `--commit` saves the default for new launches and monitor thresholds. Add `--sysctl` to include reversible, system-wide runtime settings. The two reboot-only restrictions require a separate flag. `--prepare-uki` builds a local signed image. Boot entries stay unchanged.
- **Wi-Fi scope is one saved NetworkManager profile.** `tungral wifi --uuid UUID --commit` requests SAE and required PMF, then checks the saved settings. Other profiles and the current association remain outside that check. Reconnect and verify negotiated security. WPA3 is not enforced globally.
- `sudo tungral firewall` validates the nftables policy. `--commit` loads it and can interrupt remote access. WIDS is an optional passive service that requires a configured monitor interface.
- All eight AppArmor templates use default-deny policies. The installer stages them for review. Test each service before loading its profile on a workstation.
- The optional BPF LSM service starts in `monitor` mode. In [enforce mode](docs/hardening-guide.md#bpf-lsm-policy) it rejects `BPF_PROG_LOAD` and ptrace attach-mode checks for callers with a nonzero real UID. File opens, socket creation, mounts and kernel file reads remain counters only.
- `tungral panic` and `tungral panic --wipe` request a logind lock and ask this user's active Grid prompts to clear their locked passphrase buffers. `--lock-only` skips Grid. Use `--wipe` to wait for acknowledgments. The JSON report lists requested, confirmed and unconfirmed process IDs. Other applications, disk keys and physical RAM are outside its scope.
- `tungral grid decoy on|off|status` controls an experimental, visible synthetic workload. It is off by default, independent of user input and limited to 15 minutes. It provides no guarantee against timing analysis.
- `sudo tungral recovery --reason "restore local defaults"` restores `balanced` and attempts to undo the last runtime deployment. `bypass --reason` resets only the profile. Both log the reason and preserve login, lockdown and TPM checks.

Read the [hardening and recovery guide](docs/hardening-guide.md) before installation. It covers prerequisites, failure states, signed boot, hardware attestation and separate `swtpm` tests.

## Documentation

- [Repository map](docs/files.md) and [architecture and D-Bus](docs/architecture.md)
- [Threat model](docs/threat-model.md) and [private security reports](SECURITY.md)
- [Score calculation](docs/opsec-score.md) and [system comparison](docs/comparison.md)
- [Local checks](CONTRIBUTING.md) and [release procedure](docs/release.md)
- [Change history](CHANGELOG.md) and [Mozilla Public License 2.0](LICENSE)

## Session protection and recovery boot

The optional panel and workload services share `tungral.slice`. A managed launcher can call `tungral-isolated /usr/bin/program` to require the offline `tinfoil-max` backend. Directly launched desktop programs remain outside this policy. See [session controls](docs/hardening-guide.md#session-controls) before activation.

Hardware status requires a current hardware device and a successful hardware verification. An explicit `attest --swtpm SOCKET --trust DIR` writes a separate `simulated` report beside the socket. It cannot grant hardware status. Prepare a [second signed boot image](docs/hardening-guide.md#refusals-and-recovery) for password-authenticated local recovery.

## License

Copyright © 2026 kinetixia. Tungral is distributed under the [Mozilla Public License 2.0](LICENSE), a weak copyleft license that applies at the file level. When distributing modified covered files, make their source available under the MPL. Separate files in a larger work may use other licenses.

The in-kernel BPF LSM source retains its alternative GPL-2.0-only grant for Linux kernel loading. See the [trademark policy](TRADEMARK.md) for use of the name, logo and banner.
