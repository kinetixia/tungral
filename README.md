<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="docs/images/banner-still.webp">
    <img src="docs/images/banner.webp" width="100%" alt="Tungral, Functional Paranoia Engine for Linux x86_64. A terminal prints the wordmark and the descriptions of the audit, firewall, sandbox and attest commands">
  </picture>
</p>

<h3 align="center">Hardening toolkit for Debian 13 workstations</h3>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-16836b?style=flat-square&labelColor=0b1416" alt="License: MPL-2.0"></a>
  <img src="https://img.shields.io/badge/Debian-13-16836b?style=flat-square&labelColor=0b1416" alt="Debian 13">
  <img src="https://img.shields.io/badge/Linux-6.12%2B-16836b?style=flat-square&labelColor=0b1416" alt="Linux 6.12 or later">
  <img src="https://img.shields.io/badge/Rust-1.88%2B-16836b?style=flat-square&labelColor=0b1416" alt="Rust 1.88 or later">
</p>

<p align="center">
  <a href="#first-run"><strong>First run</strong></a> &nbsp;&nbsp;
  <a href="#installation">Installation</a> &nbsp;&nbsp;
  <a href="#profiles">Profiles</a> &nbsp;&nbsp;
  <a href="#commands">Commands</a> &nbsp;&nbsp;
  <a href="#status-and-limits">Limits</a> &nbsp;&nbsp;
  <a href="#documentation">Documentation</a>
</p>

Tungral checks boot integrity, reports which security controls are active and runs selected applications in offline sandboxes. Commands that change policy show a preview first, apart from a few listed below.

## What it covers

| Layer | Protection |
| --- | --- |
| **Boot** | TPM 2.0 quote checked against a signed baseline, signed boot images with a verity root |
| **Kernel** | BPF LSM policy that denies BPF program loads and ptrace attach to ordinary users |
| **Applications** | Offline sandboxes with gVisor, or Bubblewrap, Landlock and seccomp |
| **Services** | AppArmor profiles for eight programs, hardened user sessions |
| **Network** | nftables policy that drops by default, Wi-Fi management frame protection, passive Wi-Fi monitoring |
| **Memory** | Optional home directory in RAM, locked passphrase buffers, memory scrub at shutdown |
| **Evidence** | JSON audit with the expected value, the observation and the result of each check |

## First run

These commands read the system and change nothing outside the build directory. Build as an ordinary user with Rust 1.88 or later. On Debian 13, also install `build-essential`.

```sh
cargo build --locked --release --workspace
target/release/tungral status
target/release/tungral audit
target/release/tungral doctor
```

Try a sandbox without installing anything:

```sh
target/release/tungral sandbox check --profile developer
target/release/tungral sandbox run --profile balanced -- /usr/bin/echo ready
```

A missing measurement appears as `null` in the audit. With `--strict` the command fails if any scored control lacks confirmation.

## Installation

> [!WARNING]
> Installation changes the security policy of the running system. It enables the BPF LSM in enforce mode and loads AppArmor profiles that can interrupt networking, graphics, audio and Bluetooth. Use a disposable system with an independent recovery console first.

Inspect the files in a staging directory, then install:

```sh
make -C ebpf
stage=$(mktemp -d)
DESTDIR="$stage" scripts/install.sh
find "$stage" -type f
sudo scripts/install.sh --no-system-profiles
```

`--no-system-profiles` leaves out the profiles for NetworkManager, Xorg, bluetoothd, PipeWire and Weston. To remove an installation, run `/usr/local/libexec/tungral/uninstall.sh` as root.

[Build and install](docs/hardening-guide.md#build-and-install) &nbsp;·&nbsp; [Undo a profile change](docs/hardening-guide.md#profile-changes-and-the-way-back) &nbsp;·&nbsp; [Removal](docs/hardening-guide.md#removal) &nbsp;·&nbsp; [Recovery](docs/hardening-guide.md#refusals-and-recovery)

## Profiles

| Profile | Isolation | RAM / tasks | Bluetooth idle | WIDS threshold in 10 s |
| --- | --- | ---: | ---: | ---: |
| `balanced` (default) | Bubblewrap, Landlock ABI 6, seccomp | 2048 MiB / 128 | 60 s | 10 |
| `developer` | gVisor | 4096 MiB / 256 | 60 s | 10 |
| `tinfoil-max` | gVisor | 1024 MiB / 64 | 20 s | 4 |
| `amnesia` | gVisor | 1024 MiB / 64 | 20 s | 4 |

Every profile cuts applications off from external networks. gVisor needs `runsc` and working cgroup limits. If it cannot start, the launch fails. Tungral does not fall back to weaker isolation.

## Commands

**Read only**

| Command | Result |
| --- | --- |
| `status` | Local controls and latest measurements |
| `audit` | Scored checks as JSON |
| `doctor` | Boot, TPM, LSM and session evidence |
| `platform-check` | Debian release and kernel support |
| `sandbox check` | Whether gVisor starts, and why not |

**Preview first, apply with `--commit`**

| Command | Effect |
| --- | --- |
| `apply` | Default profile, optional sysctl values |
| `firewall` | Default-drop nftables policy |
| `wifi` | Protected management frames on one saved network |
| `session-harden` | Limits for new logins, core dumps off |
| `session-armor` | AppArmor labels for new sessions |
| `mount-policy` | No execution in temporary directories |
| `exec-policy` | Blocks the executions the LSM detects |
| `root-guard` | Limits BPF loads and ptrace for root |
| `wrappers` | Offline menu entries |
| `autostart` | Baseline of login entry points |
| `update` | Experimental signed boot trial |

**Act at once**

| Command | Effect |
| --- | --- |
| `panic` | Locks the session, clears passphrases |
| `panic --full-wipe` | **Powers the machine off**, unsaved work is lost |
| `grid decrypt` | Decrypts a GPG file, then clears cached passphrases |
| `amnesia on` | Volatile storage from the next boot |
| `apparmor activate` | Restarts unconfined services |
| `recovery` | Restores `balanced`, undoes runtime settings |

Run `tungral help` for the full list. Keep a second administrative console open before changing session, firewall or root restrictions.

[Command notes](docs/commands.md) &nbsp;·&nbsp; [Hardening and recovery guide](docs/hardening-guide.md)

## Status and limits

Tungral 0.2.0 has no stable release yet.

- **Tested:** Debian 13 guests in QEMU, with an emulated TPM, emulated Secure Boot and simulated radios.
- **Not tested:** physical hardware, complete GNOME and KDE sessions, and a full signed update from `tungral update`.
- **Trusted:** the kernel, firmware and administrators. A compromised root account can remove the protections.
- **Outside the scope:** applications started without the sandbox, anonymity, and certification of CIS or STIG compliance.

[Threat model](docs/threat-model.md) &nbsp;·&nbsp; [Comparison with Qubes OS and Tails](docs/comparison.md) &nbsp;·&nbsp; [Physical test checklist](tests/hardware/README.md)

## Documentation

| Topic | Documents |
| --- | --- |
| **Use** | [Hardening guide](docs/hardening-guide.md) · [Command notes](docs/commands.md) · [Changelog](CHANGELOG.md) |
| **Design** | [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Score calculation](docs/opsec-score.md) |
| **Development** | [Local checks](CONTRIBUTING.md) · [Release procedure](docs/release.md) · [Repository map](docs/files.md) |
| **Security** | [Private vulnerability reports](SECURITY.md) |

## License

Copyright © 2026 kinetixia. Tungral is distributed under the Mozilla Public License 2.0. The in-kernel BPF LSM source keeps its alternative GPL-2.0-only grant for loading into the Linux kernel. The trademark policy covers the name, logo and banner.

[License text](LICENSE) &nbsp;·&nbsp; [Trademark policy](TRADEMARK.md)
