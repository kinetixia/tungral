# Changelog

## Unreleased

- Report volatile storage as `off`, `pending_reboot`, `active`, `degraded` or `recovery` after checking mount flags, size limits, owners, persistent submounts and the shutdown unit. `amnesia status` exits nonzero when requested storage is degraded.
- Keep `/tmp`, `/var/tmp` and `/run/user` volatile when the account saved for a temporary home no longer matches `/etc/passwd`. Report the persistent home through a failed unit and a console message.
- Apply a saved storage request at the next boot only. A daemon reload no longer mounts volatile storage over a running session or discards the shutdown order after `amnesia off`.
- Override fstab entries and mount units for volatile paths while the storage policy is active.
- Unmount volatile storage before the shutdown scrub starts.
- Mount per-user runtime directories with `noswap` while the storage policy is active.
- Preserve a locally edited `/etc/tungral/amnesia.conf` when running `amnesia off`. Check kernel support for tmpfs `noswap` before saving a request.
- Install the boot generator in `/etc/systemd/system-generators`, which is available when `/usr/local` is a separate file system.
- Refuse to load the BPF LSM policy when `bpf` is missing from the active LSM list, test the hooks before reporting readiness and restart the loader after a failure. `doctor` and TG-LSM-01 no longer accept a status report alone as proof of enforcement.
- Judge AppArmor confinement by the running processes. Add `tungral apparmor conflicts`, which lists profiles that attach to the same program.
- Install three AppArmor profiles by default. `--system-profiles` adds the five profiles for system programs, `--no-system-profiles` removes them, and the installer skips a profile that conflicts with an existing attachment.
- Correct the NetworkManager, Xorg, bluetoothd, PipeWire and Weston profiles for Debian 13 and add local include files.
- Run attestation as the static `tungral-attest` account, so the monitor and `tungral status` can read its result.
- Add the `cpu-vulnerabilities` check. Mitigation parameters overridden later on the kernel command line no longer pass.
- Require user mode and a Platform Key without a published test subject in the `secure-boot` check.
- Report persistent swap and a missing `init_on_free=1` as degraded volatile storage. Show a temporary home directory in the panel.
- Set the core dump limit for PAM sessions of users and root in `session-harden`. The user manager setting alone did not survive a login on Debian 13.
- Clear the gpg-agent passphrase cache before and after `grid decrypt` and during `panic`.
- Use the alternate screen in Grid, restore the terminal after a terminating signal, ignore key sequences and report invalid entries.
- Escape control and bidirectional formatting characters when decrypted text is written to a terminal.
- Lock the sessions of an ordinary user from `panic` without authorization and report whether the lock was confirmed.
- Continue `panic --full-wipe` past failed steps and shutdown inhibitors, and add `--power-off`. The report fields `before_reboot` and `reboot_requested` are now `before_shutdown` and `shutdown_requested`.

## v0.2.0

- Default to BPF LSM enforcement. Install and load eight AppArmor profiles with a three-profile installation option.
- Add audited user manager policy, rollback, volatile mounts, optional temporary home and a reboot path with a bounded shutdown scrub.
- Add explicit gVisor selection, resource checks, runtime diagnostics and offline application wrappers.
- Add doctor, selected CIS and STIG audit topics in JSON and Markdown, and guest and parser regression tests.
- Produce a CycloneDX inventory, revision, source archive and checksums with optional GPG and cosign signatures.

## Earlier changes

- License changed from MIT to MPL-2.0 starting from this commit.
- Added per-process panic reports, hardware-only TPM status and a separate simulator result file.
- Added a password-protected recovery image option, session service restrictions and audited recovery outcomes.

- Added Linux boot and kernel audits, three embedded profiles, the CLI, GTK4 panel and read-only D-Bus monitor.
- Added per-process isolation, network policies, passive radio checks and BPF LSM activity counters.
- Added signed UKI and dm-verity tooling, local TPM quote verification and integration tests.
- Locked Grid passphrase memory, excluded it from core dumps and added acknowledged clearing to `panic`. The previous behavior is available with `--lock-only`.
- Added an optional, resource-limited synthetic workload with status and energy reporting.
- Added audited profile recovery, reversible sysctl deployment and separate confirmation for reboot-only settings.
- Distinguished hardware measurements from explicit simulator tests, exposed WIDS freshness and added NetworkManager profile readback.
- Published English documentation, interface text and a terminal banner.
