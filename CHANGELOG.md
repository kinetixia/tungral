# Changelog

## v0.2.0 — OPSEC ∞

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
