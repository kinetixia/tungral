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
- Refuse to load the BPF LSM policy when `bpf` is missing from the active LSM list and test the hooks before reporting readiness. `doctor` and TG-LSM-01 no longer accept a status report alone as proof of enforcement.
- Pin the BPF LSM hooks in bpffs, so they stay active when the loader dies, restarts or is upgraded. Start the loader before user logins. `tungral-monitor --detach` removes the hooks and `--verify` checks them.
- Judge AppArmor confinement by the running processes. Add `tungral apparmor conflicts`, which lists profiles that attach to the same program.
- Skip an AppArmor profile that conflicts with an existing attachment. `--no-system-profiles` leaves out or removes the five profiles for system programs. The installer disables Debian's Xorg profile, which only logs, while its file is unchanged, and restores it on removal.
- Add `tungral apparmor activate`, which restarts NetworkManager and bluetoothd under their profiles and withdraws a profile that breaks its service, and `tungral apparmor helpers`, which lists the local rules that VPN plugins and pppd need.
- Correct the NetworkManager, Xorg, bluetoothd, PipeWire and Weston profiles for Debian 13 and add local include files.
- Run attestation as the static `tungral-attest` account, so the monitor and `tungral status` can read its result.
- Add the `cpu-vulnerabilities` check. Mitigation parameters overridden later on the kernel command line no longer pass.
- Require user mode and a Platform Key without a published test subject in the `secure-boot` check.
- Report persistent swap and a missing `init_on_free=1` as degraded volatile storage. Show a temporary home directory in the panel.
- Set the core dump limit for PAM sessions of users and root in `session-harden`. The user manager setting alone did not survive a login on Debian 13.
- Remove `RestrictSUIDSGID=yes` from the `session-harden` policy. It made `openat2` fail, which stopped Bubblewrap and the sandbox. Run `sudo tungral session-harden --commit` and sign in again to replace the old policy.
- Clear the gpg-agent passphrase cache before and after `grid decrypt`, also when Grid and its guard process are both killed, and during `panic`.
- Reach the Grid prompts and gpg-agents of all users from `panic` as root, and prompts that use another runtime directory. Report what could not be reached.
- Use the alternate screen in Grid, restore the terminal after a terminating signal, ignore key sequences and report invalid entries.
- Escape control and bidirectional formatting characters when decrypted text is written to a terminal.
- Lock the sessions of an ordinary user from `panic` without authorization and report whether the lock was confirmed.
- Continue `panic --full-wipe` past failed steps and shutdown inhibitors, and add `--power-off`. The report fields `before_reboot` and `reboot_requested` are now `before_shutdown` and `shutdown_requested`.
- Refuse sandbox project directories that are links, home, key or system directories, or that contain mount points, and mount the checked directory by its descriptor.
- Relay the standard streams of a sandboxed program through pipes and escape its terminal output. `--raw-terminal` hands over the descriptors.
- End the sandbox with its launcher, freeze it while the launcher is stopped and return the exit status of the program. Check the cgroup limits of native launches too, and apply the task limit to programs inside gVisor.
- Require runsc release-20261130.0 or later.
- Add `tungral kernel-args`, which previews, writes and removes the kernel command line baseline for GRUB. `doctor` names the missing groups.
- Add `tungral module-harden` for `modprobe.d` rules against rarely used kernel modules and `tungral sysctl-persist` for the saved sysctl policy. Both report files that override them.
- Add six sysctls to the baseline: `kernel.kexec_load_disabled`, `kernel.sysrq`, `dev.tty.ldisc_autoload`, `vm.unprivileged_userfaultfd`, `fs.protected_fifos` and `fs.protected_regular`. Stricter values pass. Audit scores are lower until these settings are applied.
- Drop forwarded traffic in the nftables policy. The `forward_from` set opts in interfaces of containers and virtual machines.
- Add `firewall --persist`, which loads the committed policy at boot and falls back to a policy that allows loopback only.
- Add `firewall --offline` and `--online` for single accounts, including their subordinate UIDs, open connections and the local services that would act for them.
- Add `firewall --portal`, which opens DNS, HTTP and HTTPS on one interface for a limited time to sign in to a network.
- Allow time synchronization for the time service accounts only, and multicast listener reports for IPv6. Refuse to commit while an enabled apt source uses plain HTTP, unless `--allow-blocked-sources` is given.
- Send no host name or machine identifier in DHCP requests, and use a stable generated MAC address on wired connections. Management frame protection stays optional for saved Wi-Fi networks until `tungral wifi` requires it.
- Ship the BlueZ settings as a fragment for `main.conf`, because BlueZ reads no `main.conf.d`. `radio bluetooth off` uses rfkill.
- Accept only listed kernel arguments in `build-uki.sh`, unless `--unlisted-argument` names an exception, and require an initrd that can verify the root file system. Failed early boots halt without a shell.
- Show the recovery password prompt when the audit log cannot be written.
- Collect attestation baselines with `attest --baseline`. Baselines also cover PCR 13 and 15 when their values repeat across two boots.
- Add `uninstall.sh`, which undoes system changes and removes installed files that were not edited. `--purge` also removes settings and records.
- Require a signing key in `release.sh`, unless `--unsigned` is given.
- Report newer installed kernels, unprivileged user namespaces and io_uring in `doctor`.
- Add `tungral sandbox check`, which starts a trivial program under gVisor with the limits of the profile and names the cause of a failure. `doctor` reports the result beside the runtime version and the `/dev/kvm` access.
- Tell a sandbox that failed to start from a program that ended with a nonzero status in `sandbox run`. End a runsc version probe that hangs after 10 seconds.
- Fail the BPF LSM unit when the kernel has no BTF instead of skipping it. Restart a loader that hangs through the systemd watchdog and retry a failing one at growing intervals.
- Report the state of the LSM unit, the age and mode of the last sample and the pinned hooks separately in `doctor`, `status` and the audit.
- Change the set of AppArmor profiles as one step in the installer and restore the earlier files and loaded profiles after a failure. `profile-set.sh restore` undoes the last change. Locally edited Tungral profiles are saved before they are replaced.
- Allow reverse DNS lookups of the host name, gateway ping checks and DNS names of WireGuard peers in the NetworkManager profile.
- Fix a crash of Weston with Xwayland under its AppArmor profile.
- Turn core dumps off for every process in `session-harden`. The kernel passes the memory of a crashed program to a piped handler whatever the core limit is. Run `sudo tungral session-harden --commit` to add the setting to an earlier installation.
- Add `session-harden --status`, which reports the running processes that have the session policy, and the audit rows TG-SESSION-01 and TG-CORE-01. Audit scores of `--cis` and `--stig` are lower until the policy is applied.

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
