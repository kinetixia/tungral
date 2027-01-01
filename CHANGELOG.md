# Changelog

## Unreleased

- Remove explanatory comments from source files, scripts and configuration templates. Their rules are unchanged. `session-harden` and `module-harden` also recognize files written by earlier builds that differ only in comments. Run the commands with `--commit` again to replace them.
- Rename the `tinfoil-max` profile to `strict`. The old name is no longer accepted. The installer updates a saved selection and removes the old reference copy. Adjust scripts and local sudoers rules that name the profile.
- Report volatile storage as `off`, `pending_reboot`, `active`, `degraded` or `recovery` after checking mount flags, size limits, owners, persistent submounts and the shutdown unit. `amnesia status` exits nonzero when requested storage is degraded.
- Stop a boot before anyone can log in when the requested volatile home is missing, and print the reason and the way to repair it on the console. An account that no longer matches `/etc/passwd`, an unsafe or malformed request, a failed mount and a missing boot generator count. With `tungral.recovery=1` on the kernel command line the check is skipped.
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
- Record what the shutdown scrub did. `amnesia status` and `doctor` report under `previous_scrub` whether the last scrub was completed, skipped, failed or interrupted. A scrub that runs longer than 30 seconds is ended.
- Ask the service manager directly for the shutdown when `systemctl` cannot confirm it during `panic --full-wipe`.
- Search for Grid prompts until the deadline of a panic request and report whether any was found. A prompt acknowledges every waiting request and ends a running GPG process first.
- Send the lock request of `panic` after a single session query. The panel does not wait for other work and shows logind's acceptance and the confirmation of the desktop separately.
- Record a begin and an outcome for administrative changes made as root, including installation, removal and profile changes. `tungral history` lists them, and `doctor` reports interrupted ones until a later success or `tungral history --acknowledge ID`.
- Refuse administrative changes when their record cannot be written. Turning a radio off and taking an account offline continue with a warning.
- Keep settings that `recovery` could not restore for another attempt.
- Record each change of `backtrack.py` before making it. It no longer undoes sysctl changes of an earlier boot and no longer hangs for `uid/N`.
- Restore the AppArmor policy that was loaded before a profile change, also when it differed from the profile file.
- Bind TPM results to the device, the boot and the suspend count. A replaced device, a suspend or an expired quote is reported as `stale`, and setting the clock back does not extend a result. A TPM that returns under another device number is used.
- Request a new TPM quote after a resume. The installer enables the new unit where `tungral-attest.timer` is already enabled.
- Write baselines that the attestation service can read with `attest --baseline`. Baselines of an earlier installation may need `sudo chmod 644` in `/etc/tungral/trust`.
- Separate the running system, the inspected UKI and the dm-verity check in `doctor`, identify the booted UKI by PCR 11 and warn about failed or missing evidence. The layout of the `boot` object changed.
- Show the TPM driver and firmware description in `doctor` instead of guessing a simulator from the process list.
- Check the cgroup limits of sandbox and Grid workload units in the same way. Without a swap controller the host must have no active swap.
- End a sandbox when one of its limits is raised, and end all of it when the memory limit is reached. The launcher names the reason, and the program when a launch fails.
- Add `sandbox run --tasks N`. `tungral-wrap-browser` uses 256 instead of the 64 tasks of the `strict` profile, with which Firefox ESR and Chromium could not start their threads, and starts Chromium without Debian's start script, which cannot run in the sandbox.
- List the installed launchers, their backend and the applications that run without them in `doctor`.
- Report missing readings as `unknown` in the audit. `--strict` fails on them.
- Check `/etc`, `/etc/gshadow` and POSIX access control lists in the audit. The SSH rows cover `Match` blocks, `SSHD_OPTS` and running servers with older settings.
- Compare the loaded firewall table with the shipped policies in the audit.
- State in the audit report that no CIS or STIG item was checked, and correct the NIST identifiers for core dumps and the firewall.
- Add a QEMU test of Secure Boot, dm-verity, recovery and TPM states with firmware and TPM emulation.
- Keep the key management of enterprise profiles in `tungral wifi`, which moved every profile to SAE. Refuse open, OWE, WEP and LEAP profiles. Without `--commit` the command shows what would change.
- Restore the previous settings when a Wi-Fi profile change fails or reads back differently, and on request with `tungral wifi --undo`. `--verify` checks what the live association negotiated.
- Refuse `firewall --commit` from a login over the network unless `--allow-remote` is given. `--trial MINUTES` loads the policy and puts the earlier rules back unless a printed code is typed.
- End an `nft`, `nmcli` or `wpa_cli` call that does not answer instead of waiting for it.
- Run one wireless monitor per interface with its own evidence. A reader that stopped, an interface without frames and evidence from before a suspend are reported as such and no longer as monitoring. `wids_status` has new values, and `wids` lists each interface.
- Compare the whole set of announced key management suites with the wireless baseline. `akm` accepts a list for access points in transition mode. A network that drops RSN or offers an additional suite raises an alert.
- Report `present`, `state`, software and hardware blocks and the power state separately for each radio, and add `gps`. `radio KIND on` is refused while a hardware block holds.
- Keep `bluetooth-watch` running across a restart of BlueZ.
- Show the LSM mode and denials, stale and unknown values, incomplete checks and the origin of the report in the panel. Its style no longer changes the title bar, and the guide names `librsvg2-common`, without which the icons are missing.
- Limit the helper programs of `status`, `doctor` and the daemon in time and output. A report with failed checks keeps the other readings, names the failures under `errors` and exits with status 3. An invalid active profile no longer prevents a report.
- Accept a requested shutdown in `panic --full-wipe` when the shutdown itself ends the query for its confirmation.
- Power off by default in `panic --full-wipe`, which rebooted before. `--reboot` requests a reboot, and `--power-off` still works and names the default.
- Refuse options that the chosen action ignored, such as `panic --wipe --power-off`, `firewall --commit --minutes 5` and `wifi --commit --reconnect`.
- Accept `tungral amnesia off --set-aside` for a request that Tungral did not write. The file is renamed and kept.
- Let an administrator account that sudo allows sign in to the recovery image with its own password when root has none. The session can withdraw the volatile storage request, and the audit reason names the account.
- Report `lsm_state`, `lsm_issues` and `lsm_scope` in `tungral status` and `tungral doctor`. The daemon and the panel show a degraded or monitor state. `TG-LSM-01` follows the state and fails when the loader is not installed.
- Name a BPF LSM that is not enforced once per boot on the console, also with `quiet`. The boot goes on.
- Read the results of helper programs also when the caller ignores SIGCHLD.
- Build releases from an export of HEAD in a temporary directory, without paths of the build machine in the binaries, and record the tool versions in `BUILD-INFO`. Mark dry runs, test builds and unsigned releases with a file.
- Add `verify-release.sh`, which checks the signing key, the exact file list, the version and the revision of a release directory.
- Build the inventory from the locked Cargo graph with every dependency edge. cargo-cyclonedx is no longer used, because its output lacks development dependencies.
- Add a test that builds a release twice in different environments and compares every file.
- Add Debian 13 guest disks from pinned packages, a runner with one result per case, and seed inputs for the fuzz targets that `cargo test` replays.

- Add temporary mount restrictions and per-account startup inventories.

- Count execution attempts from temporary and startup paths and allow explicit blocking for one boot.

- Limit offline menu entries to terminal clients. Remove unchanged legacy browser and mail shortcuts on request.
- Restore temporary mount policy before uninstall and check additional login and environment files.
- Keep PipeWire confined during session trials, separate sandbox construction from the manager and diagnose missing session profiles.
- Load the LSM policy on Linux 6.15 and later, where the parent field of a kernfs node has another name.
- Report an unused temporary mount policy as `off`. `incomplete` now means that only some directories are protected.
- Permit private FUSE mounts below the user runtime directory under session labels.
- Allow the user session bus to query AppArmor permissions when the kernel mediates D-Bus messages.
- Let bubblewrap and gVisor set up their namespaces under the session file allowlist of the `strict` profile.
- Restrict privileged loader exceptions by process context and deny unresolved executable paths in block mode.
- Include new kernel dependencies in offline upgrades, stop for pending upgrades and handle stale filesystem signatures on new trial volumes.

- Trial and enforce runtime labels for new user managers and separately launched desktops.

- Add an opt-in runtime restriction for privileged BPF loads and ptrace attachment.

- Add a timed cgroup v2 egress trial and restricted system browser launches for one account.

- Keep the existing executable directory mode during installation and the manifest mode on profile rollback. Check the Debian release and kernel before installation. Report profile requirements, evidence and remediation in doctor.

- Add an experimental offline package and signed UKI trial for provisioned LVM and systemd-boot hosts. Keep the original boot default and disk unlock slots.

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
