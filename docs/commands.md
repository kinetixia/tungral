# Command notes

Effects, limits and conditions of the commands that change a host. Read the [hardening and recovery guide](hardening-guide.md) before installation.

## Installation

**Installation changes security policy.** Build with `make -C ebpf` as well as Cargo. A live `sudo scripts/install.sh` enables and starts the BPF LSM service in enforce mode on a supported systemd host. It installs AppArmor policies for the three Tungral programs and for NetworkManager, Xorg, bluetoothd, PipeWire and Weston, and loads them when the parser is available. The last five can interrupt networking, graphics, audio and Bluetooth. `--no-system-profiles` installs only the first three. Services that already run stay unconfined until they restart. `sudo tungral apparmor activate` restarts NetworkManager and bluetoothd and withdraws a profile under which its service does not work. The profiles are changed in one step, and `/usr/local/libexec/tungral/profile-set.sh restore` [undoes the last change](hardening-guide.md#profile-changes-and-the-way-back). Review the [rollback instructions](hardening-guide.md#apparmor-profiles) first. Use `DESTDIR` for staging. `/usr/local/libexec/tungral/uninstall.sh` [removes an installation](hardening-guide.md#removal).

`tungral platform-check` requires Debian 13 and Linux 6.12 or later. The installer checks the running host before writing files. `sudo tungral doctor --account NAME` adds evidence and next steps for each control under `protections`. Missing boot hardware degrades `tinfoil-max`. It is optional in `balanced`.

## Audit and evidence

The JSON audit lists each expected value, observation and result. A missing measurement appears as `null`. With `--strict` the command fails if any scored control lacks confirmation. The [score](opsec-score.md) covers kernel and boot settings. Check the TPM, network and monitoring fields separately.

`tungral doctor` reports boot, TPM, logind, AppArmor, LSM and isolation evidence. `tungral audit --strict --cis --stig` adds selected checks with local IDs to JSON. These checks do not certify compliance. Generate a CycloneDX inventory with `scripts/sbom.sh /tmp/tungral.cdx.json` and follow the [release procedure](release.md) to sign checksums.

Hardware status requires a current hardware device and a successful hardware verification. An explicit `attest --swtpm SOCKET --trust DIR` writes a separate `simulated` report beside the socket. It cannot grant hardware status. Prepare a [second signed boot image](hardening-guide.md#refusals-and-recovery) for password-authenticated local recovery.

## Profiles and sandboxes

`apply --profile NAME` previews the selection. Adding `--commit` saves the default for new launches and monitor thresholds. Add `--sysctl` to include reversible, system-wide runtime settings. The three reboot-only restrictions require a separate flag. `--prepare-uki` builds a local signed image. Boot entries stay unchanged.

Both backends isolate applications from external networks. The native backend supports a small set of system calls for a single process. Both `--vm auto` and `--vm gvisor` require runsc and working cgroup limits. gVisor mediates syscalls in user space. Tungral selects its KVM platform when accessible. The alternative systrap platform needs ptrace and can fail under the default LSM. `tungral sandbox check` reports whether a launch works and why not. There is no automatic downgrade to native isolation. See the [comparison with Qubes and Tails](comparison.md).

```sh
tungral sandbox run --project ./docs -- /usr/bin/ls /work
tungral sandbox runtimes
tungral sandbox check --profile developer
tungral sandbox run --profile tinfoil-max --vm auto -- /usr/bin/id
```

`tungral wrappers install` previews offline menu entries for terminal clients only. Check `tungral wrappers status` as the desktop user. The sandbox has no display bridge or host downloads.

## Network

**Wi-Fi scope is one saved NetworkManager profile.** `tungral wifi --uuid UUID --commit` requires PMF, with SAE on a personal profile and unchanged key management on an enterprise one, then checks the saved settings. `--undo` restores the previous values. Other profiles remain outside that check. `--verify` reports what the live association negotiated. WPA3 is not enforced globally.

`sudo tungral firewall` validates the nftables policy. `--commit` loads it and can interrupt remote access, which it refuses from a remote login without `--allow-remote` (`--trial MINUTES` loads it with an automatic restore), and stops networking of containers and virtual machines until their interface is opted in. `--persist` loads it again at boot. WIDS is an optional passive service that requires a configured monitor interface.

`tungral firewall --egress UID` previews an additional output filter for one desktop account. It requires a local DNS stub and an existing Tungral firewall. Activate only at a console with `--commit --trial MINUTES`.

## Kernel and services

The [BPF LSM](hardening-guide.md#bpf-lsm-policy) defaults to `enforce`. It denies `BPF_PROG_LOAD` and ptrace attach-mode checks for nonzero real UIDs. By default real UID 0 is exempt. The optional root guard limits loads and attachments. A compromised administrator can still remove the hooks. Debuggers and tracing tools may fail. File opens, socket creation, mounts and kernel file reads remain counters only. Monitoring requires an explicit override. It needs `bpf` on the active LSM list. The hooks are pinned in the kernel, so they stay active when the loader dies or its unit is stopped.

`tungral root-guard` previews a runtime restriction on privileged BPF loads and ptrace attach. Keep a recovery console. Use `--status` as root to verify the pinned flag.

`sudo tungral apparmor status` checks the eight programs by their running processes, profile modes and other profiles for the same path. `sudo tungral apparmor reload` reloads installed profiles and checks enforce mode. A process started before its profile was loaded stays unconfined until restarted.

## Sessions and startup

Preview `tungral session-harden`, then use `sudo tungral session-harden --commit`. It hardens future systemd user managers, sets the core file limit of new PAM sessions to zero and turns core dumps off for every process. `--status` reports which running processes have it. Undo with `--rollback`. The panel and workload services have additional filesystem restrictions. `tungral-wrap-browser firefox-esr --headless --version` and `tungral-wrap-agent ollama --version` use `tungral-isolated`. Applications need to work offline without a display socket. Direct starts remain outside the wrappers.

`tungral session-armor complain` previews an AppArmor trial covering every new user manager, including desktop components it starts during ordinary logins. Keep a second administrative console available before switching modes.

Preview `tungral mount-policy` for temporary directories. Use `sudo tungral autostart baseline --commit` from the account to monitor, then `sudo tungral autostart verify`.

`tungral exec-policy --status` checks the pinned execution policy as root. The default counts execution attempts. `sudo tungral exec-policy --commit` opts into blocking them and unresolved executable paths for this boot.

## Panic and volatile storage

`tungral panic` and `tungral panic --wipe` request a session lock, ask this user's active Grid prompts to clear their locked passphrase buffers and make a running gpg-agent forget its cached passphrases, those of SSH keys it holds included. An ordinary user locks their own sessions and reaches their own prompts and agent. Root locks every session and reaches the prompts and gpg-agents of all users. `--lock-only` requests the lock alone. Use `--wipe` to wait for Grid acknowledgments. The JSON report separates a lock that logind accepted (`lock_accepted`) from one that the desktop declares (`lock_confirmed`) and lists requested, confirmed and unconfirmed process IDs. Other applications, disk keys and physical RAM are outside its scope.

Use `sudo tungral amnesia on` or `sudo tungral amnesia on --home-tmpfs` before reboot. The latter hides the invoking user's home and discards new writes on shutdown. A later boot that cannot mount this volatile home stops before anyone can log in, so [prepare the way to repair it](hardening-guide.md#volatile-storage-and-shutdown) first. After the reboot run `tungral amnesia status`. It checks the live mounts, their owners and limits, the shutdown unit, active swap and `init_on_free=1`, and exits nonzero when requested storage is degraded. It also shows what the previous boot's shutdown scrub recorded. Boot with `init_on_free=1` and without disk swap, or with swap under a random key. Revert with `sudo tungral amnesia off` followed by reboot. Selecting the sandbox profile alone leaves mounts unchanged. **`tungral panic --full-wipe` powers the machine off**, or reboots it with `--reboot`. The other forms of `panic` leave it running. The lock, Grid cancellation, gpg-agent flush, TPM quote and arming of a bounded memory scrub are attempted first. A failure of any of them does not stop the shutdown, and neither does a shutdown block lock. Unsaved work is lost. It cannot erase all RAM. Read the [safety limits](hardening-guide.md#volatile-storage-and-shutdown) before use.

`tungral grid decoy on|off|status` controls an experimental, visible synthetic workload. It is off by default, independent of user input and limited to 15 minutes. It provides no guarantee against timing analysis.

## Recovery and updates

`sudo tungral recovery --reason "restore local defaults"` restores `balanced` and attempts to undo the last runtime deployment. `bypass --reason` resets only the profile. Both log the reason and preserve login, lockdown and TPM checks. `sudo tungral history` lists recorded administrative operations, and `tungral doctor` warns about one without an outcome.

`sudo tungral update` checks a provisioned offline Debian tree, signing inputs, LVM and the current systemd-boot selection. `--commit` builds a separate verity root and queues one boot. `--status` inspects the trial and `--rollback` cancels it from the original default. This is experimental. See [signed boot trials](hardening-guide.md#signed-boot-trials-on-provisioned-systems) before using it in a disposable guest.
