# Hardening and recovery on Debian 13 and Kicksecure

Start with a test installation, a local console and verified rescue media. Save the current network configuration, working boot entry and USB policy. On Kicksecure compare each default with the active policy, especially user namespaces and sysctl. Preserve stricter settings. Keep disk recovery credentials separate from the machine.

## Build and install

Use Linux x86_64, Rust 1.88 or later, Cargo and a C linker. The base system needs systemd, D-Bus and Python 3. For eBPF install make, clang with BPF support, libbpf-dev and linux-libc-dev. The panel needs python3-gi and gir1.2-gtk-4.0.

```sh
cargo build --locked --release --workspace
make -C ebpf
stage=$(mktemp -d)
DESTDIR="$stage" scripts/install.sh
find "$stage" -type f
```

Inspect the staged files in `$stage/usr/local/share/tungral`. The profile and configuration copies there serve as references. The CLI reads its built-in profiles and kernel baseline from the compiled binary. After changing the source templates, rebuild and reinstall before comparing `tungral apply --profile balanced` with the template.

**Secure defaults change the running host.** Review the stage first. On a live installation the installer writes unit definitions, the D-Bus policy, the sysusers entry and active AppArmor files, and creates the `tungral` and `tungral-attest` accounts. It preserves local settings under `/etc/tungral`. Inspect [AppArmor risks](#apparmor-profiles) and [BPF LSM requirements](#bpf-lsm-policy) before proceeding. Save any existing policies. Profiles for five distribution services are added only with `sudo scripts/install.sh --system-profiles`. A staging root never reloads the host.

```sh
sudo scripts/install.sh
sudo systemd-sysusers /usr/lib/sysusers.d/tungral.conf
sudo systemctl daemon-reload
systemctl --user daemon-reload
sudo systemctl reload dbus
sudo systemctl enable --now tungrald.service
tungral status --json
tungral-panel
```

Follow the distribution's reload procedure for other bus implementations. Templates live under `/usr/local/share/tungral/configs`. Validate the optional sudoers file with `visudo -cf` before installing it with mode 0440. It permits authenticated members of `tungral-admin` to select only the three named profiles. Runtime kernel changes and recovery require separate administrative privileges.

## Isolation and profile selection

The native backend needs Bubblewrap with `--disable-userns`, active Landlock ABI 6 (normally Linux 6.12+), seccomp, cgroup v2 and a systemd user manager supporting `--expand-environment=no`. Check `systemctl --user status` and `cat /sys/kernel/security/lsm`. For gVisor install verified `runsc` and supporting files under `/usr/local/bin`. Check cgroup delegation, device policy access and the [runsc test](../CONTRIBUTING.md). Launch untrusted programs as an ordinary user.

```sh
tungral apply --profile tinfoil-max
sudo tungral apply --profile tinfoil-max --commit
tungral sandbox run -- /usr/bin/echo test
sudo tungral apply --profile balanced --commit
```

The CLI atomically saves the default name in `/etc/tungral/active`. Changing the embedded TOML requires rebuilding. You can explicitly select a different profile for a new launch. Existing applications keep their isolation settings. Optional monitors re-read thresholds.

## Session controls

Systemd slices account for resources. The optional panel and experimental workload run in `tungral.slice` with private temporary directories, home read-only, strict system protection, SUID/SGID restrictions, no new privileges and zero core limits. Their syscall filter denies `personality` without installing a second LockPersonality filter in an already restricted user manager. Selected services including the worker also prohibit writable executable memory.

```sh
systemctl --user daemon-reload
systemctl --user start tungral-panel.service
systemctl --user status tungral-panel.service
systemctl --user show tungral-panel.service -p Slice -p LimitCORE -p NoNewPrivileges
```

Run the panel in an existing graphical session with its display and D-Bus environment imported into the user manager. The unit redirects its font cache to the private runtime directory under `%t/tungral-panel` while keeping the home directory read-only. User-manager filesystem protections need support for unprivileged user namespaces. Check the journal on failure. Direct desktop launches do not inherit an optional service's mount restrictions. Do not copy these settings wholesale onto the desktop or its user manager.

Preview `tungral session-harden`. From a separate administrator console run `sudo tungral session-harden --commit`. It installs two files:

- `/etc/systemd/system/user@.service.d/60-tungral.conf` with `LimitCORE=0`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` and `LockPersonality=yes`.
- `/etc/security/limits.d/60-tungral.conf` with soft and hard core limits of zero for users and root.

On Debian 13 both are needed. `pam_limits` in the `systemd-user` PAM service runs after systemd applied `LimitCORE=0`, and `10-coredump-debian.conf` leaves the hard limit unlimited. The changes are serialized through `/var/lib/tungral/audit.jsonl`. If a write or the daemon reload fails, both paths keep their previous content. A local file at either path stops `--commit`, including a copy of the v0.2.0 `limits.d` template placed by hand. Move it away first. An installation from v0.2.0 has only the drop-in, and `--commit` adds the second file.

Start a fresh user manager after all sessions end. Check `systemctl show user@1000.service -p NoNewPrivileges -p LimitCORE` with the appropriate UID, inspect the manager's `/proc/PID/status` and `limits`, and run `ulimit -H -c` in a new login. Lingering may keep the old manager alive. These settings apply to descendants, including applications started by that manager. Setuid programs, sudo, file capabilities and some child service sandboxes may fail. A later file in `limits.d`, or an entry for a named user or group in any limits file, overrides the wildcard entries. A process with `CAP_SYS_RESOURCE` can raise a hard limit. Keep an independent privileged console. To undo, run `sudo tungral session-harden --rollback` and start a fresh manager. It removes only files that still hold what Tungral wrote. An edited file stays, is named in the error and makes the command exit nonzero, while the other one is removed. Check the system core collector, since a piped collector can still receive core data.

### AppArmor profiles

All eight profiles use default deny. The installer adds the profiles for `tungrald`, `tungral-wids` and `tungral-panel`. `--system-profiles` adds NetworkManager, Xorg, bluetoothd, PipeWire and Weston. A later run without an option replaces the system profiles that are already installed with the current text and names them. `--no-system-profiles` unloads and removes them. The live installer puts selected files in `/etc/apparmor.d/tungral.NAME` and runs `apparmor_parser -r -T` if available. A missing parser leaves installed files inactive until loaded. Loading can fail partway through. Review `sudo tungral apparmor status`, use `sudo tungral apparmor reload` to replace and verify the installed set, and restart affected services to attach new labels. A loaded label alone cannot prove process confinement. Reference copies under `/usr/local/share/tungral/configs` are inactive.

Two profiles that attach to the same path can leave the program unconfined. Before it writes anything the installer compares `/etc/apparmor.d` and the loaded profiles with the eight paths (`tungral apparmor conflicts`). Where another profile matches, the installer skips its own, removes an earlier `tungral.NAME` file for that program and names the other profile, which it leaves unchanged. Debian 13 ships `/etc/apparmor.d/Xorg` in complain mode, so the Tungral Xorg profile is skipped there. To use it instead, link the Debian file into `/etc/apparmor.d/disable/`, run `apparmor_parser -R /etc/apparmor.d/Xorg` and run the installer again. The kernel does not show where most loaded profiles attach. The command reports loaded profiles that it cannot compare because no file in `/etc/apparmor.d` declares them.

`tungral apparmor status` and the `TG-AA-01` audit row judge running processes. Each of the eight programs that is installed needs an enforcing profile for its path, the Tungral one or another, and none of its processes may be unconfined or in complain mode. The default installation therefore fails the row on a system that has one of the five services without an enforcing profile. A process keeps the confinement it started with, so restart the service after loading a profile. Process data that cannot be read gives the state `unknown`, which does not pass. Run both as root. `tungral-panel` is a script: its profile attaches by the script path, and a copy started by naming the interpreter is reported as unconfined.

Each profile includes `/etc/apparmor.d/local/LABEL`, such as `local/tungrald` or `local/tungral-NetworkManager`, for site rules that survive an upgrade.

Debian 13's kernel does not mediate D-Bus messages or connections to Unix sockets. The `dbus` rules in these profiles have no effect there. A confined daemon that runs as root can still reach systemd through the system bus or `/run/systemd/private` and start a unit that runs unconfined. The `audit deny dbus` rules for systemd apply only on a kernel with D-Bus mediation.

- `tungrald` reads the active profile, kernel measurements, radio state and runtime reports. The Debian base abstraction supplies the dynamic loader, cache and library rules. The daemon uses Unix sockets for D-Bus. Radio and interface status come from sysfs. It does not open a netlink socket.
- `tungral-wids` reads the active profile and WIDS configuration, consumes the incoming stream and writes temporary files and `status.json` in its runtime directory. The capture pipeline runs dumpcap and TShark separately. This profile covers the reader only.
- `tungral-panel` uses GTK, X11 or Wayland, the session and system buses and a limited set of inherited helpers. The panel can read local measurements for status fallback and contact the current user's Grid sockets. For the lock action it can also contact this user's gpg-agent. Radio actions still depend on device permissions and bus authorization.
- All three deny writes under `/etc/tungral`, access to administrative state, raw memory and TPM devices, debugfs and writes under `/proc/sys`. The two status readers identify hardware by device metadata without opening the TPM for commands.

Start with one profile on a disposable installation with Debian's AppArmor 4 abstractions. Check for an existing distribution policy on that executable and preserve any stronger rules. For example, from a checkout run the following checks on a test host.

```sh
profile=configs/apparmor/tungral-profiles/tungrald
apparmor_parser -Q -T "$profile"
sudo apparmor_parser -r -T "$profile"
sudo systemctl restart tungrald
sudo aa-status
sudo cat "/proc/$(systemctl show -p MainPID --value tungrald)/attr/current"
busctl call io.github.kinetixia.Tungral1 /io/github/kinetixia/Tungral1 io.github.kinetixia.Tungral1 Status
sudo journalctl -k -g 'apparmor="DENIED"'
```

For rollback from a local recovery console, use the actual installed filename. For example, run `sudo apparmor_parser -R /etc/apparmor.d/tungral.NetworkManager` and move that file outside `/etc/apparmor.d` to prevent reloading at boot. Restore the distribution profile if applicable, restart the affected service and inspect its label. Repeat only for affected profiles. `sudo scripts/install.sh --no-system-profiles` unloads and removes all five system profiles. If login fails use the [recovery procedure](#refusals-and-recovery) or trusted rescue media with administrative filesystem access.

**The profiles for NetworkManager, Xorg, bluetoothd, PipeWire and Weston are optional.** Their allowlists assume Debian 13 paths and devices. Test network renewal, DNS updates, pairing, audio, graphics, login and suspend on the target hardware with an independent recovery console available. NetworkManager may write `/proc/sys/net` but not the kernel, memory, filesystem or user settings. Connection sharing, VPN plugins and other programs that NetworkManager would start are not allowed. Additional plugins, display managers and devices may need narrow local rules.

### Managed application launches

For `tinfoil-max`, route managed menu entries, protocol handlers and autostarts through `tungral-wrap-browser firefox-esr`, `tungral-wrap-browser chromium` or `tungral-wrap-agent ollama`. These scripts select absolute executables and pass arguments through `tungral-isolated` using `--vm auto`. Use `tungral-isolated --profile balanced /usr/bin/echo test` for the explicit native option on a balanced system. Do not configure an unconfined retry.

`tungral sandbox runtimes` probes known install directories, versions and caller access to KVM. Both `tungral sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/id` and `--vm auto` require runsc. The helper validates the enclosing cgroup limits before launch. The KVM platform needs a usable device and kernel support. Without access, systrap requires a bootstrap ptrace attach, which default LSM enforcement or restrictive Yama settings can block. Use a compatible KVM host. Test systrap only in a separate diagnostic guest with an explicit monitoring override. A failure never disables policy. Firecracker detection does not start a microVM.

The existing gVisor profile has no external network, desktop socket or persistent browser state. Use compatible headless or offline programs. An interactive browser that needs a display or network may fail. Direct invocations outside managed launchers remain possible. Enforcing this requirement across all accounts requires separate administrator-controlled execution policy.

## Apply runtime kernel settings

Profile selection alone saves a name. The following two commands preview and then confirm system-wide writes to `/proc/sys`. They use the same embedded policy for every profile. Compare the preview against the local defaults first.

```sh
sudo tungral apply --profile balanced --sysctl
sudo tungral apply --profile balanced --sysctl --commit
tungral audit
```

Seven reversible controls cover kernel pointers, kernel logs, BPF JIT hardening, minimum mapping address, hard links, symbolic links and privileged core dumps. A higher minimum mapping address is preserved. Missing or unreadable controls abort planning. Each change requires the expected current value and a matching readback. A failure triggers an attempt to restore already written values.

**Reboot-only settings require explicit consent.** Adding `--sysctl-irreversible` to `--sysctl` includes `kernel.yama.ptrace_scope=3` and `kernel.unprivileged_bpf_disabled=1`. Preview before using `--commit`. These are written last and may prevent debugging for the rest of the boot. Tungral does not install persistent sysctl files during this operation.

For a single reversible rule, run `sudo /usr/local/libexec/tungral/backtrack.py kernel.kptr_restrict`. Add `--undo` to restore its previous value. Use `uid/1001` for a single UID after loading the firewall. The helper uses `/var/lib/tungral/changes.jsonl` and refuses undo after an intervening change. It rejects the reboot-only controls. Compare the live state with the log if power fails during a change.

## Refusals and recovery

| Symptom | Reason and recovery |
| --- | --- |
| A sandbox will not start | The requested runtime, namespaces, cgroup setup or mandatory Landlock protections may be unavailable. Check the original error, restore prerequisites and test a known program. No automatic fallback occurs. |
| Grid refuses input | A controlling terminal, private runtime directory and lockable memory are required. Check the login session, directory ownership, permissions and `ulimit -l`. |
| An audit or quote fails | `audit --strict` reports incomplete kernel compliance. `attest` fails without usable hardware, a trusted signature or matching measurements. Neither command gates login. Preserve evidence and investigate any unexpected mismatch before handling secrets. |
| The operating system refuses to boot | Secure Boot, initrd verity checks or a separately configured PCR-bound disk policy may reject the image. Boot a known-good signed entry or trusted recovery media. Use the authorized disk recovery credential, verify the image, hash tree and signed baseline offline, and restore an approved configuration. |
| An enforced setting remains active | Kernel lockdown, signed boot, USBGuard, firewall, installed sysctl fragments and disk policy have independent lifecycles. Restore the approved configuration through the relevant administrator tool or boot entry. A reboot may be necessary. |

After signing in normally at a trusted console, choose one of these operations.

```sh
sudo tungral recovery --reason "restore local defaults after deployment test"
sudo tungral bypass --reason "select balanced while repairing the runtime"
```

`recovery` selects `balanced` and attempts to undo the most recent nonempty sysctl deployment from this boot. It preserves values changed since deployment. Inspect any partial result and the audit log before continuing. Conflicts and reboot-only settings produce a nonzero exit. The snapshot is consumed after the recovery attempt. Older deployments require manual review.

`bypass` resets only the Tungral profile. Both operations preserve session authentication, TPM verification, encryption and kernel lockdown. Unlock through the usual login screen. Supply a single-line reason of 1–512 bytes without secrets. The reason is visible in command arguments and the administrator log. Check `/var/lib/tungral/audit.jsonl` for the initiating identity, timestamps, profile transition and outcome. Investigate any begin entry without a matching result. The log is local and writable by root.

### Password-protected recovery image

Use a second signed UKI for local recovery if hardware attestation fails or a TPM becomes unavailable. Selection is manual. A failed quote never causes an automatic switch to a different trust policy. Include the installed recovery units, CLI, scripts, Bash, util-linux `sulogin` and `passwd` in the verified root. Provision a strong root password through the distribution's approved account management procedure. A locked account or empty password cannot start this recovery path. Keep a separate authorized rescue medium for systems that prohibit password-based root login.

Use the same reviewed root parameters as the normal image and a new output path. The signing key stays on the signing workstation.

```sh
scripts/build-uki.sh --recovery "$KERNEL" "$INITRD" verity/cmdline-root "$KEY" "$CERT" recovery.efi
sbverify --cert "$CERT" recovery.efi
```

The builder embeds `tungral.recovery=1 systemd.unit=tungral-recovery.target` alongside the verity root hash and normal hardening flags. Install the verified file as a separate boot choice, for example `EFI/Linux/tungral-recovery.efi` on an ESP with systemd-boot Type #2 discovery. Verify the menu with `bootctl list` and keep the normal signed entry as the default. Test the recovery entry on a spare machine before relying on it.

1. Select the recovery entry at the local console. If disk unlock requires a TPM that is unavailable, supply the provisioned disk recovery credential at the normal initrd prompt. A trusted writable mount for `/var/lib/tungral` and writable local configuration under `/etc/tungral` must be available. A failed verity check still requires independent trusted media.
2. The service records `recovery-boot` with result `authentication-required` before starting `sulogin`. This record proves only that authentication was requested. The root password goes directly to `sulogin`. After authentication the recovery action asks for a nonsecret reason and invokes `tungral recovery`. The audit file is root-owned, mode 0600, opened for append. Check the outcome record with the same boot ID. A new boot cannot restore the preceding boot's runtime sysctl snapshot.
3. The recovery service uses `Restart=no`. Logging out ends this console attempt. Select the recovery entry again for another attempt. Reboot into the approved signed entry and recheck hardware attestation. Investigate discrepancies independently before using secrets. The procedure leaves disk encryption, lockdown, TPM baselines and Secure Boot policy intact.

## Grid and session lock

`tungral grid setup` checks two matching entries without saving them. At each prompt enter row and column from 00 to 94 and press Enter. The symbol ␣ denotes a space. Enter a minus sign to undo or an empty line to finish. Only printable ASCII characters, space to `~`, can be entered. Use `gpg` directly for a passphrase with other characters. An entry that is not a cell adds nothing and shows `Code not accepted` with the number of characters entered so far. Arrow and function keys are ignored, as is a paste that the terminal marks as bracketed. Escape, Ctrl+C and Ctrl+D cancel.

The layouts are drawn on the alternate screen of the terminal, which keeps them out of the scrollback. A terminal without one, such as the Linux console, tmux with `alternate-screen off` or GNU screen with `altscreen off`, is only cleared and may keep them in its history. On SIGHUP, SIGINT, SIGQUIT and SIGTERM Grid wipes its buffers, restores the terminal and then ends by that signal. Nothing can handle SIGKILL. It leaves the terminal unrestored until `reset` and can leave a passphrase cached.

`tungral grid decrypt file.gpg` writes plaintext to stdout. Direct it only to an intended, protected destination. A pipe or a file receives the exact bytes, so a pager or another program reading them must treat them as untrusted. A terminal receives newline and tab unchanged. Other control characters and bidirectional formatting characters appear as visible escapes such as `\x1b` or `\u{202e}`, and bytes that are not UTF-8 as `\xff`. The same text written literally in the file looks no different. A carriage return before a newline is dropped. This assumes a UTF-8 terminal.

Decryption makes this user's local gpg-agent forget its cached passphrases before GPG starts, again before the entered passphrase is handed over and after GPG exits, so that a cached key cannot hide a wrong passphrase and none is left for later use. **This also clears passphrases cached for other programs, those of SSH keys held by gpg-agent included.** If a running agent cannot be cleared before decryption, nothing is decrypted. A failure afterwards is printed on stderr with a nonzero exit. In that case run `gpgconf --kill gpg-agent`. The cleanup starts no agent. It does not reach an agent on another host or reset a smartcard. Interrupting GPG while the agent is still unlocking a key can leave that passphrase cached.

Run `tungral panic` as the user who opened Grid. It requests a session lock, sends cancellation requests to active prompts under that UID's private runtime directory and clears the cache of that user's gpg-agent, all in parallel within one five-second deadline. An ordinary user locks their own sessions, which needs no authorization and also works from a user service. Root locks every session. The default mode reports dispatch of the Grid requests without waiting for replies. `tungral panic --wipe` waits for confirmations. Each responding prompt zeroizes its buffers before acknowledging cancellation. No other user can send a valid request.

Read the JSON on stdout even on a nonzero exit. `lock_accepted` says that logind took the request. `lock_confirmed` is `true` when every graphical session concerned reported `LockedHint=yes` within two seconds, `null` without a graphical session and `false` otherwise. The hint is what the desktop declares. A screen locker that never sets it leaves `false` even when it has locked, so check each desktop by eye. `gpg_agent` is `flushed`, `not_running` or `failed`, and `null` with `--lock-only`. The `requested` array lists contacted processes. Both `--wipe` and `--full-wipe` wait for `confirmed` process IDs. A refused or vanished socket whose PID is absent from a working `/proc` appears under `stale`. Other connection failures and missing or invalid required replies appear under `unconfirmed`. Any such failure, an unsafe directory, a failed flush or a rejected lock makes `ok` false and the exit code nonzero. An unconfirmed lock alone does not. Ctrl+Alt+Shift+P uses `--wipe` in the panel. Assign the command in desktop settings for a global shortcut.

`--lock-only` and the system service request only the session lock and leave Grid prompts and gpg-agent alone. A system service cannot acknowledge an individual user's buffers. Grid cannot retrieve data already passed to GPG or clear other processes, hibernation images or hardware keys.

## Volatile storage and shutdown

Use a test installation with a verified backup. Entries for the same paths in fstab and existing mount units are overridden while the policy is active. The kernel must support tmpfs `noswap`. `amnesia on` checks this before saving. Select `sudo tungral apply --profile amnesia --commit` for the gVisor workload defaults. Separately run `sudo tungral amnesia on` and reboot to enable storage policy. On first activation use `sudo tungral amnesia on --home-tmpfs` from the intended regular local account if an empty temporary home is required. Existing data stays on disk under the mount. Keys, settings and authentication files in that home will be hidden. Do not enable this on the only recovery account.

The request applies from the next boot. A daemon reload in the meantime mounts nothing. To change a saved request, run `sudo tungral amnesia off` first. The commands refuse to replace or remove `/etc/tungral/amnesia.conf` if its content is not exactly what Tungral writes. Avoid editing it by hand.

The boot generator requests `nosuid,nodev,noswap` tmpfs mounts at `/tmp` (25% cap), `/var/tmp` (15%), `/run/user` (10%) and optionally one `/home/USER` (30%). logind mounts each `/run/user/UID` separately. A helper started before logind's own mount adds `noswap` and a 10% cap. `RuntimeDirectorySize=` in `logind.conf` has no effect in this case.

Volatile files can also reach the disk through swap, and freed pages keep their content until something overwrites them. Before relying on the storage policy:

- **Boot with `init_on_free=1`.** The shutdown scrub covers at most 512 MiB. The last `init_on_free=` value on the running command line decides. Without one, `CONFIG_INIT_ON_FREE_DEFAULT_ON=y` in `/boot/config-RELEASE` also counts.
- **Use no disk swap, or swap under a new random key.** zram without a writeback device is accepted. So is plain dm-crypt whose `/etc/crypttab` key is `/dev/urandom`, `/dev/random` or `/dev/hwrng`, for example `cswap /dev/disk/by-partuuid/UUID /dev/urandom swap,cipher=aes-xts-plain64,size=256` with `/dev/mapper/cswap` in fstab. Every other swap device or file is an issue, including LUKS swap, a passphrase or stored key file and a plain mapping that crypttab does not list.

`amnesia on` prints a warning for each of these that the running system does not meet. It saves the request in either case. The disposable guest test `guest.sh mounts` requires `init_on_free=1` on the guest command line.

Run `tungral amnesia status` before handling secrets. The `state` field has five values:

| State | Meaning |
| --- | --- |
| `off` | No request is saved and no volatile storage remains from an earlier request. |
| `pending_reboot` | A change was saved during this boot. `requested` shows whether storage will be volatile after the reboot. |
| `active` | Every volatile path passed the checks and the shutdown unit is active. |
| `degraded` | At least one check failed. `issues` lists the paths and reasons. The command exits nonzero. |
| `recovery` | The recovery command line skipped the storage policy for this boot. |

The checks cover the visible mount at each path, `nosuid`, `nodev`, `noswap`, the size limit, owner and mode, writable persistent submounts, per-user runtime directories, the saved account, the state of `tungral-memory-wipe.service`, active swap and `init_on_free`. A runtime directory without `noswap` counts as a failure while swap is active. `configured` and `requested` describe the saved file only. `swap` lists each active entry with its `kind` and whether it is `persistent`. `init_on_free` is `true`, `false` or `null` when it cannot be determined. `hibernation_possible` is true when `/sys/power/state` offers `disk`, lockdown does not block it and a resume device or swap other than zram exists. Audit logs, other homes, journals and a hibernation image can persist. Avoid hibernation.

While a volatile home is mounted, the panel says that the home is temporary for this boot. Files saved there disappear.

**A degraded boot continues with a persistent home.** If the saved account no longer matches `/etc/passwd` or the configuration is malformed, the generator still requests the three system mounts and leaves the home on disk. `tungral-amnesia-degraded.service` prints the reason on the console and appears in `systemctl --failed`. Correct the account or run `amnesia off`, then reboot. If a requested mount itself fails, the boot stops in emergency mode. With `/usr/local` on a separate file system the shutdown unit is not yet available when the generator runs. The mounts work, but no scrub is armed and the state is `degraded`. After upgrading from v0.2.0 with volatile storage in use, reboot before relying on the status or the shutdown order.

To undo, save needed work elsewhere, run `sudo tungral amnesia off` and reboot. Select `balanced` separately to reset isolation. The recovery command line `tungral.recovery=1` skips the generator. Profile recovery alone leaves session and storage policy intact.

**An emergency shutdown loses unsaved work, also when the screen could not be locked.** Run `sudo tungral panic --full-wipe`. Starting the shutdown needs permission to manage system units and the command never asks for a password, so an account without it gets a nonzero exit and the machine stays up. Under `sudo` only the Grid prompts and gpg-agent of root are asked to clear. Those of other accounts end with the machine.

The lock, Grid cancellation, gpg-agent flush and TPM quote are attempted first, each under a short limit. The quote gets at most five seconds, also when the device hangs. Their results are printed as one JSON line under `before_shutdown`, which can contain attestation data, so protect stdout. The command then starts the scrub service and checks that it is active. No failure so far stops the shutdown. An unarmed scrub appears as `scrub_armed: false` with `scrub_error`.

The command starts `reboot.target` with `--job-mode=replace-irreversibly`. This does not consult inhibitor locks, so a program holding a shutdown block lock cannot stop it and programs holding delay locks get no extra time. `--power-off` starts `poweroff.target` the same way. Prefer it when memory remanence is the concern. A reboot can leave the memory powered, so that firmware or another operating system can read what is left in it. Without power the contents decay, though not at once. The last JSON line reports `scrub_armed`, `shutdown_requested` and `shutdown_queued`, which is `null` when the job list could not be read. Exit status 0 means that the job is queued. A nonzero exit means that the shutdown is not confirmed and the machine may stay up. Neither shows that the scrub completed.

On normal shutdown systemd unmounts the volatile paths before the armed service starts its scrub. A path that is still in use can stay mounted and keep its pages. The service tries sdmem when installed, otherwise it overwrites and zeroizes an anonymous allocation. The address-space cap is half of MemFree up to 512 MiB. Low memory, a timeout or abrupt power loss can prevent cleanup. This cannot guarantee physical RAM erasure or cold boot resistance. No raw memory devices or kexec are used. The kernel flags `init_on_alloc=1` and `init_on_free=1` clear pages on allocation and release.

### Experimental workload

```sh
tungral grid decoy on
tungral grid decoy status --json
tungral grid decoy off
```

The visible `tungral-grid-decoy.service` user unit is off by default in every profile. It runs synthetic AES, ChaCha20 and Argon2id operations with random test inputs at intervals of 3–8 seconds, independently of passphrase entry or encryption. It requires cgroup v2 limits of 5% of one CPU, 64 MiB of memory and four tasks. The unit disables swap and stops after 900 seconds. Inspect `journalctl --user -u tungral-grid-decoy.service` if delegation fails.

When accessible, `package_energy_uj` is a cumulative package-wide RAPL counter that can wrap. It cannot attribute energy use to a process. Missing readings yield `energy_measured=false`. No special sensor permissions are needed. This experiment consumes power and offers no assurance of timing privacy.

## Network and radios

1. **Wi-Fi applies to one saved UUID.** Review `99-tungral-wifi.conf` before copying it to `/etc/NetworkManager/conf.d/`. Supported defaults vary by version and explicit connection settings take precedence. Powersave 2 turns power saving off. Back up the connection and use `tungral wifi --uuid UUID --commit` on a WPA3-Personal profile only. The command modifies the profile and checks saved SAE, PMF, RSN and CCMP. If readback fails, inspect the modified profile. Other profiles are unaffected. Reconnect and verify negotiated security and the randomized MAC independently. Avoid this operation on 802.1X networks.
2. The resolved template selects Quad9, DNSSEC and strict DNS over TLS. Adapt the resolver address and TLS name. Install under `/etc/systemd/resolved.conf.d/`, check the distribution's resolv.conf link and disable automatic DHCP DNS on the protected connection. Confirm `resolvectl status` and name resolution after reload.
3. Validate with `sudo tungral firewall`. From a local console, `sudo tungral firewall --commit` loads the rules into `inet tungral` while preserving `offline_uids`. SSH, HTTP and other unlisted traffic may stop. The `--tunnel` variant expects an existing `wg0` and WireGuard transport on UDP 51820 with mark `0xca6c`. Check `wg show` and `sudo nft list table inet tungral`. Test loss of the tunnel on a disposable installation. The policy lasts until reload or reboot. Remove the Tungral table with `sudo nft delete table inet tungral`.
4. WIDS needs dumpcap, TShark, setpriv and a dedicated monitor interface. Create `/etc/tungral/wids.json` from trusted values using the synthetic `configs/wids.json` format. Supply a hex SSID, BSSIDs, frequency, first AKM, gateway and DHCP server. The `akm` field accepts a decimal suite number (0–255), a decimal string or a case-insensitive name such as `sae`, `ft-sae`, `psk`, `eap` or `owe`. For example, `"sae"` matches TShark type 8. Unknown names in the baseline are rejected. A missing or unrecognized suite on a matching network triggers a security-change alert. Start a single instance with `sudo systemctl start tungral-wids@mon0.service`, substituting your interface. Check the unit and `wids_status`. The latter infers activity from the configuration, runtime directory and recent frames. Encrypted 802.11 traffic may hide ARP and DHCP. Alerts are passive.
5. Merge the BlueZ fragment into `/etc/bluetooth/main.conf` if the distribution ignores drop-ins. Preserve vendor settings. After restart check `bluetoothctl show`. Put one trusted address per line in `/etc/tungral/bluetooth.allow` and run `tungral bluetooth-watch`. It warns on unknown connections and exits after switching off an idle controller. A connection resets the timer. Pairing depends on the selected BlueZ agent.
6. Supply decoded modem fields locally as shown below. Use a SIM PIN and trusted APN. NFC and UWB controls require rfkill, suitable drivers and device permissions.

```sh
echo '{"previous_generation":4,"generation":2,"null_cipher":false,"identity_before_auth":false,"known_plmn":true}' | tungral cell-check
```

## Boot and devices

Install cryptsetup-bin, systemd-ukify, systemd-boot-efi and sbsigntool. Prepare a read-only filesystem image aligned to 4096 bytes. Include the verity generator in the initrd and plan separate writable storage. Build metadata with `scripts/build-verity.sh root.img verity`.

Before signing, add the correct device identifiers to `verity/cmdline-root`. Depending on the initrd, these may include `systemd.verity_root_data=`, `systemd.verity_root_hash=` and `root=/dev/mapper/root`. Review the complete kernel command line and use a protected signing environment.

```sh
tungral apply --profile balanced --prepare-uki "$KERNEL" "$INITRD" verity/cmdline-root "$KEY" "$CERT" system.efi
sbverify --cert "$CERT" system.efi
```

This invokes the installed `build-uki.sh`. From a source checkout use `scripts/build-uki.sh` with the same six paths. The selected profile name is validated. Boot flags are common to all profiles. The command builds a local image only and cannot be combined with `--commit`. Deploy the image, hash tree and UEFI entry using the procedure for your storage and firmware. Keep a second working signed entry. After reboot check `veritysetup status root`, `findmnt /` and the audit. Merge `hardening.config` with the kernel configuration separately. Review CPU mitigations, SMT and IOMMU for your platform.

`tungral audit` passes `secure-boot` only when `SecureBoot` is 1, `SetupMode` is 0 and the Platform Key does not name a published test subject (`DO NOT TRUST` or `DO NOT SHIP`). The observation shows each part. A test key in firmware lets anyone who holds its published private half sign boot code, so replace it with your own key. `cpu-vulnerabilities` fails when a file under `/sys/devices/system/cpu/vulnerabilities` reports `Vulnerable` or a state the kernel does not know, and names the files. Some states, such as `Unknown: No mitigations` on older processors, cannot be fixed by configuration. Mitigation parameters in the command line do not pass while `mitigations=off`, `nopti`, `nospectre_v2` or `nospec_store_bypass_disable` overrides them.

Enable IOMMU in firmware and review Thunderbolt PCIe tunneling. Review `usbguard generate-policy` on trusted devices and place approved entries before the final block rule. An empty allowlist can disable your keyboard. Review the [AppArmor deployment procedure](#apparmor-profiles) separately.

## Local attestation and integrity

On a trusted host provision and verify a TPM 2.0 attestation key at a free persistent handle `0x81010002`. Never overwrite an existing handle. The quote must work without interactive PIN entry. Verify device ownership and key provenance during enrollment. Capture the approved state in a new directory. Sign on a separate station after independently checking the key and measurements.

```sh
tpm2_readpublic -c 0x81010002 -f pem -o ak.pem
tpm2_pcrread -o pcr.bin sha256:0,2,4,7,11,12
sha256sum ak.pem pcr.bin > manifest
gpg --local-user "$SIGNING_KEY" --detach-sign manifest
gpg --export "$SIGNING_KEY" > trusted.gpg
```

Install all five files in `/etc/tungral/trust` with administrative write access only. The service needs read access, the tss group, gpgv and tpm2-tools. It prefers `/dev/tpmrm0` and uses `/dev/tpm0` when the resource manager device is missing. Run `tungral attest`, then `sudo systemctl enable --now tungral-attest.timer`. The service replaces its runtime result on each check. Hardware status is `valid`, `failed` or `unavailable`. A missing device, a device path mismatch or a result older than 65 minutes yields `unavailable`. A manual check does not update the service cache.

The service runs as the `tungral-attest` system account from `/usr/lib/sysusers.d/tungral.conf`, with `tss` as a supplementary group for `/dev/tpmrm0`. The trust files must be readable by this account. The result in `/run/tungral-attest/status.json` holds the state and the device path and is readable by every local user, so the `tungral` monitor account and `tungral status` can use it. When upgrading from v0.2.0, the installer creates the account and removes the runtime directory that the dynamic user left, so run `sudo systemctl daemon-reload` and the result reads `unavailable` until the next timer run. Without that removal systemd keeps the directory owned by `nobody`, which lets any process of that account replace the result until a reboot. If you copy the files by another route, run `sudo systemd-sysusers /usr/lib/sysusers.d/tungral.conf`, remove `/run/tungral-attest` and `/run/private/tungral-attest`, and reload systemd.

With no hardware TPM, developer sessions can still run. For an explicit simulator test, provision a separate swtpm socket and test trust directory. Use `tungral attest --swtpm /absolute/test.sock --trust /absolute/test-baseline` or run `tests/integration/swtpm.sh /usr/local/bin/tungral` for a disposable fixture. The socket directory must be writable. The separate `SOCKET.tungral.json` report always has state `simulated` and a boolean `verified` for the quote result. The hardware cache stays separate. CLI and D-Bus status check the current hardware device and result lifetime on every read. Hardware verification never silently switches to the emulator.

Local attestation runs after boot. Enforcing PCR policy at boot requires separately configured disk unlocking. Firmware, UKI or initrd updates may require a new independently approved baseline.

## BPF LSM policy

The default `tungral-lsm.service` needs a built object and loader, kernel BTF and an active BPF LSM. Live installation requires both BPF build products and enables and restarts the unit on a running systemd host. Otherwise protection can be absent. Verify `systemctl status tungral-lsm` and the current mode in `tungral doctor`. The service and loader both default to `enforce`. The loader requires `bpf` on the list in `/sys/kernel/security/lsm`, because hooks attach without it and never run. It checks hook signatures and freezes a read-only policy map before attachment. After attaching it opens a file, creates a socket, makes a BPF call and runs a ptrace access check against a child, and requires the four matching counters to rise. It signals systemd readiness only after this test. Every hook preserves an earlier refusal. Only operations reaching these hooks contribute to the counters.

| Hook | Monitor | Enforce |
| --- | --- | --- |
| `bpf` | Count calls | Also return `-EPERM` for `BPF_PROG_LOAD` by a nonzero real UID |
| `ptrace_access_check` | Count checks | Also return `-EPERM` for `PTRACE_MODE_ATTACH` checks by a nonzero real UID |
| `file_open`, `socket_post_create`, `sb_mount`, `kernel_read_file` | Count events | Count events only |

Enforcement is system-wide. It can disrupt debuggers, process inspection, crash handlers and non-root loaders that have capabilities. The attach check also covers other kernel operations using the same mode. Read-mode ptrace checks, other BPF commands and callers with real UID 0 receive no additional denial. This policy does not revoke existing programs or tracing sessions. Validate compatibility before enabling it.

For deliberate diagnostic monitoring use `sudo systemctl edit tungral-lsm.service` and add this override.

```ini
[Service]
Environment=TUNGRAL_LSM_MODE=monitor
```

Restart with `sudo systemctl restart tungral-lsm.service` and inspect `/run/tungral-lsm/status.json` for `mode`, `denied_bpf_load` and `denied_ptrace_attach`. The loader publishes totals every five seconds. The daemon accepts reports up to 15 seconds old. A report that cannot be written leaves the hooks attached, and the journal records the failure and the recovery once. Remove the monitoring override and restart to restore enforcement. Each start resets counters.

The links are not pinned, so they detach when the loader process ends. systemd restarts the unit after one second with no start limit. Nothing is enforced between the death of one loader and the readiness of the next. Exit status 78 marks a configuration error that a restart cannot clear: `bpf` missing from the active list, unsupported BTF, an unknown mode or wrong arguments. The unit then stays failed. Without `/sys/kernel/btf/vmlinux` systemd skips the unit. Add `bpf` to the `lsm=` kernel argument, keeping the other entries of the current list, if it is missing.

`tungral doctor` reports the unit's `ActiveState` as `lsm_unit`. With the unit installed it warns when there is no recent enforce report, the mode is monitor, the unit is not active or `bpf` is missing from the active list. `TG-LSM-01` passes only with a recent enforce report, `bpf` active and the unit active.

## File integrity

For independent file checks, prepare `/etc/tungral/integrity` with `trusted.gpg`, `files.sha256` listing absolute paths and `files.sha256.sig`. Grant the service read access, enable `tungral-integrity.timer` and inspect `journalctl -u tungral-integrity`. Use `systemctl disable --now` on the relevant timer to stop scheduled checks.

## Doctor and audit coverage

Run `sudo tungral doctor` for live evidence. Use `--uki FILE --cert CERT --verity TREE --image IMAGE` to inspect specific artifacts. Missing tools or inaccessible files can yield null values. A read-only root on a direct CRYPT-VERITY mapping is a heuristic. The detached tree needs a unique SHA-256 `roothash` on the running command line and a supplied image for verification. A separate tree may be absent with embedded metadata. A listed signature and UKI sections establish structure. Only `--cert` checks a supplied certificate. Independently confirm the booted image and firmware trust. Missing root protection raises a high-risk warning without blocking login. Secure Boot, requested lockdown and active lockdown are separate fields.

TPM version comes from sysfs. A visible swtpm process does not prove a usable or trusted TPM. The hardware result requires a current matching device and recent verification. Session discovery probes loginctl and up to 32 sessions. Incomplete results can be unknown. Run the [physical checklist](../tests/hardware/README.md) before rollout.

`sudo tungral audit --cis --stig` returns JSON. Add `--markdown` for a table or `--strict` to fail on an incomplete kernel score or a failed selected row. `scripts/audit.sh` forwards the same options. The local TG IDs map observations to selected CIS Debian 13 topics and DISA STIG themes with related NIST families. These are local interpretations. No official rule IDs, comprehensive remediation, benchmark conformance or certification are asserted.

| Controls | Evidence | Gaps |
| --- | --- | --- |
| TG-kernel.*, TG-net.*, TG-fs.*, TG-vm.* | Nine live sysctls compared to the compiled baseline | Persistence and stricter alternative settings require review |
| TG-AA-01, TG-LSM-01, TG-SERVICE-01 | Enforcing profiles and process labels of the installed programs, recent loader report with `bpf` and the unit active, active daemon and systemd properties | Profile contents, processes started later and hooks after the loader's own test |
| TG-/etc/*, TG-mount-* | Owner, type and permission masks for three account files and nodev/nosuid on three temporary mounts | ACLs, other filesystems and mount namespaces |
| TG-FW-01, TG-SSH-01 | Both live nftables chain policies and effective SSH root and empty-password settings | Rule order and SSH Match contexts require separate tests |
| TG-TPM-01 and boot checks | Matching fresh hardware status, lockdown, UEFI flag, root mapping and active LSM list | Firmware ownership, enrollment and offline verification |

Use an administrative console for full visibility. The absence of sshd is inapplicable. Failed access or missing evidence for other checks scores as a failure. Review each row's `severity`, `status` and `evidence`. Optional exclusions such as skipping system profiles can deliberately leave a failed row.

## Release verification

Obtain the checksum signature, public key fingerprint and revision through independent channels. Verify the signature and then the archive and CycloneDX checksums before staging. See the [release checklist](release.md) for generation, optional cosign support and limitations.
