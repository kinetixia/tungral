# Hardening and recovery on Debian 13 and Kicksecure

Start with a test installation, a local console and verified rescue media. Save the current network configuration, working boot entry and USB policy. On Kicksecure compare each default with the active policy, especially user namespaces and sysctl. Preserve stricter settings. Keep disk recovery credentials separate from the machine.

## Build and install

Use Linux x86_64, Rust 1.88 or later, Cargo and a C linker. The base system needs systemd, D-Bus and Python 3. For eBPF install make, clang with BPF support, libbpf-dev and linux-libc-dev. The panel needs python3-gi, gir1.2-gtk-4.0, adwaita-icon-theme and librsvg2-common. The last one loads the SVG icons of the theme and is only a recommended package, so `apt-get --no-install-recommends` leaves it out and the icons show as missing.

```sh
cargo build --locked --release --workspace
make -C ebpf
stage=$(mktemp -d)
DESTDIR="$stage" scripts/install.sh
find "$stage" -type f
```

Inspect the staged files in `$stage/usr/local/share/tungral`. The profile and configuration copies there serve as references. The CLI reads its built-in profiles and kernel baseline from the compiled binary. After changing the source templates, rebuild and reinstall before comparing `tungral apply --profile balanced` with the template.

**Secure defaults change the running host.** Review the stage first. On a live installation the installer writes unit definitions, the D-Bus policy, the sysusers entry and active AppArmor files, and creates the `tungral` and `tungral-attest` accounts. It preserves local settings under `/etc/tungral`. Inspect [AppArmor risks](#apparmor-profiles) and [BPF LSM requirements](#bpf-lsm-policy) before proceeding. Save any existing policies. Profiles for five distribution services are included. `sudo scripts/install.sh --no-system-profiles` leaves them out. A staging root never reloads the host.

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

The native backend needs Bubblewrap with `--disable-userns` and `--ro-bind-fd`, active Landlock ABI 6 (normally Linux 6.12+), seccomp, cgroup v2 and a systemd user manager supporting `--expand-environment=no`. Check `systemctl --user status` and `cat /sys/kernel/security/lsm`. For gVisor install verified `runsc` and supporting files under `/usr/local/bin`. With `--project`, gVisor also starts through Bubblewrap. Check cgroup delegation, device policy access and the [runsc test](../CONTRIBUTING.md). Launch untrusted programs as an ordinary user.

```sh
tungral apply --profile tinfoil-max
sudo tungral apply --profile tinfoil-max --commit
tungral sandbox run -- /usr/bin/echo test
sudo tungral apply --profile balanced --commit
```

### Project directory

`--project DIR` mounts a directory read-only at `/work`. A symbolic link in any part of the path is refused, and the error names its target. `..` is allowed. The launcher also refuses `/`, your home directory and every directory above it, `/etc`, `/usr`, `/boot`, `/var`, `/root`, `/run`, `/proc`, `/sys` and `/dev` (directories inside your own home stay usable when it lies below one of them), `~/.ssh`, `~/.gnupg` and `~/.local/share/keyrings` with everything inside or above them, and a directory with a mount point inside it. The resolved path is printed to stderr. The unit opens the directory again and requires the same device and inode, then binds that descriptor, so renaming the path afterwards has no effect. The unit runs in a private mount namespace, so nothing mounted later below the project or `/usr` reaches the sandbox.

### Terminal, signals and lifetime

Only pipes and `/dev/null` are passed to the program as they are. Every other standard stream (terminal, file, socket or device) is replaced by a pipe which the launcher relays, so the program cannot truncate or reread a redirected file, and a file opened for appending is only appended to. Input the program leaves unread in a regular file stays unread for the caller. Output to a terminal shows control and bidirectional formatting characters as visible escapes, so colors, progress bars and full screen programs do not render. While the launcher runs in the foreground it reads terminal input ahead of the program, and typed text the program does not read is lost. Bytes to and from anything but a terminal are copied unchanged.

`--raw-terminal` hands the standard descriptors to the program. It can then read what you type, also later from the background, and send any control sequence, including one that writes the clipboard. Use it only for programs you trust.

The sandbox runs in a transient unit named `tungral-sandbox-*.service`. It ends when the program or the launcher ends. SIGINT, SIGTERM, SIGHUP and SIGQUIT stop the unit, and after SIGKILL of the launcher the unit ends itself. A stopped launcher, for example after Ctrl+Z, freezes the sandbox until it continues. The launcher exits with the status of the program.

The CLI atomically saves the default name in `/etc/tungral/active`. Changing the embedded TOML requires rebuilding. You can explicitly select a different profile for a new launch with `--profile`, or another task limit from 1 to 512 with `--tasks`. The memory limit stays that of the profile. Existing applications keep their isolation settings. Optional monitors re-read thresholds.

## Kernel arguments

`tungral kernel-args` previews the baseline of `configs/kernel/cmdline-tungral.txt` as `/etc/default/grub.d/60-tungral.cfg`. It adds to the arguments already configured and refuses, by name, those that contradict it. `sudo tungral kernel-args --commit` writes the file, runs `update-grub` and checks that every Linux entry of the generated menu carries the arguments, and restores the previous state if not. `--without memory,lockdown,iommu,cpu,failure` leaves groups out. The full set turns SMT off on affected processors, blocks unsigned modules and hibernation, halts on a failed early boot and costs some speed. `sudo tungral kernel-args --rollback` removes the file. Both take effect at the next boot. Without GRUB the command changes nothing. `tungral doctor` warns when the running command line lacks any of the baseline and names the missing groups.

## Session controls

Systemd slices account for resources. The optional panel and experimental workload run in `tungral.slice` with private temporary directories, home read-only, strict system protection, SUID/SGID restrictions, no new privileges and zero core limits. Their syscall filter denies `personality` without installing a second LockPersonality filter in an already restricted user manager. Selected services including the worker also prohibit writable executable memory.

```sh
systemctl --user daemon-reload
systemctl --user start tungral-panel.service
systemctl --user status tungral-panel.service
systemctl --user show tungral-panel.service -p Slice -p LimitCORE -p NoNewPrivileges
```

Run the panel in an existing graphical session with its display and D-Bus environment imported into the user manager. The unit redirects its font cache to the private runtime directory under `%t/tungral-panel` while keeping the home directory read-only. User-manager filesystem protections need support for unprivileged user namespaces. Check the journal on failure. Direct desktop launches do not inherit an optional service's mount restrictions. Do not copy these settings wholesale onto the desktop or its user manager.

Preview `tungral session-harden`. From a separate administrator console run `sudo tungral session-harden --commit`. It installs three files:

- `/etc/systemd/system/user@.service.d/60-tungral.conf` with `LimitCORE=0`, `NoNewPrivileges=yes` and `LockPersonality=yes`.
- `/etc/security/limits.d/60-tungral.conf` with soft and hard core limits of zero for users and root.
- `/etc/sysctl.d/50-coredump.conf` with `kernel.core_pattern = /dev/null/core`, which `--commit` also sets on the running kernel.

On Debian 13 the first two are both needed. `pam_limits` in the `systemd-user` PAM service runs after systemd applied `LimitCORE=0`, and `10-coredump-debian.conf` leaves the hard limit unlimited. The changes are serialized through `/var/lib/tungral/audit.jsonl`. If a write or the daemon reload fails, all three paths keep their previous content. A file or link of your own at any of them stops `--commit`, including a copy of the v0.2.0 `limits.d` template placed by hand. Move it away first. An installation from v0.2.0 has only the drop-in, and `--commit` adds the other two.

The core limit alone does not keep a crashed program's memory private. When `kernel.core_pattern` starts with `|`, the kernel starts that handler and passes it the memory whatever the limit is. `systemd-coredump` then stores no core of a process with a zero limit, but writes its command line and environment to the journal, also with `Storage=none` and `ProcessSizeMax=0`. Nothing can be created below a device node, so with `/dev/null/core` no process leaves a core file and no handler runs, whatever its limit or privilege. This covers every process, system services and session scopes included. The file has the name of the one that `systemd-coredump` ships and therefore replaces it, also when that package is installed later. `coredumpctl` then records nothing. A root process can still change the running value, which `--status` reports and `--commit` sets back. `--rollback` restores the saved setting, or else the value found at the first commit of the same boot. Debian 13 saves `core` in `/usr/lib/sysctl.d/10-coredump-debian.conf`, so there a value set only in the running kernel before commit does not come back.

`tungral session-harden --status` changes nothing and prints JSON. It reads each process from `/proc`, not the unit files, and names program names and process IDs only. The states are `off`, `active`, `pending` while a user manager from before the policy still runs, `degraded` with the reasons, and `unknown` for data that cannot be read. `degraded` and `unknown` exit nonzero. Processes below `user@UID.service` are what the policy covers. Session scopes and system services, display managers included, are counted but keep their privileges by design. The user manager of root runs units with an unlimited core limit, because root can raise it. These are counted and do not change the state. `LockPersonality=` cannot be read from `/proc`. `tungral doctor` carries the same report, and the audit rows `TG-CORE-01` and `TG-SESSION-01` pass only for a discarding `core_pattern` and the state `active`.

The published drop-in also set `RestrictSUIDSGID=yes`. It makes systemd answer `openat2` with `ENOSYS`, which stops bubblewrap, and with it the sandbox and every other program in the user manager that uses bubblewrap. It added little beside `NoNewPrivileges=yes`, since a set-user-ID file made by the account only hands out that same account. `sudo tungral session-harden --commit` replaces the old file, `--rollback` removes it, and `tungral doctor` warns while it is installed. Start a fresh user manager afterwards.

The policy reaches every program that runs below the user manager. Desktops that start the screen locker or a terminal as a user service are affected: a locker that relies on the setuid `unix_chkpwd` helper can fail to unlock the screen, and `sudo` fails in terminals started that way. Before committing, lock and unlock the screen once on a test login with the policy active, and keep a text console that can run the rollback.

Start a fresh user manager after all sessions end. Check `systemctl show user@1000.service -p NoNewPrivileges -p LimitCORE` with the appropriate UID, inspect the manager's `/proc/PID/status` and `limits`, and run `ulimit -H -c` in a new login. Lingering may keep the old manager alive. These settings apply to descendants, including applications started by that manager. Setuid programs, sudo, file capabilities and some child service sandboxes may fail. A later file in `limits.d`, or an entry for a named user or group in any limits file, overrides the wildcard entries. A process with `CAP_SYS_RESOURCE` can raise a hard limit. Keep an independent privileged console. To undo, run `sudo tungral session-harden --rollback` and start a fresh manager. It removes only files that still hold what Tungral wrote. An edited file stays, is named in the error and makes the command exit nonzero, while the others are removed.

With the policy active on Debian 13, tried from a terminal in a LightDM and Openbox session (session scope) and from a unit of the user manager:

| Action | Session scope | User service |
|---|---|---|
| `sudo`, `su` | works | fails |
| `pkexec` | works | fails |
| `run0` with a password | works | works with a graphical polkit agent in the session |
| `passwd` | works | fails |
| `i3lock` unlock through `unix_chkpwd` | works | stays locked |
| `udisksctl` mount of an own image file | works | works |
| `udisksctl` mount of an internal disk with a password | works | works with a graphical polkit agent in the session |
| `ssh` to the own host, then `sudo` | works | works |

For administrative work from a user service terminal, run a graphical polkit agent in the session scope, for example `lxpolkit` started from the Openbox `autostart` file, and use `run0` and `udisksctl`. polkit asks the agent of the account's graphical session when the caller has no session of its own, and the agent in the session scope can still verify the password. Without such an agent both fail there. An agent that the desktop runs as a unit of the user manager has `NoNewPrivileges` and cannot verify it. `sudo`, `su`, `pkexec` and `passwd` stay unavailable in that terminal. Use a session terminal, a text console login, which is a session scope too, or SSH to the own host where `sshd` runs. Start the screen locker in the session, not as a user unit.

### AppArmor profiles

All eight profiles use default deny. The installer adds all eight. `--no-system-profiles` installs only those for `tungrald`, `tungral-wids` and `tungral-panel`, and unloads and removes the ones for NetworkManager, Xorg, bluetoothd, PipeWire and Weston. `--system-profiles` is still accepted. Debian ships `/etc/apparmor.d/Xorg` in complain mode. If that file is the unchanged package file, the installer links it into `/etc/apparmor.d/disable`, unloads it, records this in `/etc/tungral/xorg-profile-disabled` and says so. `--no-system-profiles` removes the link and loads it again. By hand that is `sudo rm /etc/apparmor.d/disable/Xorg && sudo apparmor_parser -r /etc/apparmor.d/Xorg`, after `tungral.Xorg` was unloaded. The live installer puts selected files in `/etc/apparmor.d/tungral.NAME` and runs `apparmor_parser -r -T` if available. A missing parser leaves installed files inactive until loaded. Restart affected services to attach new labels. A loaded label alone cannot prove process confinement. Reference copies under `/usr/local/share/tungral/configs` are inactive.

Two profiles that attach to the same path can leave the program unconfined. Before it writes anything the installer compares `/etc/apparmor.d` and the loaded profiles with the eight paths (`tungral apparmor conflicts`). Where another profile matches, the installer skips its own, removes an earlier `tungral.NAME` file for that program and names the other profile, which it leaves unchanged. The one exception is the unchanged Xorg profile of Debian 13, which the installer disables as described above. An `/etc/apparmor.d/Xorg` that was edited, or that no longer is in complain mode, counts as another profile, so the Tungral Xorg profile is skipped. To use it all the same, link that file into `/etc/apparmor.d/disable/`, run `apparmor_parser -R /etc/apparmor.d/Xorg` and run the installer again. The kernel does not show where most loaded profiles attach. The command reports loaded profiles that it cannot compare because no file in `/etc/apparmor.d` declares them.

`tungral apparmor status` and the `TG-AA-01` audit row judge running processes. Each of the eight programs that is installed needs an enforcing profile for its path, the Tungral one or another, and none of its processes may be unconfined or in complain mode. The row therefore fails where an installed program has no enforcing profile, for instance after `--no-system-profiles` or before the profiles are loaded, and after an installation until the services that already ran are restarted. A process keeps the confinement it started with, so restart the service after loading a profile. Process data that cannot be read gives the state `unknown`, which does not pass. Run both as root. `tungral-panel` is a script: its profile attaches by the script path, and a copy started by naming the interpreter is reported as unconfined.

Each profile includes `/etc/apparmor.d/local/LABEL`, such as `local/tungrald` or `local/tungral-NetworkManager`, for site rules that survive an upgrade. The installer does not touch files under `local/`. A `tungral.NAME` file that differs from what the installer recorded is saved in `/etc/tungral/saved-profiles/` before it is replaced or removed, and the installer names the saved copy.

### Profile changes and the way back

The installer changes the profile files, the `disable` links, the handling of Debian's Xorg profile and the loaded profiles as one step, after everything else it installs. Loaded profiles are replaced in place, and profiles are removed only after every load has succeeded. When the parser or the kernel refuses anything, the installer puts the earlier files and loaded profiles back, names the step that failed and exits nonzero. Programs, units and reference copies that it installed before this step stay updated. It prints which profiles it selected, which files were unchanged, new or replaced, which profiles it loaded or removed and why it skipped any.

To return to the profiles from before the last installer run that changed them:

```sh
sudo /usr/local/libexec/tungral/profile-set.sh restore
```

It reads `/usr/local/share/tungral/profiles-previous/` and works without the source tree. Before a change the record also keeps the policy that the kernel holds for each affected profile, copied from `/sys/kernel/security/apparmor/policy` and readable by root only. A failed run and a restore in the same boot load exactly that with `apparmor_parser -B -r`, child profiles included, and compare hashes and mode, so a loaded policy that differed from its file comes back. After a reboot, or when the kernel does not export the policy (`apparmor.export_binary=0`), profiles are loaded from their files, and a result that differs from what was loaded before the change is named. `tungral apparmor reload` keeps the earlier policy under `/var/lib/tungral/loaded-policy/` when the loaded one changed, and `apparmor activate` keeps it there before it unloads a profile. Each message names the directory, and `profile-set.sh putback DIR NAME` loads a profile from it. A file or link that was changed since that run stays as it is and is named. A profile that was unloaded or disabled since stays so. While a changed `tungral.Xorg` is kept, Debian's Xorg profile stays disabled. The same command finishes a restore that was interrupted or failed. Until then the installer refuses to change profiles. A process that was running when its profile was removed stays unconfined until it restarts. The kernel cannot return a loaded policy, so a profile file that was edited without a reload before the run is loaded as the file reads.

Debian 13's kernel does not mediate D-Bus messages or connections to Unix sockets. The `dbus` rules in these profiles have no effect there. A confined daemon that runs as root can still reach systemd through the system bus or `/run/systemd/private` and start a unit that runs unconfined. The `audit deny dbus` rules for systemd apply only on a kernel with D-Bus mediation.

- `tungrald` reads the active profile, kernel measurements, radio state and runtime reports. The Debian base abstraction supplies the dynamic loader, cache and library rules. The daemon uses Unix sockets for D-Bus. Radio and interface status come from sysfs. It does not open a netlink socket.
- `tungral-wids` reads the active profile and WIDS configuration, consumes the incoming stream and writes temporary files and `status.json` in the runtime directory of its interface. The capture pipeline runs dumpcap and TShark separately. This profile covers the reader only.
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

The NetworkManager profile lets connection sharing and hotspots start dnsmasq in a child profile and nft. It also allows `ping` for connections with `connection.ip-ping-addresses`, the helper that looks up the transient hostname in reverse DNS, and reading the resolver files for WireGuard peer names. It reads certificates and keys of 802.1X connections below `/etc/NetworkManager` only. A key elsewhere logs a denial, although the connection can work, because wpa_supplicant opens the file itself. Keep the files there or add a read rule to the local file. The profile does not allow VPN plugin services or `pppd`, so such connections fail with "The VPN service failed to start" until the program has a rule in `/etc/apparmor.d/local/tungral-NetworkManager`. The installer prints the rules that the installed plugins need, and `tungral apparmor helpers` prints them again. `tungral apparmor status` lists them as `local_rules_needed` and `tungral doctor` warns about them. For OpenVPN the rule is:

```
/usr/libexec/nm-openvpn-service Ux,
```

Apply it with `sudo tungral apparmor reload`. `Ux` runs the plugin and what it starts, such as `openvpn`, outside any profile, with a cleaned environment. `pppd`, which PPPoE and mobile broadband use, needs `/usr/sbin/pppd Ux,`. Both commands look for plugins in `/usr/lib/NetworkManager/VPN` and `/etc/NetworkManager/VPN`, and take a rule as present only if the local file names the program itself.

The Weston profile does not let the compositor start programs other than its own shell, keyboard and screenshot helpers and, for `--xwayland`, the X server. A click on the terminal launcher in the panel does nothing but log a denial, and `[launcher]` and `[autolaunch]` entries in `weston.ini` are refused the same way. Start programs from a shell of the same user that Weston did not start, such as the login that launched it or another one, with `XDG_RUNTIME_DIR` and `WAYLAND_DISPLAY` set, or `DISPLAY` for an X program. To allow one program, add a rule for it to `/etc/apparmor.d/local/tungral-weston`, run `sudo tungral apparmor reload` and restart Weston. For the terminal that is:

```
/usr/bin/weston-terminal Ux,
```

The rule gives up the boundary for that program: Weston, and anything that takes it over, can start it outside any profile with arguments of its choice. `weston-terminal` takes the program to run as `--shell=`, so this rule allows every program to run unconfined.

With `--xwayland`, Weston itself creates the X sockets and lock file under `/tmp` and starts Xwayland, which compiles its keyboard map with `xkbcomp` through the shell. The three run inside the Weston profile, which therefore permits the shell, with no more access than Weston has. The server's attempts to read the command lines of its clients are refused and only affect what it logs.

A service that already runs stays unconfined until it restarts. `sudo tungral apparmor activate` restarts NetworkManager and bluetoothd when they run unconfined although their profile is loaded, which interrupts networking and Bluetooth for a short time. Each must come back active and confined within 45 seconds, and for NetworkManager the overall state and the connected devices must be no worse than before. Otherwise the command unloads that profile, links it into `/etc/apparmor.d/disable`, restarts the service, reports the failure and exits nonzero. Remove the link and run `sudo apparmor_parser -r /etc/apparmor.d/tungral.NAME` to try again. A new installation removes the link too. Xorg, PipeWire and Weston hold a user's session, so the command only names what to restart.

For rollback from a local recovery console, use the actual installed filename. For example, run `sudo apparmor_parser -R /etc/apparmor.d/tungral.NetworkManager` and move that file outside `/etc/apparmor.d` to prevent reloading at boot. Restore the distribution profile if applicable, restart the affected service and inspect its label. Repeat only for affected profiles. `sudo scripts/install.sh --no-system-profiles` unloads and removes all five system profiles. If login fails use the [recovery procedure](#refusals-and-recovery) or trusted rescue media with administrative filesystem access.

**The profiles for NetworkManager, Xorg, bluetoothd, PipeWire and Weston are optional.** Their allowlists assume Debian 13 paths and devices. Test network renewal, DNS updates, pairing, audio, graphics, login and suspend on the target hardware with an independent recovery console available. NetworkManager may write `/proc/sys/net` but not the kernel, memory, filesystem or user settings. VPN plugins and other programs that NetworkManager would start need a local rule. Additional plugins, display managers and devices may need narrow local rules.

### Managed application launches

For `tinfoil-max`, route managed menu entries, protocol handlers and autostarts through `tungral-wrap-browser firefox-esr`, `tungral-wrap-browser chromium` or `tungral-wrap-agent ollama`. These scripts select absolute executables and pass arguments through `tungral-isolated` using `--vm auto`. Only what is started through them is confined. `tungral doctor` lists under `launchers` which of them are installed, the backend each uses, whether the sandbox check can start it, and for each known application the desktop entries, units and processes that run it without them. On the native backend a program cannot create processes or sockets for local communication, so shell scripts that call other programs and Firefox ESR do not run there. The browser wrapper raises the task limit of the profile from 64 to 256 with `--tasks 256`, because a browser starts more threads than 64 and otherwise hangs or exits. When the kernel kills a process of the sandbox for lack of memory, the whole sandbox ends and the launcher reports that the memory limit was reached. Under `tinfoil-max`, `tungral-wrap-browser chromium --headless --disable-dev-shm-usage --disable-gpu --dump-dom URL` ran the script of a test page with Chromium 156.0.8078.159, without `--no-sandbox`. `tungral-wrap-browser firefox-esr --headless --screenshot /dev/stdout URL` wrote a picture with Firefox ESR 153.9.0. Both took one to two minutes in an emulated test guest. The wrapper starts `/usr/lib/chromium/chromium` directly, because the start script of Debian reads `/etc/chromium.d` and the sandbox has no `/etc`. Settings from that directory do not apply.

The sandbox checks its memory, swap and task limits before the launch, after each write to a limit file and every second, and ends when one is raised. A limit that is raised and set back at once can go unnoticed. Only a process of your account outside the sandbox can write these files. Use `tungral-isolated --profile balanced /usr/bin/echo test` for the explicit native option on a balanced system. Do not configure an unconfined retry.

`tungral sandbox runtimes` probes known install directories, versions, whether runsc is supported and caller access to KVM. Both `tungral sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/id` and `--vm auto` require runsc. runsc must report release-20261130.0 or later. The first one found in `/usr/local/bin` and then `/usr/bin` decides, and an older or broken one stops the launch. Debian 13 does not package a release this new, so install it from the gVisor release repository. For both backends the unit validates its cgroup limits before launch. The KVM platform needs a usable device and kernel support. Without access, systrap requires a bootstrap ptrace attach, which default LSM enforcement or restrictive Yama settings can block. Use a compatible KVM host. Test systrap only in a separate diagnostic guest with an explicit monitoring override. A failure never disables policy. Firecracker detection does not start a microVM.

For gVisor to start under default enforcement the account needs read and write access to `/dev/kvm`. Debian 13 gives the device to the group `kvm` with mode 0660 and tags it `uaccess`, so the account logged in at the machine's own console or desktop has access while that session is active, with no change. Any other account, such as one used over SSH or with a lingering user manager, needs `sudo usermod -aG kvm NAME` and then a new user manager, by a reboot or `sudo systemctl restart user@UID.service`, which ends the account's units. If `/dev/kvm` does not exist, enable virtualization in the firmware. The group also lets its members create virtual machines.

`tungral sandbox check` starts `/usr/bin/true` under gVisor through the same unit, supervisor, limits, bundle and platform as `sandbox run`, with the selected profile or `--profile NAME`. It prints a JSON `result` of `ok`, `failed` with a `cause`, or `not_tested` with the reason, and exits nonzero unless `ok`. The unit is ended after 60 seconds. The causes are `runsc_missing`, `runsc_unsupported`, `attach_denied`, `kvm_unusable`, `limits_missing`, `cgroup_delegation_missing`, `no_user_manager`, `program_failed`, `timed_out` and `sandbox_failed`. `tungral doctor` includes the same report under `runtimes.launch`. Run as root it says `not_tested`. `ptrace_attach_restricted` reports what could be read about the attach policy before the launch, also when the launch succeeds on KVM.

`sandbox run` states which of the two happened when it ends with a nonzero status: the sandbox failed to start and the program did not run, or the program ran and ended with that status. For gVisor this comes from the error log of runsc, for the native backend from the exit report of Bubblewrap and from the confinement step.

The existing gVisor profile has no external network, desktop socket or persistent browser state. Use compatible headless or offline programs. An interactive browser that needs a display or network may fail. Direct invocations outside managed launchers remain possible. Enforcing this requirement across all accounts requires separate administrator-controlled execution policy.

## Apply runtime kernel settings

Profile selection alone saves a name. The following two commands preview and then confirm system-wide writes to `/proc/sys`. They use the same embedded policy for every profile. Compare the preview against the local defaults first.

```sh
sudo tungral apply --profile balanced --sysctl
sudo tungral apply --profile balanced --sysctl --commit
tungral audit
```

Twelve reversible controls cover kernel pointers, kernel logs, BPF JIT hardening, minimum mapping address, hard links, symbolic links, FIFOs and regular files in shared directories, privileged core dumps, automatic loading of terminal line disciplines, unprivileged `userfaultfd` and the SysRq key. A value that is stricter than the baseline is preserved: a higher minimum mapping address, or `kernel.sysrq` with fewer functions. A control that the kernel does not have is named, left out and fails the audit. An unreadable control aborts planning.

`kernel.sysrq=176` leaves sync, remounting read-only and reboot or power off, so a hung machine can be stopped without losing written data. It removes the functions that signal processes or take the keyboard away from the running program, which someone at a locked console could use against the screen locker. Each change requires the expected current value and a matching readback. A failure triggers an attempt to restore already written values.

**Reboot-only settings require explicit consent.** Adding `--sysctl-irreversible` to `--sysctl` includes `kernel.yama.ptrace_scope=3`, `kernel.unprivileged_bpf_disabled=1` and `kernel.kexec_load_disabled=1`. Preview before using `--commit`. These are written last and may prevent debugging for the rest of the boot. `apply` installs no persistent sysctl file.

### Keeping the values for later boots

`tungral sysctl-persist` previews the file, `sudo tungral sysctl-persist --commit` writes `/etc/sysctl.d/99-tungral.conf` and `--rollback` removes it. Reboot-only settings are included only with `--irreversible`. With `kernel.kexec_load_disabled=1` saved, kdump cannot load its capture kernel. A live value that is stricter than the baseline is saved as it is. A file that Tungral did not write, or that was edited, stops both operations. Live values do not change. A file that sorts later can override these values. `--commit` and `tungral doctor` compare with the result of `systemd-analyze cat-config sysctl.d` and name the key and the file.

`tungral doctor` warns about values that meet the baseline now although no `sysctl.d` file sets them, because a later boot may start with a different value. It also reports whether unprivileged user namespaces and io_uring are open. There is no global switch for either: the native sandbox and browser sandboxes create user namespaces, and `kernel.io_uring_disabled` applies to every program on the machine.

For a single reversible rule, run `sudo /usr/local/libexec/tungral/backtrack.py kernel.kptr_restrict`. Add `--undo` to restore its previous value. Use `uid/1001` to take a single account offline, which runs `tungral firewall --offline` and needs a saved firewall policy. See [Firewall policy](#firewall-policy). The helper writes a record before and after each change, with an operation ID and boot ID and the value read back, to `/var/lib/tungral/changes.jsonl` and the audit log. It refuses undo after an intervening change. A reboot resets sysctl values, so it also refuses to undo a sysctl change from an earlier boot and leaves the live value. An offline account is saved across reboots and can be brought back later. It rejects the reboot-only controls. A change without an outcome record is listed by `tungral doctor`.

## Kernel modules

The kernel loads many modules when an unprivileged program asks for a socket type, a cipher interface or a file system. `tungral module-harden` previews the rules, `sudo tungral module-harden --commit` writes `/etc/modprobe.d/60-tungral.conf` and `--rollback` removes it. Changes are recorded in the audit log. A file that Tungral did not write, or that was edited, stops both operations.

The rules block `algif_aead`, `rxrpc`, unused network protocols and unused file systems. Each group and its reason are listed in [`60-tungral.conf`](../configs/modprobe.d/60-tungral.conf). HFS and HFS+ are on the list, so Apple formatted disks cannot be mounted. `--block-ipsec` also blocks `esp4` and `esp6`, which stops IPsec VPNs.

`--commit` and `tungral doctor` ask `modprobe --dry-run` for each listed module and report any that another file in `modprobe.d` would still load.

A rule stops later loading only. The command names listed modules that are loaded already, so reboot then. Modules in the initramfs follow the rules after `update-initramfs -u`. Root can still insert a module with `insmod`; module signatures and lockdown limit that separately.

## Removal

```sh
sudo /usr/local/libexec/tungral/uninstall.sh
```

The script reads `/usr/local/share/tungral/install.manifest`, which `install.sh` writes, and works in this order:

1. It brings offline accounts back online, rolls back `kernel-args`, `session-harden`, `module-harden`, `sysctl-persist`, a saved storage request, recorded `wifi --commit` changes, a running firewall trial and the saved firewall policy, stops running user services and removes per account enablement of them.
2. It stops and disables the system units, unloads the AppArmor profiles and restores Debian's Xorg profile if `install.sh` disabled it.
3. It stops the LSM loader and detaches the pinned hooks with `tungral-monitor --detach`.
4. It removes the listed files and, if no step failed, deletes the loaded nftables table `inet tungral`. The system then has no Tungral filtering. Set up another firewall before this if the machine needs one.

If an account cannot be brought back online, a unit cannot be stopped or the hooks cannot be detached, the script ends before it removes any file, so the tools to switch them off stay. A file whose content differs from what was installed is kept and named. `/etc/tungral`, `/var/lib/tungral` and local AppArmor includes stay unless `--purge` is given. Profile texts that the installer saved in `/etc/tungral/saved-profiles/` are named and stay the same way. Accounts that the installer created are removed unless they own kept files. The script refuses while volatile storage is mounted: run `tungral amnesia off` and reboot first. `DESTDIR` removes a staged tree. Live sysctl values, boot images and files copied by hand stay as they are. An installation made before the manifest existed needs one run of the current `install.sh` first. Reboot afterwards.

## Refusals and recovery

| Symptom | Reason and recovery |
| --- | --- |
| A sandbox will not start | The requested runtime, namespaces, cgroup setup or mandatory Landlock protections may be unavailable. Check the original error and for gVisor `tungral sandbox check`, restore prerequisites and test a known program. No automatic fallback occurs. |
| Grid refuses input | A controlling terminal, private runtime directory and lockable memory are required. Check the login session, directory ownership, permissions and `ulimit -l`. |
| An audit or quote fails | `audit --strict` reports incomplete kernel compliance. `attest` fails without usable hardware, a trusted signature or matching measurements. Neither command gates login. Preserve evidence and investigate any unexpected mismatch before handling secrets. |
| The operating system refuses to boot | Secure Boot, initrd verity checks or a separately configured PCR-bound disk policy may reject the image. Boot a known-good signed entry or trusted recovery media. Use the authorized disk recovery credential, verify the image, hash tree and signed baseline offline, and restore an approved configuration. |
| An enforced setting remains active | Kernel lockdown, signed boot, USBGuard, firewall, installed sysctl fragments and disk policy have independent lifecycles. Restore the approved configuration through the relevant administrator tool or boot entry. A reboot may be necessary. |

After signing in normally at a trusted console, choose one of these operations.

```sh
sudo tungral recovery --reason "restore local defaults after deployment test"
sudo tungral bypass --reason "select balanced while repairing the runtime"
```

`recovery` selects `balanced` and attempts to undo the most recent nonempty sysctl deployment from this boot. It preserves values changed since deployment. Inspect any partial result and the audit log before continuing. Conflicts, failed writes and reboot-only settings produce a nonzero exit. A conflict is final and is named. A write that failed stays in the snapshot, also across a later deployment, and the next `recovery` in the same boot retries it. Older deployments require manual review.

`bypass` resets only the Tungral profile. Both operations preserve session authentication, TPM verification, encryption and kernel lockdown. Unlock through the usual login screen. Supply a single-line reason of 1–512 bytes without secrets. The reason is visible in command arguments and the administrator log. Check `/var/lib/tungral/audit.jsonl` for the initiating identity, timestamps, profile transition and outcome. Investigate any begin entry without a matching result. The log is local and writable by root.

Operations that change the system as root write a begin record before the first change and an outcome record with the state read back after it: deployments, recovery and bypass, the hardening commits and their rollbacks, amnesia, firewall commits, trials and their restore, persistence, portal exceptions and offline accounts, AppArmor reload and activation, `wifi --commit` and `--undo`, radio changes, the idle power-off of `bluetooth-watch`, `backtrack.py`, and `install.sh`, `uninstall.sh` and `profile-set.sh apply` and `restore` on a live system (not with `DESTDIR`). `sudo tungral history` prints them as JSON, newest first. A begin without an outcome is `running` while the process that wrote it lives in the same boot, as during a part of `install.sh` or `uninstall.sh` that runs without the log lock, and `doctor` says so. Otherwise, as a killed process or a power loss leaves it, it is `interrupted`, and `tungral doctor` warns about it until a later operation of the same kind succeeds or `sudo tungral history --acknowledge ID` settles it. The later success has to cover the same account, connection or radio. A later `apply` or `recovery` settles an interrupted `apply`, and `profile-set.sh restore` an interrupted profile change. Without root, `doctor` only says that this state needs root.

When the log cannot be written, as on a read-only or full `/var/lib/tungral`, the actions that only close something still run and warn that they are not recorded: `tungral radio KIND off`, `tungral firewall --offline` and the idle power-off of `bluetooth-watch`. They wait at most ten seconds for the log lock. Everything that opens something or changes configuration is refused and changes nothing. That includes `radio KIND on`, `firewall --online`, `--portal`, `--commit` and `--no-persist`, the hardening commits and rollbacks, `apply`, `recovery`, `bypass`, AppArmor reload and activation, `wifi --commit`, `backtrack.py`, `install.sh`, `profile-set.sh` and `uninstall.sh` without `--purge`.

### Password-protected recovery image

Use a second signed UKI for local recovery if hardware attestation fails or a TPM becomes unavailable. Selection is manual. A failed quote never causes an automatic switch to a different trust policy. Include the installed recovery units, CLI, scripts, Bash, util-linux `sulogin`, `su` and `setpriv`, `passwd` and, for a machine without a root password, `sudo` in the verified root.

Who can authenticate depends on the root account:

- With an active root password, only that password opens the session, through `sulogin`.
- With a locked root account or none set, as after a Debian installation without a root password, the console asks for an administrator account and that account's own password. The account needs a password that is neither locked nor empty, and a sudo rule that lets it run `/usr/local/libexec/tungral/recovery-session.sh` as root, which `ALL=(ALL:ALL) ALL` for the `sudo` group does. `NOPASSWD` does not skip the password. `su` checks it with the system's `common-auth` and `common-account` PAM stacks, so expired accounts are refused. The script replaces `/etc/pam.d/su` with `configs/pam/tungral-recovery` for that check alone, in a private mount namespace, so limits set only for `su`, such as `pam_wheel`, do not apply. Root is never accepted this way. An unknown account, a missing right and a wrong password get the same prompt and message. Attempts are not limited beyond the PAM delay.

Without a root password and without such an account, recovery needs separate authorized rescue media. Without `sudo` the console says so and asks for nothing.

Use the same reviewed root parameters as the normal image and a new output path. The signing key stays on the signing workstation.

```sh
scripts/build-uki.sh --recovery "$KERNEL" "$INITRD" verity/cmdline-root "$KEY" "$CERT" recovery.efi
sbverify --cert "$CERT" recovery.efi
```

The builder embeds `tungral.recovery=1 systemd.unit=tungral-recovery.target` alongside the verity root hash and normal hardening flags. Install the verified file as a separate boot choice, for example `EFI/Linux/tungral-recovery.efi` on an ESP with systemd-boot Type #2 discovery. Verify the menu with `bootctl list` and keep the normal signed entry as the default. Test the recovery entry on a spare machine before relying on it.

1. Select the recovery entry at the local console. If disk unlock requires a TPM that is unavailable, supply the provisioned disk recovery credential at the normal initrd prompt. `tungral recovery` needs a trusted writable mount for `/var/lib/tungral` and writable local configuration under `/etc/tungral`. The prompt appears without them. A failed verity check still requires independent trusted media.
2. The service records `recovery-boot` with result `authentication-required` before asking for a password. This record proves only that authentication was requested. If it cannot be written, the console shows a warning and the prompt follows. The password goes directly to `sulogin` or `su`. After authentication the recovery action asks for a nonsecret reason and invokes `tungral recovery`. After an administrator account signed in, the recorded reason starts with `account NAME: `. When `/etc/tungral/amnesia.conf` exists, the session then offers to withdraw the request for volatile storage, since a volatile home that cannot be mounted stops a normal boot. Type `off` to run `tungral amnesia off --set-aside`, or press Enter to keep the request. The audit file is root-owned, mode 0600, opened for append. Check the outcome record with the same boot ID. A new boot cannot restore the preceding boot's runtime sysctl snapshot.
3. The recovery service uses `Restart=no`. Logging out ends this console attempt. Select the recovery entry again for another attempt. Reboot into the approved signed entry and recheck hardware attestation. Investigate discrepancies independently before using secrets. The procedure leaves disk encryption, lockdown, TPM baselines and Secure Boot policy intact.

## Grid and session lock

`tungral grid setup` checks two matching entries without saving them. At each prompt enter row and column from 00 to 94 and press Enter. The symbol ␣ denotes a space. Enter a minus sign to undo or an empty line to finish. Only printable ASCII characters, space to `~`, can be entered. Use `gpg` directly for a passphrase with other characters. An entry that is not a cell adds nothing and shows `Code not accepted` with the number of characters entered so far. Arrow and function keys are ignored, as is a paste that the terminal marks as bracketed. Escape, Ctrl+C and Ctrl+D cancel.

The layouts are drawn on the alternate screen of the terminal, which keeps them out of the scrollback. A terminal without one, such as the Linux console, tmux with `alternate-screen off` or GNU screen with `altscreen off`, is only cleared and may keep them in its history. On SIGHUP, SIGINT, SIGQUIT and SIGTERM Grid wipes its buffers, restores the terminal and then ends by that signal. Grid cannot handle SIGKILL, so before it asks for anything it starts a second process that holds no secret. When Grid ends without reporting a clean end, that process stops the GPG process Grid started, ends a running gpg-agent after making it clear its cache and restores the terminal. It runs as a transient service of the user service manager, so ending the login session or scope that Grid runs in does not end it, and it ignores termination signals until Grid is gone. If that process itself is killed or fails, also together with Grid, systemd makes a running gpg-agent clear its cache and ends it. The terminal is then not restored. Without a user service manager Grid says so and starts the process as a plain child. There, if both are killed, or if the user service manager is killed along with them, the kernel zeroes the freed passphrase buffers when booted with `init_on_free=1`, and a passphrase that reached gpg-agent expires after its `default-cache-ttl`, ten minutes without use unless configured otherwise, and at the latest after `max-cache-ttl`. Run `reset` and `gpgconf --kill gpg-agent` to end both states at once.

`tungral grid decrypt file.gpg` writes plaintext to stdout. Direct it only to an intended, protected destination. A pipe or a file receives the exact bytes, so a pager or another program reading them must treat them as untrusted. A terminal receives newline and tab unchanged. Other control characters and bidirectional formatting characters appear as visible escapes such as `\x1b` or `\u{202e}`, and bytes that are not UTF-8 as `\xff`. The same text written literally in the file looks no different. A carriage return before a newline is dropped. This assumes a UTF-8 terminal.

Decryption makes this user's local gpg-agent forget its cached passphrases before GPG starts, again before the entered passphrase is handed over and after GPG exits, so that a cached key cannot hide a wrong passphrase and none is left for later use. **This also clears passphrases cached for other programs, those of SSH keys held by gpg-agent included.** If a running agent cannot be cleared before decryption, nothing is decrypted. A failure afterwards is printed on stderr with a nonzero exit. In that case run `gpgconf --kill gpg-agent`. The cleanup starts no agent. It does not reach an agent on another host or reset a smartcard. Interrupting GPG while the agent is still unlocking a key can leave that passphrase cached.

Run `tungral panic` as the user who opened Grid, or as root for every user. It requests a session lock, sends cancellation requests to active prompts under that UID's private runtime directory and clears the cache of that user's gpg-agent, all in parallel within one five-second deadline. An ordinary user locks their own sessions, which needs no authorization and also works from a user service. Root locks every session and reaches the prompts under every `/run/user/UID`. Root also ends the gpg-agents of other users, after SIGHUP has made them clear their cache. The agent starts again on the next use. With `--wipe` and `--full-wipe` root ends a Grid process of this installation that did not confirm, including one with another runtime directory. A process is signalled through a descriptor after its executable, owner and start time have been checked. `users` in the report counts prompts and agents per UID, `ended` lists ended Grid processes and `unreached` what could not be listed. The search for prompts repeats until a pass finds nothing new after the lock and the agent have finished, within the same deadline. `grid_search` is `prompts_found`, `no_prompt_found` or `incomplete`, the last when a place could not be read or the search did not finish, and `null` with `--lock-only`. The default mode reports dispatch of the Grid requests without waiting for replies. `tungral panic --wipe` waits for confirmations. Each responding prompt zeroizes its buffers before acknowledging cancellation. A decryption also listens after the entry, until GPG has ended. A request then ends GPG and is acknowledged after the agent cache has been cleared. An acknowledgement covers that process, its GPG and that cache only. It does not take back plaintext already written to a terminal or file. No other unprivileged user can send a valid request. A prompt whose `XDG_RUNTIME_DIR` is set elsewhere is found through the list of listening sockets, also in another network namespace of a `tungral` process, and is asked in the same way.

Read the JSON on stdout even on a nonzero exit. `lock_accepted` says that logind took the request. `lock_confirmed` is `true` when every graphical session concerned reported `LockedHint=yes` within two seconds, `null` without a graphical session and `false` otherwise. The hint is what the desktop declares. A screen locker that never sets it leaves `false` even when it has locked, so check each desktop by eye. `gpg_agent` is `flushed`, `not_running` or `failed`, and `null` with `--lock-only`. The `requested` array lists contacted processes. Both `--wipe` and `--full-wipe` wait for `confirmed` process IDs. A refused or vanished socket whose PID is absent from a working `/proc` appears under `stale`. Other connection failures and missing or invalid required replies appear under `unconfirmed`. Any such failure, an unsafe directory, a failed flush or a rejected lock makes `ok` false and the exit code nonzero. An unconfirmed lock alone does not. Ctrl+Alt+Shift+P uses `--wipe` in the panel. Assign the command in desktop settings for a global shortcut.

`--lock-only` and `tungral-panic.service` request only the session lock and leave Grid prompts and gpg-agent alone. Nothing in this project starts that unit, and its sandbox hides `/run/user`. A trigger that should also clear runs `tungral panic --wipe` as root outside it, for example with `systemd-run`. Grid cannot retrieve data already passed to GPG or clear other processes, hibernation images or hardware keys.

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

The checks cover the visible mount at each path, `nosuid`, `nodev`, `noswap`, the size limit, owner and mode, writable persistent submounts, per-user runtime directories, the saved account, the state of `tungral-memory-wipe.service` and `tungral-volatile-home.service`, active swap and `init_on_free`. A runtime directory without `noswap` counts as a failure while swap is active. `configured` and `requested` describe the saved file only. `swap` lists each active entry with its `kind` and whether it is `persistent`. `init_on_free` is `true`, `false` or `null` when it cannot be determined. `hibernation_possible` is true when `/sys/power/state` offers `disk`, lockdown does not block it and a resume device or swap other than zram exists. Audit logs, other homes, journals and a hibernation image can persist. Avoid hibernation.

While a volatile home is mounted, the panel says that the home is temporary for this boot. Files saved there disappear.

**A boot without the requested volatile home stops before anyone can log in.** `tungral-volatile-home.service` checks `/home/USER` before `sysinit.target`. When the home is not a tmpfs with `noswap`, it prints the reason on the console and starts `emergency.target` in place of the boot, so no login prompt, user service or timer runs and nothing is written to the home on disk. This covers a saved account that no longer matches `/etc/passwd`, a failed mount and a boot generator that failed or is missing. A configuration file that is unsafe or malformed stops the boot too, because it does not tell whether a home was requested. If `emergency.target` or `emergency.service` is masked, the check holds the boot without a console. Another file system mounted below the volatile home does not stop the boot, and `amnesia status` reports it. Without a requested home, failures of the generator leave a boot that continues: it still requests the three system mounts where it can, `tungral-amnesia-degraded.service` prints the reason on the console and appears in `systemctl --failed`, and the state is `degraded`. A mount of these three that fails stops the boot in emergency mode.

To repair a stopped boot, use the first way that is available:

1. **The root account has a password.** Enter it at the emergency prompt. `tungral amnesia status` lists what is missing. Correct it, or run `tungral amnesia off` to use the home on disk, then `systemctl reboot`.
2. **The root account is locked**, as after a Debian installation without a root password. The emergency console stays closed, and pressing Enter only repeats the check. With a boot menu that can be edited, add `tungral.recovery=1` to the kernel command line for one boot. In GRUB press `e`, append it to the line that starts with `linux` and press Ctrl+X. The storage policy and the check are skipped, so this boot uses the home on disk. Log in as usual, run `sudo tungral amnesia off` and restart.
3. **A signed image whose command line cannot be edited.** Start the [recovery image](#password-protected-recovery-image). It accepts the root password or, with a locked root account, an administrator who may use sudo, and offers to withdraw the request. Prepare and test this image before you enable a volatile home on such a machine.

`tungral amnesia off --set-aside` also accepts a configuration file that Tungral did not write and renames it to `/etc/tungral/amnesia.conf.set-aside-N`. `amnesia on --home-tmpfs` warns when the root account has no usable password.

With `/usr/local` on a separate file system the shutdown unit is not yet available when the generator runs. The mounts work, but no scrub is armed and the state is `degraded`. After upgrading from v0.2.0 with volatile storage in use, reboot before relying on the status or the shutdown order.

To undo, save needed work elsewhere, run `sudo tungral amnesia off` and reboot. Select `balanced` separately to reset isolation. The recovery command line `tungral.recovery=1` skips the generator. Profile recovery alone leaves session and storage policy intact.

**An emergency shutdown loses unsaved work, also when the screen could not be locked.** Run `sudo tungral panic --full-wipe`. Starting the shutdown needs permission to manage system units and the command never asks for a password, so an account without it gets a nonzero exit and the machine stays up. Under `sudo` the Grid prompts and gpg-agents of all users are reached first. A service that runs `panic --wipe` or `--full-wipe` needs the capabilities of root for this. The shipped `tungral-panic.service` only locks.

The lock, Grid cancellation, gpg-agent flush and TPM quote are attempted first, each under a short limit. The quote gets at most five seconds, also when the device hangs. Their results are printed as one JSON line under `before_shutdown`, which can contain attestation data, so protect stdout. The command then starts the scrub service and checks that it is active. Whether the scrub then completes is known only after the next boot. No failure so far stops the shutdown. An unarmed scrub appears as `scrub_armed: false` with `scrub_error`.

The command starts `poweroff.target` with `--job-mode=replace-irreversibly`. This does not consult inhibitor locks, so a program holding a shutdown block lock cannot stop it and programs holding delay locks get no extra time. Without power the contents of the memory decay, though not at once. `--reboot` starts `reboot.target` the same way instead. A reboot can leave the memory powered, so that firmware or another operating system can read what is left in it. `--power-off` names the default. `panic` without an option, `--wipe` and `--lock-only` never shut down and refuse both options. The last JSON line reports `scrub_armed`, `shutdown_requested` and `shutdown_queued`, which is `null` when the job list could not be read. If the job cannot be confirmed, for example because `systemctl` hangs, the command also sends PID 1 the signal that starts the same target and reports `shutdown_signalled`. That is delivery of a signal, not a confirmed job. The shutdown also stops the caller, which can end the query of the job list with SIGTERM or SIGHUP after systemd has accepted the request. `shutdown_queued` is then `null` and no signal is sent. Exit status 0 means that the job is queued, or that the accepted request was followed by that stop. A nonzero exit means that the shutdown is not confirmed and the machine may stay up. Neither shows that the scrub completed.

On normal shutdown systemd unmounts the volatile paths before the armed service starts its scrub. A path that is still in use can stay mounted and keep its pages. The service tries sdmem when installed, otherwise it overwrites and zeroizes an anonymous allocation. The address-space cap is half of MemFree up to 512 MiB. Low memory, a timeout or abrupt power loss can prevent cleanup. This cannot guarantee physical RAM erasure or cold boot resistance. A scrub that runs longer than 30 seconds is ended. No raw memory devices or kexec are used.

Each run records its outcome in `/var/lib/tungral/scrub.record`, also on an ordinary shutdown, without saying why the machine went down. `tungral-scrub-record.service` moves the record of the previous boot to `/run/tungral-scrub/previous`. `amnesia status` and `doctor` show it as `previous_scrub`:

| `state` | Meaning |
| --- | --- |
| `completed` | The scrub program exited successfully. `bytes_written` is known for the built-in scrub. sdmem does not report it, so only `allocation_limit` bounds it. |
| `skipped` | Less than 16 MiB could be allocated. |
| `failed` | The scrub program or the script failed. |
| `interrupted` | A start without an end: a time limit or the shutdown cut the scrub off. |
| `no_record` | Nothing was recorded: no scrub ran, `/var/lib/tungral` was not writable or the record unit is not enabled. |
| `unknown` | A record exists and cannot be read. |

No state is a statement about memory outside the allocation of that run. The kernel flags `init_on_alloc=1` and `init_on_free=1` clear pages on allocation and release.

### Experimental workload

```sh
tungral grid decoy on
tungral grid decoy status --json
tungral grid decoy off
```

The visible `tungral-grid-decoy.service` user unit is off by default in every profile. It runs synthetic AES, ChaCha20 and Argon2id operations with random test inputs at intervals of 3–8 seconds, independently of passphrase entry or encryption. It requires cgroup v2 limits of 5% of one CPU, 64 MiB of memory and four tasks. The unit disables swap and stops after 900 seconds. Inspect `journalctl --user -u tungral-grid-decoy.service` if delegation fails.

When accessible, `package_energy_uj` is a cumulative package-wide RAPL counter that can wrap. It cannot attribute energy use to a process. Missing readings yield `energy_measured=false`. No special sensor permissions are needed. This experiment consumes power and offers no assurance of timing privacy.

## Network and radios

1. **Wi-Fi.** Review `99-tungral-wifi.conf` before copying it to `/etc/NetworkManager/conf.d/`. Explicit connection settings take precedence over these defaults. Management frame protection is optional by default, because requiring it removes plain WPA2-PSK from the offered methods. For networks known to support it, require it in the profile. The DHCP settings send no host name and derive the client identifiers and DUID from the current MAC address, so networks that register machines by name no longer do. IPv6 temporary addresses are preferred. A wired connection uses a generated MAC address that stays the same for one connection profile. Networks that register hardware addresses, such as 802.1X exceptions, DHCP reservations or port security, need the old address: run `nmcli connection modify UUID ethernet.cloned-mac-address permanent` for that profile. `sudo tungral wifi --uuid UUID` shows what would change on one saved profile, and `--commit` applies it. A personal profile (`wpa-psk` or `sae`) moves to SAE with required PMF, RSN, CCMP, a random MAC address, power saving and WPS off. A network without WPA3 no longer accepts it. An enterprise profile keeps its key management and gets required PMF and RSN, `wpa-eap` also CCMP only, `wpa-eap-suite-b-192` keeps its GCMP-256 ciphers. With required PMF NetworkManager offers only SHA-256 and FT key management for `wpa-eap`, so a WPA2-Enterprise network that has only the SHA-1 method no longer accepts the profile. Its MAC address setting stays. Open, OWE, WEP and LEAP profiles are refused. Before the change the previous values of the changed settings, never a key, identity or network name, are saved in `/var/lib/tungral/wifi`, readable by root only. A change that fails or reads back differently is undone. `sudo tungral wifi --uuid UUID --undo` puts the values back, except for settings that were changed since, which it names. NetworkManager keeps the stored passphrase. Other profiles are unaffected. `sudo tungral wifi --uuid UUID --verify` asks `wpa_supplicant` what the running association negotiated and passes only for SAE, or 802.1X on an enterprise profile, with PMF and CCMP or GCMP. A profile that is not connected or a source that cannot be read is unknown, not passed. `--verify --reconnect` activates the profile first, which interrupts the network. Check the randomized MAC independently.
2. The resolved template selects Quad9, DNSSEC and strict DNS over TLS. Adapt the resolver address and TLS name. Install under `/etc/systemd/resolved.conf.d/`, check the distribution's resolv.conf link and disable automatic DHCP DNS on the protected connection. Confirm `resolvectl status` and name resolution after reload.
3. Validate with `sudo tungral firewall`. From a local console, `sudo tungral firewall --commit` loads the rules into `inet tungral`. SSH, HTTP and other unlisted traffic may stop. See [remote logins and trials](#firewall-policy). Check `sudo nft list table inet tungral`. Remove the table with `sudo nft delete table inet tungral`. [Firewall policy](#firewall-policy) describes the sets, time synchronisation, updates, persistence and captive portals. The `--tunnel` variant expects an existing `wg0` and WireGuard transport on UDP 51820 with mark `0xca6c`. Check `wg show`, and test loss of the tunnel on a disposable installation.
4. WIDS needs dumpcap, TShark, setpriv and a dedicated monitor interface. Create `/etc/tungral/wids.json` from trusted values using the synthetic `configs/wids.json` format. Supply a hex SSID, BSSIDs, the frequency or a list of frequencies for dual-band and mesh networks (`"frequency_mhz": [2412, 5180]`), the AKM suites, gateway and DHCP server. The `akm` field accepts one suite or, for an access point in transition mode, the list of all suites it announces (`["psk", "sae"]`), and the announced set must equal it. A suite is a decimal number (0–255), a decimal string or a case-insensitive name such as `sae`, `ft-sae`, `psk`, `eap` or `owe`. For example, `"sae"` matches TShark type 8. Unknown names in the baseline are rejected. A network with the baseline SSID, or a listed BSSID with a hidden SSID, that announces another set, none, only WPA or no security triggers a security-change alert, or unknown-bssid for an unlisted address. Moving between listed access points raises no alert. Deauthentication and disassociation frames count when the BSSID, sender or receiver is listed. Start one instance per interface with `sudo systemctl start tungral-wids@mon0.service`, substituting your interface. An interface name with `-` needs `systemd-escape --template=tungral-wids@.service NAME`. After a suspend, evidence from before it reads as `starting` until the reader reports again. `tungral status` lists each instance under `wids` with its counters and ages, and `wids_status` is the worst of their states: `unconfigured`, `inactive`, `starting`, `no_recent_frames` (the reader reports, but no frame arrived for 30 seconds), `monitoring`, `failed` (the unit failed, the reader stopped reporting for 15 seconds, or its evidence is unreadable or from another boot) and `unknown`. The evidence in `/run/tungral-wids/INTERFACE/` holds counters, the last event name and times, no frame contents. After changing the baseline, restart the instance. Encrypted 802.11 traffic may hide ARP and DHCP. Alerts are passive.
5. BlueZ reads `/etc/bluetooth/main.conf` only, never a drop-in directory. Merge `configs/bluetooth/tungral.main.conf.fragment` into that file, keep vendor settings and restart `bluetooth.service`. `tungral doctor` warns when `main.conf` lacks a setting of the fragment or when `main.conf.d` holds files. `SecureConnections=only` rejects many headsets, mice and keyboards. Keep a wired keyboard at hand, and set it to `on` if a needed device cannot connect. `tungral radio bluetooth off` also sets the rfkill block, which is restored after a reboot, and `on` removes it. Put one trusted address per line in `/etc/tungral/bluetooth.allow` and run `tungral bluetooth-watch`. It warns on unknown connections and exits after switching off an idle controller. A connection resets the timer, and so does a BlueZ that does not answer, for instance during a restart of `bluetooth.service`; after 60 seconds without an answer the watch ends with an error. Pairing depends on the selected BlueZ agent.
6. Supply decoded modem fields locally as shown below. Use a SIM PIN and trusted APN. `cell-check` names warning signs in one observation and cannot identify a rogue base station. An empty list is no evidence that the network is genuine.
7. `tungral radio KIND on|off` covers `wlan`, `wwan`, `bluetooth`, `nfc`, `uwb` and `gps` through their rfkill switches. It refuses a kind without a switch (except `off` for `wlan`, `wwan` and `bluetooth`, which NetworkManager and BlueZ also control) and `on` while a hardware switch or the firmware holds a hard block. Receivers without a switch, such as many USB or serial GNSS receivers and the receiver inside a modem, are not controlled, and other radios (for example FM, Zigbee or SDR hardware) are not covered. `tungral status` reports per kind under `radios`: `state` (`on` when a switch is unblocked, `off` when all are blocked, `no_switch`, `absent`, `unknown`), `present`, `switch`, `soft_blocked`, `hard_blocked`, `powered` (from NetworkManager or BlueZ) and the `reason` of a missing value.

```sh
echo '{"previous_generation":4,"generation":2,"null_cipher":false,"identity_before_auth":false,"known_plmn":true}' | tungral cell-check
```

## Firewall policy

Both rulesets drop input, forwarded and output traffic unless a rule accepts it.

**Containers, virtual machines and hotspots.** Forwarded traffic is dropped, so their networking stops until an interface is opted in. `firewall --commit` prints a notice when forwarding is on or a bridge exists. Add the local bridge or hotspot interface, never the uplink:

```sh
sudo nft add element inet tungral forward_from '{ "virbr0" }'
```

A listed interface may use DHCP and DNS served by this host, and its forwarded traffic meets the same destination rules as the host: HTTPS, DNS over TLS, QUIC and WireGuard, but no port 53. Traffic between listed interfaces stays on the machine and is accepted. Under the tunnel policy forwarded traffic leaves through `wg0` only.

**Time.** `firewall --commit` fills `time_uids` with the accounts `systemd-timesync`, `_chrony` and `ntpsec` that exist, and only they may send UDP 123. ntpsec opens its socket before it drops root, so with that account present root may also send UDP 123 from source port 123, which takes privileges to bind. Under the tunnel policy this traffic leaves outside the tunnel. Name resolution over TLS needs a correct clock, so set literal addresses with `NTP=` in `/etc/systemd/timesyncd.conf.d/`.

**Updates.** Port 80 stays closed. `firewall --commit` refuses when an enabled apt source uses plain HTTP, or a source file cannot be read or parsed. Change the sources to `https://`, or pass `--allow-blocked-sources`.

**Persistence.** `sudo tungral firewall --commit --persist` (with `--tunnel` for that policy) writes the policy and the members of `offline_uids`, `forward_from` and `time_uids` to `/etc/tungral/firewall.nft` and enables `tungral-firewall.service`, which loads it before the network starts. Repeat the command after changing a set. `doctor` warns when the loaded and saved policies differ, when one is missing and when the unit failed. If the saved file does not load, the unit fails and loads `closed.nft` instead, which allows loopback only. Repair or remove the saved policy, then commit again. `sudo tungral firewall --no-persist` removes the file and disables the unit. The installer enables nothing.

**Remote logins and trials.** The policy drops the replies to logins from the network. `--commit` refuses when a server of a remote login or session (OpenSSH, Dropbear, mosh, telnet, Cockpit, Shell In A Box, xrdp, TigerVNC, TightVNC or NX) is among its parent processes, the SSH variables are set, logind marks the session as remote, or a desktop sharing program such as x11vnc, wayvnc, GNOME Remote Desktop or KRdp has a TCP connection. It also refuses when it cannot trace the command to a local login, as under `run0`, `tmux` or without a session, while any remote session is open or logind does not answer. `--allow-remote` overrides this. `sudo tungral firewall --commit --trial MINUTES` (1 to 60, with `--tunnel` for that policy, not with `--persist`) loads the policy for a limited time. A transient timer, `tungral-firewall-trial.timer`, is scheduled first, also when the caller dies, and puts back the earlier table, or removes the table when there was none. Without the timer nothing is loaded. The command then prints a code. Typing it keeps the rules, which a caller who is cut off never sees. `sudo systemctl start tungral-firewall-trial.service` ends a trial at once. A reboot ends it too, because the loaded rules do not survive it. The restored table has no portal exception, and `offline_uids` holds exactly the recorded accounts, so `--offline` and `--online` during a trial keep their effect. When the record cannot be read, the accounts of both tables stay. While accounts are offline and the earlier table has no such set, the saved policy is loaded instead. Starting, restarting or reloading `tungral-firewall.service`, or its closed fallback, ends the trial and leaves what the unit loaded. `--no-persist` does not change what a trial restores.

**Offline accounts.** `sudo tungral firewall --offline USER` takes one account off the network and `--online USER` brings it back. It needs a loaded and saved policy and `ss` from the `iproute2` package. The set `offline_uids` holds the account and its subordinate UID ranges as `getsubids` reports them, and drops all their IP packets, those to loopback included. Their open TCP and UDP sockets are destroyed, so nothing more arrives either. The command changes nothing while processes run under the account's subordinate UIDs, such as rootless containers, because they would keep reaching local Unix sockets. It lists them: stop the containers, or end all sessions of the account with `loginctl terminate-user USER`. It checks again after the change and rolls back if one appeared. `doctor` lists any that appear later by another way. `--online` also takes the numeric UID of a deleted account, and `doctor` names such UIDs and changed ranges. As a result, so the resolver stub and local proxies on TCP or UDP are unreachable. For services that would act for it, the command also denies the account on the system bus (`resolve1`, Avahi, PackageKit, fwupd, GeoClue, the Flatpak system helper), denies it the socket directories of resolved, Avahi, nscd and CUPS, and denies it `newuidmap`, `newgidmap`, `sendmail`, `postdrop` and `exim4`. Without the two mapping helpers it cannot create sockets under subordinate UIDs, and rootless containers stop working for it. All files and the live set change as one and roll back together. End the account's sessions afterwards, so that no process keeps a connection it opened before. Accounts in the groups `debian-tor`, `docker`, `libvirt`, `incus`, `incus-admin` or `lxd` are refused until removed, because those daemons reach the network for their members. `--no-persist` is refused while an account is offline.

**Captive portals.** `sudo tungral firewall --portal wlan0 [--minutes N]` opens DNS on port 53, HTTP and HTTPS on one interface for 10 minutes, at most 30. The kernel removes the exception, and it is never saved. With `systemd-resolved` running, encrypted DNS and DNSSEC are switched off on that link for the same time and its names go to the servers of that network. A transient timer, scheduled before the change, restores the earlier settings of the link, also when the command was killed. A reboot drops them. Under the tunnel policy this traffic leaves outside the tunnel.

## Boot and devices

Install cryptsetup-bin, systemd-ukify, systemd-boot-efi and sbsigntool. Prepare a read-only filesystem image aligned to 4096 bytes. Include the verity generator in the initrd and plan separate writable storage. Build metadata with `scripts/build-verity.sh root.img verity`.

The builder accepts these words in the root command line file: `root=/dev/mapper/root`, `roothash=`, `ro`, `rootflags=`, `rootfstype=`, `rootwait`, `rootdelay=`, `systemd.verity_*`, `rd.luks.*`, `rd.lvm.lv=`, `rd.lvm.vg=`, `rd.timeout=` with a positive number and `quiet`. Anything else, for example a serial console, needs `--unlisted-argument ARG` on `build-uki.sh`, once per word. `tungral apply --prepare-uki` takes the same option. Words that open a shell, run other programs, switch a protection off or repeat a key of the baseline are refused either way, and so are quotes and backslashes.

The builder lists the initrd with `lsinitramfs` or `lsinitrd` and refuses one without `systemd-veritysetup` and its generator, because such an initrd ignores `roothash=` and mounts the root unverified. Debian's `initramfs-tools` has no verity support. Install `dracut` and `systemd-cryptsetup`, which carries `systemd-veritysetup`, set `add_dracutmodules+=" systemd-veritysetup "` in a file under `/etc/dracut.conf.d` and rebuild the initrd.

A failed boot opens no initramfs shell. `panic=0` makes `initramfs-tools` halt where it would drop to a shell, and `rd.shell=0 rd.emergency=halt` do the same for dracut. The message before the halt can still announce a shell. dracut waits without limit for a verity root that is missing or fails verification: the machine does not boot and offers no shell, but it also does not halt. To end that wait, add `rd.timeout=300` to the root command line file. dracut then gives up on a missing device after that many seconds and halts. The limit also ends a disk passphrase prompt that is left that long, so it is not part of the baseline. `panic=0` also keeps a machine stopped after a kernel panic. Power it off by hand, then select the recovery image or an earlier signed entry. If neither starts, repair needs trusted external media.

The verity root is read-only. `/var/log`, `/var/tmp`, `/tmp`, `/var/lib/systemd` and `/var/lib/tungral` need their own writable storage, otherwise `systemd-logind` does not start.

`tungral doctor` keeps three kinds of boot evidence apart. `boot.running` describes the running system, including the image path and partition that the loader and stub report in their EFI variables. `boot.uki_file` checks one file, selected with `--uki`, and says in `booted_image` whether it is the booted one: `yes` needs the same partition and path, the same command line and kernel release, and a file not written since this boot. It is `no` when one of the first four differs and `unknown` otherwise, for example without the EFI variables or when add-ons extended the command line. When the stub measured into PCR 11 and a TPM is readable, `content` compares that register with the value that the sections of the file and the boot phases give, as systemd 257 extends them: `matches` answers `yes` and `differs` answers `no`, whatever the path says. Otherwise `content` is `not_compared` with the reason. The stub itself and the signature are not part of PCR 11. `boot.verity_tree` is `not_requested` without `--image`, else `verified`, `failed` or `not_possible` with the reason. A warning names a failed or impossible check and missing evidence.

A kernel update from apt does not reach an image built by hand. `tungral doctor` warns when the running kernel is not the newest installed one. Rebuild the root image, initrd and UKI, test them, then retire the old images.

Before signing, add the correct device identifiers to `verity/cmdline-root`. Depending on the initrd, these may include `systemd.verity_root_data=`, `systemd.verity_root_hash=` and `root=/dev/mapper/root`. Review the complete kernel command line and use a protected signing environment.

```sh
tungral apply --profile balanced --prepare-uki "$KERNEL" "$INITRD" verity/cmdline-root "$KEY" "$CERT" system.efi
sbverify --cert "$CERT" system.efi
```

This invokes the installed `build-uki.sh`. From a source checkout use `scripts/build-uki.sh` with the same six paths. The selected profile name is validated. Boot flags are common to all profiles. The command builds a local image only and cannot be combined with `--commit`. Deploy the image, hash tree and UEFI entry using the procedure for your storage and firmware. Keep a second working signed entry. After reboot check `veritysetup status root`, `findmnt /` and the audit. Merge `hardening.config` with the kernel configuration separately. Review CPU mitigations, SMT and IOMMU for your platform.

`tungral audit` passes `secure-boot` only when `SecureBoot` is 1, `SetupMode` is 0 and the Platform Key does not name a published test subject (`DO NOT TRUST` or `DO NOT SHIP`). The observation shows each part. A test key in firmware lets anyone who holds its published private half sign boot code, so replace it with your own key. `cpu-vulnerabilities` fails when a file under `/sys/devices/system/cpu/vulnerabilities` reports `Vulnerable` or a state the kernel does not know, and names the files. Some states, such as `Unknown: No mitigations` on older processors, cannot be fixed by configuration. Mitigation parameters in the command line do not pass while `mitigations=off`, `nopti`, `nospectre_v2` or `nospec_store_bypass_disable` overrides them.

### Own Secure Boot keys

While the firmware trusts the distribution's and Microsoft's certificates, the signed shim and GRUB chain still boots, with any command line and an unsigned initrd. To allow only your images:

1. Save the present variables with `efi-readvar -v PK -o PK.esl`, and the same for `KEK`, `db` and `dbx` (package `efitools`). Confirm in the firmware setup that factory keys can be restored.
2. Create your own PK, KEK and db keys on the signing station. Sign the normal image, the recovery image and your rescue media with the db key.
3. Put the firmware into setup mode and enroll only your certificates, PK last, through the firmware setup or with `cert-to-efi-sig-list`, `sign-efi-sig-list` and `efi-updatevar`.
4. Boot the normal and the recovery entry, remove the GRUB and shim entries, set a firmware password and disable boot from removable media.

The risks: graphics, storage or network option ROMs signed by Microsoft stop running, which can leave no display and no way into setup; firmware and `dbx` updates may need keys that you removed; a lost private key means no new images. The way back is the firmware's restore of factory keys or its setup mode. Do not proceed on a machine that offers neither.

### Retiring old images

Every image that a db key ever signed stays bootable, recovery images included. Deleting a file from the EFI system partition does not revoke it, because anyone with write access can copy it back. After testing the replacement, either add the old image's hash to `dbx` (`hash-to-efi-sig-list old.efi old.esl`, `sign-efi-sig-list -a -k KEK.key -c KEK.crt dbx old.esl old.auth`, `efi-updatevar -a -f old.auth dbx`), or replace the db certificate and re-sign the images that stay. `dbx` has limited space. Never revoke the only image that boots.

Enable IOMMU in firmware and review Thunderbolt PCIe tunneling. Review `usbguard generate-policy` on trusted devices and place approved entries before the final block rule. An empty allowlist can disable your keyboard. Review the [AppArmor deployment procedure](#apparmor-profiles) separately.

## Local attestation and integrity

On a trusted host provision and verify a TPM 2.0 attestation key at a free persistent handle `0x81010002`. Never overwrite an existing handle. The quote must work without interactive PIN entry. Verify device ownership and key provenance during enrollment. Collect the approved state in a new directory, with a reboot of the same image between the two steps. Sign on a separate station after independently checking the key and measurements.

```sh
sudo tungral attest --baseline "$PWD/baseline"
sudo reboot
sudo tungral attest --baseline "$PWD/baseline"
gpg --local-user "$SIGNING_KEY" --detach-sign baseline/manifest
gpg --export "$SIGNING_KEY" > baseline/trusted.gpg
```

The baseline covers PCRs 0, 2, 4, 7, 11 and 12, and also 13 (system extensions that the stub loads) and 15 (volume keys and machine identity) if each gave the same value in both boots. `pcr.list` records the selection and the signed manifest includes it, so it cannot be changed or removed without a new signature. A baseline without `pcr.list` keeps verifying the first six registers only, and `tungral doctor` recommends a new one.

Install `ak.pem`, `pcr.bin`, `pcr.list`, `manifest`, `manifest.sig` and `trusted.gpg` in `/etc/tungral/trust` with administrative write access only, readable by all (mode 0644). The service needs read access, the tss group, gpgv and tpm2-tools. It uses the TPM with the lowest number, `/dev/tpmrmN` or else `/dev/tpmN`. Normally that is number 0. After a driver unbind and bind the kernel can give the same TPM number 1, because a holder of the removed device such as IMA keeps number 0. The earlier result is not carried over to the new path. Run `tungral attest`, then `sudo systemctl enable --now tungral-attest.timer`. The service replaces its runtime result on each check. Hardware status is `valid`, `failed`, `stale` or `unavailable`. A missing device, a missing record or a device path mismatch yields `unavailable`. A manual check does not update the service cache.

The record names the device instance that gave the quote (device number and inode of the node in `/dev`, inode of its directory under `/sys/class`), the boot ID, and the time since boot including suspend. It reads `stale` when the device was removed and added again at the same path, for example after a driver unbind or module reload, when it is older than 65 minutes, which setting the clock back does not extend, or when the system was suspended after the quote. A resume restores the TPM without measuring the platform again and leaves time in which hardware can be exchanged, so a result from before a suspend says nothing about the state after it. Enabling the timer also enables `tungral-attest-resume.service`, which requests a new quote after `systemctl suspend` or a suspend through logind. A write to `/sys/power/state` passes by systemd, so the result then stays `stale` until the hourly run. The installer enables this unit on a running system whose timer is already enabled.

On a dm-verity root, a baseline copied into the root image changes the root hash and with it PCR 4 and 11, so it could never match the image that holds it. Keep `trusted.gpg` in `/etc/tungral/trust` inside the image and make the other five files symlinks to a writable volume. Their signature is checked against the key in the image. If `/etc/tungral` itself is a writable mount, bind mount the image's trust directory over `/etc/tungral/trust`.

The service runs as the `tungral-attest` system account from `/usr/lib/sysusers.d/tungral.conf`, with `tss` as a supplementary group for `/dev/tpmrm0`. The trust files must be readable by this account. The result in `/run/tungral-attest/status.json` holds the state and the device path and is readable by every local user, so the `tungral` monitor account and `tungral status` can use it. When upgrading from v0.2.0, the installer creates the account and removes the runtime directory that the dynamic user left, so run `sudo systemctl daemon-reload` and the result reads `unavailable` until the next timer run. Without that removal systemd keeps the directory owned by `nobody`, which lets any process of that account replace the result until a reboot. If you copy the files by another route, run `sudo systemd-sysusers /usr/lib/sysusers.d/tungral.conf`, remove `/run/tungral-attest` and `/run/private/tungral-attest`, and reload systemd.

With no hardware TPM, developer sessions can still run. For an explicit simulator test, provision a separate swtpm socket and test trust directory. Use `tungral attest --swtpm /absolute/test.sock --trust /absolute/test-baseline` or run `tests/integration/swtpm.sh /usr/local/bin/tungral` for a disposable fixture. The socket directory must be writable. The separate `SOCKET.tungral.json` report always has state `simulated` and a boolean `verified` for the quote result. The hardware cache stays separate. CLI and D-Bus status check the current device instance, boot, suspend time and age on every read. Hardware verification never silently switches to the emulator.

Local attestation runs after boot. Enforcing PCR policy at boot requires separately configured disk unlocking. Firmware, UKI or initrd updates may require a new independently approved baseline.

## BPF LSM policy

The default `tungral-lsm.service` needs a built object and loader, kernel BTF and an active BPF LSM. Live installation requires both BPF build products and enables and restarts the unit on a running systemd host. Otherwise protection can be absent. Verify `systemctl status tungral-lsm` and the current mode in `tungral doctor`. The service and loader both default to `enforce`. Live installation over a loader that pinned nothing pins a set before the restart, so the upgrade has no gap. The loader requires `bpf` on the list in `/sys/kernel/security/lsm`, because hooks attach without it and never run. It checks hook signatures and freezes a read-only policy map before attachment. After attaching it opens a file, creates a socket, makes a BPF call and runs a ptrace access check against a child, and requires the four matching counters to rise. It signals systemd readiness only after this test. Every hook preserves an earlier refusal. Only operations reaching these hooks contribute to the counters.

| Hook | Monitor | Enforce |
| --- | --- | --- |
| `bpf` | Count calls | Also return `-EPERM` for `BPF_PROG_LOAD` by a nonzero real UID |
| `ptrace_access_check` | Count checks | Also return `-EPERM` for `PTRACE_MODE_ATTACH` checks by a nonzero real UID |
| `bprm_check_security` | Count selected executions, optionally deny with exec-policy | Count only |
| `file_open`, `socket_post_create`, `sb_mount`, `kernel_read_file` | Count events | Count events only |

Enforcement is system-wide. It can disrupt debuggers, process inspection, crash handlers and non-root loaders that have capabilities. The attach check also covers other kernel operations using the same mode. Read-mode ptrace checks and other BPF commands receive no additional denial.

By default callers with real UID 0 are exempt from both denials. systemd loads BPF programs as root for device and address rules of its units, so a denial for root would disable those rules. A process that gained root can therefore load BPF programs, attach to any process and detach the hooks. The UID is the one outside user namespaces, so root inside a user namespace of an ordinary account is not exempt. Treat the policy as a barrier for programs of ordinary accounts, not as a defense against a compromised root account. Lockdown, Secure Boot and module signatures limit what root can do to the kernel and are checked separately.

This policy does not revoke existing programs or tracing sessions. Validate compatibility before enabling it.

For deliberate diagnostic monitoring use `sudo systemctl edit tungral-lsm.service` and add this override.

```ini
[Service]
Environment=TUNGRAL_LSM_MODE=monitor
```

Restart with `sudo systemctl restart tungral-lsm.service` and inspect `/run/tungral-lsm/status.json` for `mode`, `denied_bpf_load` and `denied_ptrace_attach`. The loader publishes totals every five seconds. The daemon accepts reports up to 15 seconds old. A report that cannot be written leaves the hooks attached, and the journal records the failure and the recovery once. Remove the monitoring override and restart to restore enforcement. Each start resets counters.

The loader pins the seven links and the policy map in `/sys/fs/bpf/tungral`, a directory only root can read. The kernel keeps enforcing after a crash, SIGKILL, `systemctl restart` or `systemctl stop`. A starting loader attaches and tests its own set, pins it and only then removes the older sets, so there is no moment without hooks. A failed start leaves the older set in place with its mode. A start in monitor mode replaces an enforcing set and writes that to the journal. The unit starts before `sysinit.target`, ahead of logins. Lingering user managers and `cron` jobs, `@reboot` included, start after it. System generators run before any unit, as root, which the policy does not restrict. This is an order, not a dependency: when the loader fails to start, those services start without the hooks. Exit status 78 marks a configuration error that a restart cannot clear: `bpf` missing from the active list, missing or unsupported BTF, an unknown mode or wrong arguments. The unit is then `failed` and listed by `systemctl --failed`. Add `bpf` to the `lsm=` kernel argument, keeping the other entries of the current list, if it is missing. Pins do not survive a reboot.

After any other failure systemd starts the loader again, after one second and then at growing intervals of up to one minute, without a limit. A start limit would leave a boot without hooks after a passing shortage, and pinned hooks enforce whether the loader runs or not. Between attempts the unit is `activating` with the substate `auto-restart`, which `systemctl --failed` does not list. `tungral doctor` warns that the loader keeps failing, `systemctl list-units --state=activating` lists the unit and the `TG-LSM-01` row fails. A boot goes on meanwhile: the console shows `Failed to start tungral-lsm.service` for each attempt, logins are permitted and nothing is enforced until an attempt succeeds, which needs no action once the cause is gone. The interval grows with the number of automatic restarts since the unit was last started by hand or at boot. The loader also tells the systemd watchdog after each pass of its five second loop. One that is silent for 30 seconds is killed and started again. A report that cannot be written does not count against this.

A machine whose policy cannot be loaded keeps booting, whether `bpf` is missing from the `lsm=` list, the object file is damaged or the loader keeps failing. When a failed attempt leaves no enforcing set, the unit writes one line per boot to the kernel log, which reaches every console also with `quiet`: `tungral: the BPF LSM is not enforced on this boot. Run: tungral doctor`. It also appears in `journalctl -k`. `tungral status` and `tungral doctor` then report `lsm_state` as `degraded`, with the reasons in `lsm_issues`. The line is not written for a loader that fails while an enforcing set stays pinned.

`lsm_state` is one of `enforced` (the pinned links enforce and `bpf` is active), `monitor`, `not_installed`, `degraded` (installed and shown not to enforce) and `unknown` (installed and not decidable, for example an ordinary user while the loader is active: run the command as root). The panel shows `degraded` with its reasons. The daemon cannot read the pins or the unit, so its report never says `enforced`. It says `degraded` when `bpf` is not active, or when a failed loader left no current report. `lsm_scope` states whom the set restricts: it denies BPF loads and ptrace attach for nonzero real UIDs, and root is not restricted. The state does not change the exit status of `status` or `doctor`. `TG-LSM-01` passes for `enforced`, is unknown for `unknown` and fails for the other states.

To remove the hooks, stop the loader and detach as root. The loader refuses to detach while another loader runs. Without `disable` the next boot attaches them again.

```sh
sudo systemctl disable --now tungral-lsm.service
sudo /usr/local/libexec/tungral/tungral-monitor --detach
```

`sudo systemctl enable --now tungral-lsm.service` restores enforcement. `sudo /usr/local/libexec/tungral/tungral-monitor --verify` reports what the kernel holds: `enforce`, `monitor`, `partial`, `foreign` or `absent`. `tungral doctor` shows the same value as `lsm_pins` and the unit's `ActiveState` as `lsm_unit`. It also reports `lsm_service` (active state, substate, result and number of restarts), `lsm_sample_age_seconds` (the age of the last report, however old, or null when there is none) and `lsm_mode` (the mode that report names). `tungral status` carries the same fields, and the `TG-LSM-01` evidence names them `unit_state`, `service`, `sample_age_seconds`, `mode` and `pins`. The D-Bus report has the report, its age and its mode: the daemon is not allowed to query the unit or the pins. A null value means that it could not be read or that there is none. `TG-LSM-01` passes only with an enforcing pinned set and `bpf` active. Both need root to read the pins. Without root they report enforcement as unconfirmed, unless other evidence already shows that nothing is enforced or denied. A stale report or a stopped loader is named separately, since counters then stop while the hooks stay.

## File integrity

For independent file checks, prepare `/etc/tungral/integrity` with `trusted.gpg`, `files.sha256` listing absolute paths and `files.sha256.sig`. Grant the service read access, enable `tungral-integrity.timer` and inspect `journalctl -u tungral-integrity`. Use `systemctl disable --now` on the relevant timer to stop scheduled checks.

## Doctor and audit coverage

Run `sudo tungral doctor` for live evidence. Use `--uki FILE --cert CERT --verity TREE --image IMAGE` to inspect specific artifacts. Missing tools or inaccessible files can yield null values. A read-only root on a direct CRYPT-VERITY mapping is a heuristic. The detached tree needs a unique SHA-256 `roothash` on the running command line and a supplied image for verification. A separate tree may be absent with embedded metadata. A listed signature and UKI sections establish structure. Only `--cert` checks a supplied certificate. Independently confirm the booted image and firmware trust. Missing root protection raises a high-risk warning without blocking login. Secure Boot, requested lockdown and active lockdown are separate fields.

`tungral status` and `tungral doctor` keep every reading that can be made. `errors` names each check that could not be made with its reason, `timed_out` among them, and the exit status is then 3 instead of 0. Values that only root can read stay null or unknown for another account and do not count. The helper programs of one report share 6 seconds, at most 3 for each, and one that starts after that time is used up still gets half a second. A program that ran out of time once is not started again in the same report. The gVisor launch check (75 seconds) and the dm-verity tree check (30 minutes) have their own limits. A helper that does not end is killed with its process group. An invalid `/etc/tungral/active` shows as the profile `invalid` with the reason. Launches are refused, the radio monitor does not judge deauthentication rates and `bluetooth-watch` reports connections without switching the controller off, until the file is valid again.

TPM version, driver and firmware description come from sysfs and do not prove a trusted TPM. The hardware result requires a current matching device and recent verification. Session discovery lists the sessions with `loginctl` and reads their types in one call. Incomplete results can be unknown. Run the [physical checklist](../tests/hardware/README.md) before rollout.

`sudo tungral audit --cis --stig` returns JSON. Add `--markdown` for a table of the same rows or `--strict` to fail on an incomplete kernel score or a selected row that is `fail` or `unknown`. `scripts/audit.sh` forwards the same options. A row is `unknown` when a reading it needs is missing, for instance without root, without securityfs, `nft` or systemd, or when `sshd -T` does not run. The local TG IDs name topics. No item of the CIS Debian Linux 13 Benchmark or of a DISA STIG was checked, and each mapping says so. The NIST SP 800-53 identifiers name the related control. No benchmark conformance or certification is asserted.

The account database rows cover `/etc`, `passwd`, `shadow`, `group` and `gshadow` with their POSIX ACLs. An ACL entry that lets another account read a password file fails although the mode looks safe. The SSH row asks `sshd -T` for the global settings, for root and for one local account, with the `-f` and `-o` arguments of a running server and of `SSHD_OPTS` in `/etc/default/ssh`, also for a server that is stopped or socket activated, fails on a permissive `Match` block and is `unknown` while the files are newer than the server has read. The firewall row loads the shipped `tungral` and `tunnel` policies in an empty network namespace and requires the loaded table to have the same objects and rules. Set members such as opted-in interfaces are not compared. Rules of your own in the table make the row fail, also when they are saved.

| Controls | Evidence | Gaps |
| --- | --- | --- |
| TG-kernel.*, TG-net.*, TG-fs.*, TG-vm.* | Fifteen live sysctls compared to the compiled baseline, stricter values accepted | Persistence requires review, see `doctor` |
| TG-AA-01, TG-LSM-01, TG-SERVICE-01 | Enforcing profiles and process labels of the installed programs, enforcing pinned LSM set with `bpf` active, active daemon and systemd properties | Profile contents, processes started later and hooks after the loader's own test |
| TG-/etc/*, TG-mount-* | Owner, type and permission masks for three account files and nodev/nosuid on three temporary mounts | ACLs, other filesystems and mount namespaces |
| TG-FW-01, TG-SSH-01 | Both live nftables chain policies and effective SSH root and empty-password settings | Rule order and SSH Match contexts require separate tests |
| TG-TPM-01 and boot checks | Matching fresh hardware status, lockdown, UEFI flag, root mapping and active LSM list | Firmware ownership, enrollment and offline verification |

Use an administrative console for full visibility. The absence of sshd is inapplicable. Failed access or missing evidence for other checks scores as a failure. Review each row's `severity`, `status` and `evidence`. Optional exclusions such as skipping system profiles can deliberately leave a failed row.

## Temporary directories and startup files

Run `sudo tungral mount-policy --commit` from a local console. The command keeps Debian's existing tmp.mount and overlays each directory with a restricted bind mount for this boot. Check `--status` and use `--rollback` to remove only recorded mount IDs. The state is `active` when all three directories are restricted, `incomplete` when only some are and `off` when none is. Close busy files first. A reboot clears all layers. Run before starting user sessions. Review nested mounts first.

Package hooks may need executable scratch space. For trusted maintenance use a private mount namespace, for example `sudo systemd-run --wait --pipe --collect -p TemporaryFileSystem=/var/tmp:rw,nosuid,nodev,mode=1777 -E TMPDIR=/var/tmp /usr/sbin/update-initramfs -u`. Check free RAM first. The same arrangement can run apt-get upgrade or dkms autoinstall. Review hooks that use a fixed /tmp path separately.

`sudo tungral autostart baseline` previews an inventory. Add `--commit` after reviewing the account. Use `--user NAME` at a root console. Compare with `verify` (nonzero on changes) or `diff`. Review the changes before `rollback --commit` removes the reference. Only the root-owned reference under /var/lib/tungral changes. Limits are 4,096 entries, 4 MiB per file and 64 MiB total. Links are fingerprinted without reading their targets.

The inventory includes .bashrc, .bash_profile, .bash_login, .profile, .zshrc, .zshenv, .xsessionrc, .config/environment.d, .config/autostart, .config/systemd/user, .local/bin and .local/share/applications. Review new entries against the previous reference before replacing it. Uninstall restores the recorded mount layers before removing the CLI. A busy mount or changed layer stops the removal so that you can resolve the conflict and retry.

## Execution alerts

The sleepable bprm_check_security hook resolves each executable in the task's mount namespace. For nonzero real UIDs it counts attempts in /tmp, /var/tmp, /dev/shm, /home/NAME/Downloads, .local/bin, .config/autostart, .config/systemd/user, .config/environment.d, .local/share/applications and the inventoried shell startup files. If the kernel cannot resolve an executable path within the 320-byte buffer, alert mode increments `exec_unresolved` and allows it. Block mode also increments `exec_denied` and refuses execution. This can affect long paths in legitimate build trees. A Tungral project mounted at /work has a different visible path. The native sandbox also denies execution in its private /tmp. No filename or argument is logged. The aggregate counters have constant size. Check status and doctor for attempts since the last loader start.

Preview with `tungral exec-policy`. Use `sudo tungral exec-policy --commit` only with an enforcing loader. The runtime override restarts that loader and checks its pinned policy. Use `sudo tungral exec-policy --rollback` before switching to monitor mode. Reboot also clears the override. An unknown result means the policy could not be verified. Test downloaded installers from a reviewed location.

## Offline menu entries

Use `sudo tungral wrappers install --commit` to add separate menu entries in /usr/local/share/applications for three command-line clients. The menu excludes graphical browsers and mail clients. If an earlier installation created these shortcuts, run `sudo tungral wrappers remove --commit` before reinstalling. This removes only unchanged templates. The entries run the named installed wrapper with a fixed program, using the existing tinfoil-max sandbox. Startup failures go to the terminal. Use `tungral wrappers status` in the relevant session for file comparisons and a sandbox probe. A matching entry alone says nothing about whether an application starts. `sudo tungral wrappers remove --commit` preserves edited entries. Existing desktop and protocol handlers stay unchanged.

These shortcuts cannot provide interactive GUI browsing or mail. The sandbox does not export the display, desktop bus, a writable downloads directory or network access. The entries take no URL or file parameters. Do not select them as MIME handlers. Inspect files only in a dedicated project directory with `sandbox run --project`.

## Session labels

Keep an authenticated recovery console open outside the desktop and save work. Run `sudo tungral session-armor complain --commit`. This applies only to new user managers and to desktops launched by the login account with `tungral session-armor desktop -- /usr/bin/gnome-session` or another absolute session command. Use it as the session command of a separate login choice. The runtime drop-in affects every new user@UID.service, even for an ordinary login. GNOME and KDE may launch desktop components through this manager. Treat those sessions as affected until tested locally. Do not start a second desktop inside a live one. End lingering managers only after their owners log out.

Check `sudo tungral session-armor status`, /proc/PID/attr/current and the audit log. The PID samples cover user slices and separate other labels from Tungral labels. A loaded label alone is insufficient. Verify terminals, sudo, pkexec and the browser sandbox in the trial. Then run `sudo tungral session-armor enforce --commit` under the same preset. Only tinfoil-max uses a file allowlist. Other presets permit ordinary files and deny selected system writes, TPM access, ptrace tracing, mounts and execution from temporary or download directories. Bubblewrap enters a builder profile with mount and pivot_root permissions. The sandbox launcher enters a separate profile before setting no-new-privileges and installing a personality filter. This permits namespace setup without giving arbitrary unshare commands in the manager permission to mount. The sandbox profile permits tracing within that label for systrap. System-wide ptrace enforcement still requires KVM. PipeWire and its PulseAudio service retain their enforcing profile alongside the session profile. Expect a stacked label ending in `(mixed)` during a trial and `(enforce)` after enforcement. Verify both services after restarting them.

On kernels with AppArmor D-Bus mediation, the session bus writes permission queries to `/sys/kernel/security/apparmor/.access`. Only the manager label has an exception for that file. Writes to the policy loading, replacement and removal interfaces remain denied. From a new managed login, run `systemd-run --user --pipe --wait --collect --quiet /usr/bin/cat /proc/self/attr/current` and check for `tungral-manager (enforce)`. If the call fails with access denied, check the kernel audit log for the bus daemon and the exact path before changing any rules.

The trusted system programs sudo, pkexec, su, passwd, chsh, crontab and fusermount3 use their own matching profiles if available. Otherwise they run outside the session label with a sanitized environment. Their normal authentication and filesystem rules still apply. A root shell from su therefore leaves the manager profile. An initial FUSE mount request under `/home` or `/run/user/UID` with `rw,nosuid,nodev` can reach the kernel permission check, allowing libfuse to retry through fusermount3. Test with `bindfs --no-allow-other` to keep the mount private. An inherited NoNewPrivileges bit cannot be undone. Do not combine this trial with a manager already restricted by session-harden when privileged tools or independent profile transitions are required.

If an external profile cleanup removes the manager label while the drop-in remains, a new manager can fail with `231/APPARMOR`. `sudo tungral doctor` and `session-armor status` report the mismatch as `degraded`. From the separate console run `sudo tungral session-armor rollback --commit` or reboot to remove the runtime labels and drop-in. A broken login does not require disabling AppArmor system-wide. A reboot also clears the trial. Existing processes need new sessions to regain normal labels.

## Optional root restrictions

Start with a working enforcing LSM. `sudo tungral root-guard --commit` adds a runtime drop-in. The frozen policy bit also subjects real UID 0 to attach-mode ptrace denial. The only exceptions for BPF loads are systemd as PID 1 in the initial PID namespace and the installed monitor with PID 1 as parent in `/system.slice/tungral-lsm.service` on cgroup v2. Running either binary manually gets no exception. The guard refuses Btrfs loader files because the device identities can differ between a subvolume and the kernel superblock. Each decision checks device, inode, root ownership and absence of group or other write bits. No process name is trusted. The loader keeps descriptors open and refreshes the separate identity map every five seconds, including the running PID 1 image when readable. After replacing a package, allow a refresh before restarting. Inspect `trusted_loaders_ready`, `denied_root_load` and `denied_root_trace` in the LSM sample. A stopped loader leaves the last identities pinned through the program references. A newly installed monitor may be denied until reboot.

Test service creation, upgrades and shutdown before use on a workstation. Debuggers and other BPF loaders can fail. The guard activates after the loader attaches. It does not cover early boot. Use `sudo tungral root-guard --rollback` before switching to monitor mode. Reboot removes the runtime override and all pins.

## Account egress trials

Inspect the base firewall first. Set up a local DNS resolver and verify lookups. A single loopback nameserver in /etc/resolv.conf is required. Unbound and other local resolvers can be used without systemd-resolved. The filter checks the configured address only. The resolver must have an upstream transport allowed by the base rules. Use `sudo tungral firewall --egress 1000 --commit --trial 3` with the actual login UID. This blocks other traffic from that UID, including existing connections, user VPN daemons and local proxies. Do not run during a remote session. Verify services before typing the confirmation. The existing timer removes an unconfirmed overlay.

The extra output chain permits DNS to the configured stub. Only a system service below tungralnet.slice can use TCP ports 80 and 443, still subject to the base firewall, tunnel and timed portal rules. System apt, NTP, DHCP and system VPN accounts stay outside this UID filter. At a local administrative console use `sudo tungral egress firefox --commit` or `chromium` to have PID 1 launch a checked Debian binary under the selected account. This requires a working wayland-0 session. No arguments or environment are accepted from the desktop. Use the existing `firewall --portal` with the managed browser for a temporary HTTP exception. Browser support needs local validation before relying on it.

Check `sudo tungral egress status`. If the slice is recreated the old cgroup ID stops matching. Traffic stays blocked until `sudo tungral egress refresh --commit` binds an atomic replacement. `sudo tungral egress rollback --commit` removes only the verified overlay. Reboot ends the rule. `--persist` saves only base rules.

## Host and profile requirements

The installer checks the build host even for a staged install. Test on Debian 13 with a running kernel of at least 6.12. Missing or ambiguous release data stops installation. `doctor` still runs on unsupported hosts. Check the `required`, `state`, `evidence` and `action` fields under `protections`. The autostart comparison needs root and either `--account NAME` or a sudo login. Unknown readings need investigation. An installed shortcut describes a file, and the separate sandbox probe describes a launch. A loaded label does not cover a previously running desktop. Inspect its PID and label.

`boot_requirements` reports `degraded` for `tinfoil-max` when the TPM 2.0 device or Secure Boot cannot be confirmed. In `balanced`, both are optional and `boot_assurance` still records the gap. A TPM device alone supplies no evidence of a trusted boot. Check the signed baseline and the attestation result separately.

## Signed boot trials on provisioned systems

For the storage regression test, use only a disposable QEMU guest with swtpm 2.0, `tungral.test=1`, loop and device mapper support, udev, LVM2, SquashFS tools and cryptsetup-bin. With the helper installed, run `python3 -IB tests/integration/update-guest.py --lvm` as root. The test creates a temporary volume group on a new loop device and verifies two data and hash pairs allocated on the same extents. It also runs the simulated failure cases. Test a signed boot separately.

This experimental path targets a specific layout. Validate it in a disposable UEFI guest with swtpm and independent recovery media before considering deployment. Full signed trial boots and disk unlocking still need validation.

1. Start the existing signed UKI from `EFI/Linux` with systemd-boot. Pin its exact `.efi` ID using `bootctl set-default` and boot it. Mount its VFAT ESP read-write at `/boot/efi`. The current selection and EFI default must agree. Clear unrelated one-shot selections separately. Reserve space for a second UKI and another 32 MiB. Keep an independent signed recovery entry.
2. Provision an LVM group named `tungral` with free space for the new compressed root and verity tree. Install systemd-container, systemd-boot, systemd-ukify, LVM2, udev, squashfs-tools, cryptsetup-bin, binutils, dracut and sbsigntool. Keep `/var/lib/tungral` writable, root-owned and mode 0700 across both boots. Use an administrator-controlled, complete Debian 13 tree under `update-base` there, with a traversable root, a kernel in `/boot`, dracut with systemd-veritysetup and LVM, the intended fstab, trusted package indices and all packages for an offline apt upgrade already cached. Provide writable state separately. The tree must be offline and contain no nested mounts, signing credentials or untrusted package scripts. Its package database is independent of the running root. Prepare fresh inputs for each update.
3. Provision `/etc/tungral/update/db.key` (root, 0600) and `db.crt` on the build host. The helper never creates keys. Where the TPM is present or a policy pair is provisioned, supply `pcr.key` (0600) and `pcr.pub` for the previously authorized SHA-256 PCR 11 policy at `enter-initrd`. The helper requests a new embedded signature. It never enrolls or deletes a LUKS token or recovery passphrase. Other PCR policies, attestation baselines and enrollment remain manual. Without TPM and Secure Boot, signing is still required and `doctor` reports degraded boot assurance.
4. Review `sudo tungral update` and `sudo tungral history`. `sudo tungral update --commit` upgrades a copy with `apt-get --no-download --no-remove --with-new-pkgs -y upgrade` in an offline nspawn container. Cache new kernel dependencies too. Remaining upgrades reported by `apt list --upgradable` stop the build before dracut and signing. Only the newly allocated, tagged trial volumes have stale filesystem signatures cleared automatically. It uses dracut, SquashFS and the existing verity and UKI builders. It checks the signed file, checks ESP space again, writes new tagged data and hash volumes, verifies them together and publishes a distinct UKI without replacement. Only `bootctl set-oneshot` changes the next selection. The tool does not reboot the machine.
5. Inspect `sudo tungral update --status`. `queued` means the one-shot variable was read back. `selected` records a loader selection, not a successful unlock or login. `not_selected` includes a failed trial after the variable was consumed. `incomplete` requires inspection. On failure select the original default, check the status and use `sudo tungral update --rollback`. This clears the matching selection and removes only matching artifacts. An interrupted write, changed file, changed default or busy volume can require manual recovery. Review the record in `/var/lib/tungral/trial.json` and any private staging directories after a power loss. Do not delete the record to bypass a conflict.
6. Promotion is manual. Check the UKI with `doctor --uki ... --cert ...`, the actual root mapping, `veritysetup status root`, TPM unlock and recovery, account login, network and services. Only after a successful trial set the explicit new default with `bootctl set-default`, reboot and verify it again. Retain the old image, volumes and credentials. Archive the trial record outside the active state directory after promotion and verification. Do not run competing boot managers or LVM maintenance while staging or rolling back.

## Release verification

Obtain the checksum signature, public key fingerprint and revision through independent channels. Verify the signature and then the archive and CycloneDX checksums before staging. See the [release checklist](release.md) for generation, optional cosign support and limitations.
