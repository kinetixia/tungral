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

Review the stage first. The installer replaces program files and installs unit definitions, the D-Bus policy and the sysusers entry. It preserves local settings under `/etc/tungral`. Without a built BPF monitor the installer skips its service.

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

Systemd slices group processes and account for resources. Systemd applies execution restrictions to services. The installer places the optional panel and workload units in the user manager's search path. Both use `tungral.slice` with no new privileges, a private temporary directory, read-only home, strict system protection, SUID/SGID restrictions, a locked personality and zero core limits. The worker and selected system services also prohibit writable executable memory. The GTK panel leaves this setting off for graphics compatibility.

```sh
systemctl --user daemon-reload
systemctl --user start tungral-panel.service
systemctl --user status tungral-panel.service
systemctl --user show tungral-panel.service -p Slice -p LimitCORE -p NoNewPrivileges
```

Run the panel in an existing graphical session with its display and D-Bus environment imported into the user manager. The unit redirects its font cache to the private runtime directory under `%t/tungral-panel` while keeping the home directory read-only. User-manager filesystem protections need support for unprivileged user namespaces. Check the journal on failure. Direct desktop launches do not inherit an optional service's mount restrictions. Do not copy these settings wholesale onto the desktop or its user manager.

For wider core limits, review the optional `configs/systemd/user@.service.d/60-tungral.conf` and `configs/security/limits.d/60-tungral.conf` templates. The first belongs under `/etc/systemd/system/user@.service.d/`, the second under `/etc/security/limits.d/` on systems with pam_limits. Apply after testing, reload systemd and start a fresh login and user manager. Check `ulimit -c` in the new session. Remove these drop-ins and start a new session to revert. Core limits alone cannot prevent a kernel-configured piped core collector from receiving data. Review the system collector separately. Grid also excludes its locked mapping from dumps.

### AppArmor profiles

All eight files in `configs/apparmor/tungral-profiles/` use default deny. The installer copies them to `/usr/local/share/tungral/configs/apparmor/tungral-profiles/`. Loading a profile affects new executions of its attached path. Existing processes retain their current labels.

- `tungrald` reads the active profile, kernel measurements, radio state and runtime reports. The Debian base abstraction supplies the dynamic loader, cache and library rules. The daemon uses Unix sockets for D-Bus. Radio and interface status come from sysfs. It does not open a netlink socket.
- `tungral-wids` reads the active profile and WIDS configuration, consumes the incoming stream and writes temporary files and `status.json` in its runtime directory. The capture pipeline runs dumpcap and TShark separately. This profile covers the reader only.
- `tungral-panel` uses GTK, X11 or Wayland, the session and system buses and a limited set of inherited helpers. The panel can read local measurements for status fallback and contact the current user's Grid sockets. Radio actions still depend on device permissions and bus authorization.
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

Check the actual status values as well as the process label. For persistent loading, install only reviewed profiles under `/etc/apparmor.d/`. To roll back a new profile, remove its persistent copy, run `sudo apparmor_parser -R "$profile"` against the source file and restart the corresponding service. Restore any previous distribution profile.

**NetworkManager, Xorg, bluetoothd, PipeWire and Weston are staging templates.** Their explicit allowlists assume specific Debian paths and devices. Test network renewal, DNS updates, pairing, audio, graphics, login and suspend on the target hardware with an independent recovery console available. Additional plugins, helpers, display managers, network sysctl changes and device paths may require narrowly scoped rules. Avoid automatic activation across an existing desktop.

### Managed application launches

For `tinfoil-max` workstations, route managed browser and automation agent launchers through `/usr/local/bin/tungral-isolated /usr/bin/program [arguments...]`. Replace the managed menu, protocol and service entries, including background auto-starts. The wrapper always selects `tinfoil-max` and passes arguments after the option delimiter. A failed runtime launch returns an error. Do not configure an unconfined retry.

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

`tungral grid setup` checks two matching entries without saving them. At each prompt enter row and column from 00 to 94 and press Enter. The symbol ␣ denotes a space. Enter a minus sign to undo or an empty line to finish. `tungral grid decrypt file.gpg` writes plaintext to stdout. Direct it only to an intended, protected destination.

Run `tungral panic` as the user who opened Grid. It starts the logind request for all sessions in parallel with cancellation requests to active prompts under that UID's private runtime directory. The default mode reports dispatch without waiting for replies. `tungral panic --wipe` waits up to five seconds in total for confirmations. Each responding prompt zeroizes its buffers before acknowledging cancellation. No other user can send a valid request.

Read the JSON on stdout even on a nonzero exit. The `requested` array lists contacted processes. Only `--wipe` waits for `confirmed` process IDs. A refused or vanished socket whose PID is absent from a working `/proc` appears under `stale`. Other connection failures and missing or invalid required replies appear under `unconfirmed`. Any such failure, unsafe directory or rejected lock makes `ok` false and the exit code nonzero. A successful logind request still depends on desktop support. Test each desktop. Ctrl+Alt+Shift+P uses `--wipe` in the panel. Assign the command in desktop settings for a global shortcut.

`--lock-only` and the system-level `tungral-panic.service` request only the session lock. A system service cannot acknowledge an individual user's buffers. Grid cannot retrieve data already passed to GPG or clear other processes, hibernation images, hardware keys or all RAM. The kernel flags `init_on_alloc=1` and `init_on_free=1` concern allocation and release. They provide no full-memory erasure guarantee on shutdown. Panic never reboots the machine.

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

With no hardware TPM, developer sessions can still run. For an explicit simulator test, provision a separate swtpm socket and test trust directory. Use `tungral attest --swtpm /absolute/test.sock --trust /absolute/test-baseline` or run `tests/integration/swtpm.sh /usr/local/bin/tungral` for a disposable fixture. The socket directory must be writable. The separate `SOCKET.tungral.json` report always has state `simulated` and a boolean `verified` for the quote result. The hardware cache stays separate. CLI and D-Bus status check the current hardware device and result lifetime on every read. Hardware verification never silently switches to the emulator.

Local attestation runs after boot. Enforcing PCR policy at boot requires separately configured disk unlocking. Firmware, UKI or initrd updates may require a new independently approved baseline.

## BPF LSM policy

The optional `tungral-lsm.service` requires kernel BTF and an active BPF LSM. Start in the default `monitor` mode with `sudo systemctl start tungral-lsm`. The loader checks the hook argument counts, selects the matching BPF variant and freezes a read-only policy map before attachment. Unknown modes fail startup. Every hook preserves an earlier refusal. Only operations reaching these hooks contribute to the counters.

| Hook | Monitor | Enforce |
| --- | --- | --- |
| `bpf` | Count calls | Also return `-EPERM` for `BPF_PROG_LOAD` by a nonzero real UID |
| `ptrace_access_check` | Count checks | Also return `-EPERM` for `PTRACE_MODE_ATTACH` checks by a nonzero real UID |
| `file_open`, `socket_post_create`, `sb_mount`, `kernel_read_file` | Count events | Count events only |

Enforcement is system-wide. It can disrupt debuggers, process inspection, crash handlers and non-root loaders that have capabilities. The attach check also covers other kernel operations using the same mode. Read-mode ptrace checks, other BPF commands and callers with real UID 0 receive no additional denial. This policy does not revoke existing programs or tracing sessions. Validate compatibility before enabling it.

Use `sudo systemctl edit tungral-lsm.service` to add this drop-in.

```ini
[Service]
Environment=TUNGRAL_LSM_MODE=enforce
```

Restart the service with `sudo systemctl restart tungral-lsm.service` and inspect `/run/tungral-lsm/status.json` for `mode`, `denied_bpf_load` and `denied_ptrace_attach`. The loader publishes totals every five seconds. The daemon accepts reports up to 15 seconds old. Check service health as well. If the loader stops, its unpinned links detach immediately. To return to monitoring set the override to `monitor` and restart the unit. Each start resets the counters.

## File integrity

For independent file checks, prepare `/etc/tungral/integrity` with `trusted.gpg`, `files.sha256` listing absolute paths and `files.sha256.sig`. Grant the service read access, enable `tungral-integrity.timer` and inspect `journalctl -u tungral-integrity`. Use `systemctl disable --now` on the relevant timer to stop scheduled checks.
