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

## Grid and session lock

`tungral grid setup` checks two matching entries without saving them. At each prompt enter row and column from 00 to 94 and press Enter. The symbol ␣ denotes a space. Enter a minus sign to undo or an empty line to finish. `tungral grid decrypt file.gpg` writes plaintext to stdout. Direct it only to an intended, protected destination.

Run `tungral panic` as the user who opened Grid. Its default `--wipe` operation requests a logind lock of all sessions and contacts that UID's active Grid prompts in the same private runtime directory. Each responding prompt clears its locked buffers and cancels input. Check confirmed and unconfirmed process IDs. A lock request or confirmation failure returns a nonzero exit after a shared five-second wait. A successful logind request still depends on desktop support. Test each desktop. Ctrl+Alt+Shift+P works inside the panel. Assign the command in desktop settings for a global shortcut.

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
4. WIDS needs dumpcap, TShark, setpriv and a dedicated monitor interface. Create `/etc/tungral/wids.json` from trusted values using the synthetic `configs/wids.json` format. Supply a hex SSID, BSSIDs, frequency, first AKM, gateway and DHCP server. Start a single instance with `sudo systemctl start tungral-wids@mon0.service`, substituting your interface. Check the unit and `wids_status`. The latter infers activity from the configuration, runtime directory and recent frames. Encrypted 802.11 traffic may hide ARP and DHCP. Alerts are passive.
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

Enable IOMMU in firmware and review Thunderbolt PCIe tunneling. Review `usbguard generate-policy` on trusted devices and place approved entries before the final block rule. An empty allowlist can disable your keyboard. Check executable paths and existing profiles before merging the AppArmor `default_allow` deny rules. Preserve stronger distribution policies.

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

With no hardware TPM, developer sessions can still run. For an explicit simulator test, provision a separate swtpm socket and test trust directory. Use `tungral attest --swtpm /absolute/test.sock --trust /absolute/test-baseline` or run `tests/integration/swtpm.sh /usr/local/bin/tungral` for a disposable fixture. Successful simulation reports `simulated` and never updates hardware trust. Hardware verification never silently switches to the emulator.

Local attestation runs after boot. Enforcing PCR policy at boot requires separately configured disk unlocking. Firmware, UKI or initrd updates may require a new independently approved baseline.

On a kernel with BTF and active BPF LSM use `sudo systemctl start tungral-lsm`. Stopping it detaches the programs. For independent file checks, prepare `/etc/tungral/integrity` with `trusted.gpg`, `files.sha256` listing absolute paths and `files.sha256.sig`. Grant the service read access, enable `tungral-integrity.timer` and inspect `journalctl -u tungral-integrity`. Use `systemctl disable --now` on the relevant timer to stop scheduled checks.
