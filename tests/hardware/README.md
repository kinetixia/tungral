# Physical validation checklist

Record model, firmware, distribution, kernel, active policy, test date and sanitized observations. Use a disposable account, a backup and an independent recovery console. Keep quotes, credentials and radio identifiers out of public logs.

- [ ] Inspect Secure Boot setup mode, enrolled keys, running boot entry, lockdown, `findmnt /` and `veritysetup status root`. Compare the signed UKI and root hash with an independently approved copy. Compare `secure-boot` and `cpu-vulnerabilities` in `tungral audit` with the firmware settings and the sysfs reports.
- [ ] Boot a signed image with a `root=` that does not exist and confirm that the machine halts without an initramfs shell, with a locked and an unlocked root account. Then start the recovery entry.
- [ ] Inventory both TPM nodes, version and existing handles. Follow the [enrollment guide](../../docs/hardening-guide.md#local-attestation-and-integrity) on an authorized TPM 2.0 device. Never overwrite another owner's handle or clear the TPM. Confirm a fresh signed baseline passes and a modified test baseline fails.
- [ ] With a valid attestation result, suspend and resume, and separately rebind the TPM driver. Confirm that `tungral status` reads `stale` until the next quote and `valid` after it. The QEMU boots in `tests/integration/boot-qemu.sh` cover this with an emulated TPM only.
- [ ] Verify `tungral doctor`, CLI and D-Bus lose hardware validity on the next read when a test device is removed or hidden in a private mount namespace. Repeat with an expired cache. An emulator must remain simulated.
- [ ] Check logind and active graphical session type. Start two Grid prompts under one UID. Test lock-only and acknowledged cancellation. Confirm the screen actually locks and normal authentication unlocks it. Record `lock_confirmed` and compare it with the screen. Another UID's prompts must survive.
- [ ] In the desktop terminal run `tungral grid setup` and confirm that no layout stays in the scrollback. With a disposable key run `tungral grid decrypt` and confirm that gpg-agent asks for the passphrase again afterwards, also for SSH keys it holds.
- [ ] On a disposable image with volatile storage run `tungral panic --full-wipe`, with and without `--power-off`, while a program holds a shutdown block lock. Confirm from the serial log or another independent record that the machine went down and the scrub ran, and compare it with `previous_scrub` in `tungral amnesia status` after the next boot.
- [ ] Check session policy after a fresh login, including `ulimit -H -c` of 0 in a login shell and a user unit and `tungral session-harden --status` reporting `active`. Lock and unlock the screen with the desktop's own locker, then rollback from a separate console. Confirm the panel, audio, graphics, network renewal, suspend, Bluetooth and a dedicated monitor interface still work. Test LTE, NFC, UWB and GPS where available.
- [ ] With enforcement enabled test the two non-root denials and a KVM-backed gVisor launch with `tungral sandbox check` (so far run only on a CPU emulated by QEMU, not on hardware). Check the actual service labels and kernel denials. Verify failure on missing runsc without native fallback.
- [ ] On a disposable image only, follow the three storage passes in the [guest matrix](../../CONTRIBUTING.md#disposable-guest-matrix) on physical hardware. Boot with `init_on_free=1`, which `guest.sh mounts` requires, and check that `amnesia status` reports the actual swap setup. Test recovery without volatile home mounts. Confirm shutdown service completion from independent logs. Do not infer full RAM erasure from a clean reboot.

## What emulated devices do not cover

Guest tests use simulated radios (`mac80211_hwsim`, `hci_vhci`), QEMU audio, display and ACPI devices. They do not show the behavior of Wi-Fi and Bluetooth firmware, GPU drivers and their DRM ioctls, audio codecs and USB or Bluetooth audio, or suspend and resume of real devices. Check these on the workstation.

## Evidence to retain

Record the build revision, expected result, observed result and date for each physical test. Mark missing hardware as untested. Keep emulator runs separate so reviewers can tell which conclusions apply to the workstation.
- [ ] Load the firewall and check a virtual machine or hotspot client on an opted-in interface (address, DNS, HTTPS), time synchronisation, `--portal` on a real captive portal, `--persist` across a reboot, and `radio bluetooth off` and `on` across a reboot.
