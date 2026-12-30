# Physical validation checklist

Guest tests do not replace these checks. Work from top to bottom: the first items only read state, the last ones shut the machine down or need a disposable disk. Use a disposable account, a backup and an independent recovery console. Commands run as an ordinary user unless they start with `sudo`.

For every item record the date, the build revision, the expected and the observed result. Record the model, firmware version, kernel and active policy once per session. Leave serial numbers, MAC addresses, BSSIDs, SSIDs, IMEI or IMSI, host names, TPM keys, quotes and credentials out of public logs. Mark missing hardware as untested.

## 1. Inventory

- [ ] Running system.

  ```sh
  git rev-parse HEAD; uname -r; cat /sys/kernel/security/lsm /proc/cmdline
  tungral doctor; tungral audit --cis --stig --markdown; tungral status
  ```

  Expected: each control reads pass, fail or unknown with its evidence, never pass for something that is absent. Record the failed and unknown controls. Remove the root and disk identifiers from the command line before keeping it.

## 2. Boot trust

- [ ] Secure Boot state and verity root.

  ```sh
  mokutil --sb-state; bootctl status; cat /sys/kernel/security/lockdown
  findmnt /; sudo veritysetup status root
  sudo tungral doctor --uki /boot/efi/EFI/Linux/tungral.efi --image ROOT_IMAGE --verity /boot/tungral/root.verity
  ```

  Expected: the enrolled keys are your own, the running entry is the signed image, `/` is `/dev/mapper/root` mounted read-only, and `secure-boot` and `cpu-vulnerabilities` in `tungral audit` match the firmware settings and `/sys/devices/system/cpu/vulnerabilities`. Compare the image and root hash with an independently kept copy. Record pass or the differing field.
- [ ] A missing root halts. Boot a signed test image whose `root=` does not exist, once with a locked and once with an unlocked root account, then start the recovery entry. Expected: the machine halts without an initramfs shell. With an unlocked root account recovery asks for its password. With a locked one it asks for an administrator account and that account's password. Record the last console lines.

## 3. TPM

- [ ] Enrollment. List handles before changing anything, then follow the [enrollment guide](../../docs/hardening-guide.md#local-attestation-and-integrity). Never overwrite another owner's handle or clear the TPM.

  ```sh
  ls -l /dev/tpm*; sudo tpm2_getcap handles-persistent
  sudo tungral attest; tungral status
  ```

  Expected: a signed baseline passes and reads `valid`. A copy of the baseline with a changed `pcr.bin` fails `sudo tungral attest --trust DIR`. Record both states and the TPM version.
- [ ] Staleness after suspend and rebind.

  ```sh
  sudo systemctl stop tungral-attest.timer; sudo systemctl start tungral-attest.service; tungral status
  systemctl suspend      # wake the machine, then:
  tungral status; sudo systemctl start tungral-attest.service; tungral status
  sudo systemctl start tungral-attest.timer
  ```

  Expected: `valid`, then `stale` after the resume, then `valid` after the new quote. Repeat with an unbind and bind of the TPM driver under `/sys/bus/*/drivers/tpm_*`: never `valid` before a new quote. With the device removed or hidden in a private mount namespace, and with an expired result, `tungral doctor`, `tungral status` and D-Bus stop reporting hardware validity on the next read. An emulator stays `simulated`. Record the states in order.

## 4. Session and desktop

- [ ] Session policy.

  ```sh
  sudo tungral session-harden --commit      # then log out and in
  ulimit -H -c; systemd-run --user --pipe --wait sh -c 'ulimit -H -c'; sudo tungral session-harden --status
  ```

  Expected: `0`, `0` and state `active`. Lock and unlock with the desktop's own locker, then `sudo tungral session-harden --rollback` from a separate console. Record the three outputs.
- [ ] Desktop functions under the profiles. Lock and unlock, use the panel, play and record audio, switch displays, renew the network lease, suspend and resume, connect Bluetooth and, where present, start the monitor on a dedicated interface and test LTE, NFC, UWB and GPS.

  ```sh
  sudo tungral apparmor status; sudo journalctl -k -b | grep 'apparmor="DENIED"'
  ```

  Expected: every function works and no denial names a `tungral` profile. Record each function as ok, failed or untested, and the denied operation and profile without paths that name you.
- [ ] Grid prompts and panic lock. Check the session type with `loginctl show-session "$XDG_SESSION_ID" -p Type -p Active`. Start `tungral grid setup` in two terminals, then `tungral panic` from a third. Expected: the screen locks and normal authentication unlocks it, both prompts end, another user's prompts survive, and `lock_confirmed` agrees with what the screen did. Record the JSON report and what you saw.
- [ ] Grid terminal and agent. After `tungral grid setup` the terminal scrollback holds no layout. With a disposable key, `tungral grid decrypt FILE` leaves gpg-agent asking for the passphrase again afterwards, also for SSH keys that it holds. Record yes or no for each.
- [ ] Wi-Fi profile.

  ```sh
  nmcli -g NAME,UUID connection show
  sudo tungral wifi --uuid UUID                       # preview
  sudo tungral wifi --uuid UUID --commit
  sudo tungral wifi --uuid UUID --verify --reconnect
  sudo tungral wifi --uuid UUID --undo
  ```

  Expected: the preview names the case of the profile, the live check passes with SAE or 802.1X and PMF on the real access point, and after the undo the profile connects without asking for the passphrase. Record ok or failed for each step and the security type of the network, never its name.
- [ ] Firewall trial over SSH. Keep a local console open and run from a second machine.

  ```sh
  ssh -t HOST sudo tungral firewall --commit          # refused
  ssh -t HOST sudo tungral firewall --commit --trial 2
  ssh HOST sudo tungral history                       # after two minutes
  ```

  Expected: the first command names the network login and loads nothing. During the trial the session stalls and shows no code. After two minutes a new login works, the earlier rules are back and the history lists `firewall-trial-restore` as complete.
- [ ] Firewall and radios.

  ```sh
  sudo tungral firewall --commit; timedatectl show -p NTPSynchronized
  sudo tungral firewall --portal IFACE --minutes 5
  sudo tungral firewall --commit --persist     # reboot
  sudo tungral radio bluetooth off             # reboot, check with rfkill list, then: ... on
  ```

  Expected: a virtual machine or hotspot client on an opted-in interface gets an address, DNS and HTTPS, time stays synchronized, a real captive portal opens only during the time limit, and policy and radio state survive the reboot. Record ok or the blocked service.

## 5. LSM and gVisor

- [ ] Enforcement and KVM. So far the KVM case has only run on a CPU emulated by QEMU.

  ```sh
  grep -o '"mode":"[a-z]*"' /run/tungral-lsm/status.json
  sudo tungral status | grep '^lsm_state'
  cc -Wall -Wextra -Werror tests/integration/lsm.c -o /tmp/lsm-probe; /tmp/lsm-probe enforce
  tungral sandbox check --profile developer
  cat /proc/self/attr/current; sudo journalctl -k -b | grep -c 'apparmor="DENIED"'
  ```

  Expected: `enforce`, `lsm_state` `enforced`, both unprivileged operations denied with the counters rising in the next status sample, and `check` with platform `kvm` and result `ok`. With `runsc` moved aside it reports `not_tested` and `sandbox run --vm gvisor` refuses without a native fallback. Record the reports and the runsc version.

## 6. Disposable disk only

- [ ] Volatile storage over three boots, as in the `amnesia` case of the [guest matrix](../../CONTRIBUTING.md#disposable-guest-matrix). Boot with `init_on_free=1`.

  ```sh
  sudo tungral amnesia on --home-tmpfs         # reboot
  sudo tungral amnesia status; findmnt -t tmpfs; swapon --show
  touch ~/volatile-marker                      # reboot, the marker must be gone
  sudo tungral amnesia off                     # reboot
  ```

  Expected: state `active`, then no marker, then the original home with unchanged files. Also boot the recovery entry and confirm that it works without the volatile home mounts. Record the states and the swap type.
- [ ] A boot without the requested volatile home. Read [how to repair it](../../docs/hardening-guide.md#volatile-storage-and-shutdown) first and keep the recovery entry at hand.

  ```sh
  sudo passwd --status root                    # P: usable password, L or NP: none
  sudo tungral amnesia on --home-tmpfs
  echo '# edited' | sudo tee -a /etc/tungral/amnesia.conf   # reboot
  ```

  Expected: the boot stops before the login screen and the console names the reason, also with a graphical boot splash. With a root password the emergency console opens and `tungral amnesia off --set-aside` followed by `systemctl reboot` returns to a normal boot. Without one it stays closed, and the recovery entry or `tungral.recovery=1` added at the boot menu is the way in. Record what the screen showed and which way worked.
- [ ] Panic shutdown with a block lock.

  ```sh
  systemd-inhibit --what=shutdown --mode=block --who=test --why=test sleep 600 &
  sudo tungral panic --full-wipe               # powers off, then again with --reboot
  sudo tungral amnesia status                  # after the next boot
  ```

  Expected: the machine powers off despite the lock, and reboots with `--reboot`. A serial log or another independent record shows the unmounts and the scrub, and `previous_scrub` reports `completed`. Record the observed time to power off and that field. A clean reboot does not show that all RAM was erased.

## What emulated devices do not cover

Guest tests use simulated radios (`mac80211_hwsim`, `hci_vhci`), QEMU audio, display and ACPI devices, and no TPM outside the Secure Boot guests of `tests/integration/boot-qemu.sh`, which emulate one. They do not show the behavior of Wi-Fi and Bluetooth firmware, GPU drivers and their DRM ioctls, audio codecs and USB or Bluetooth audio, or suspend and resume of real devices.
