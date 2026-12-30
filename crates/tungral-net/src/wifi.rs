// SPDX-License-Identifier: MPL-2.0
//! Change one saved NetworkManager profile, undo that change and check what a live association
//! negotiated.
use crate::firewall::{in_time, limited, output};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tungral_kernel::deployment::history;

const NM: &str = "/usr/bin/nmcli";
/// wpa_supplicant reports what the running association negotiated. Debian's unit opens its control
/// sockets here also for interfaces that NetworkManager adds over D-Bus.
const WPA_CLI: &str = "/usr/sbin/wpa_cli";
const WPA_SOCKETS: &str = "/run/wpa_supplicant";
/// Longer than the `--wait` given to nmcli, so that its own message comes first.
const LIMIT: u32 = 20;
/// One file per profile with the previous values of the changed settings. No key, identity or SSID.
const RECORDS: &str = "/var/lib/tungral/wifi";

const MAC: &str = "802-11-wireless.cloned-mac-address";
const POWERSAVE: &str = "802-11-wireless.powersave";
const KEY_MGMT: &str = "802-11-wireless-security.key-mgmt";
const PMF: &str = "802-11-wireless-security.pmf";
const PROTO: &str = "802-11-wireless-security.proto";
const PAIRWISE: &str = "802-11-wireless-security.pairwise";
const GROUP: &str = "802-11-wireless-security.group";
const WPS: &str = "802-11-wireless-security.wps-method";
const FIELDS: [&str; 8] = [MAC, POWERSAVE, KEY_MGMT, PMF, PROTO, PAIRWISE, GROUP, WPS];

type Values = BTreeMap<String, String>;
type Settings = [(&'static str, &'static str)];

pub fn radio(kind: &str, on: bool) -> Result<()> {
    let target = if kind == "wlan" { "wifi" } else { "wwan" };
    let status = limited(NM, LIMIT)
        .args([
            "--wait",
            "10",
            "radio",
            target,
            if on { "on" } else { "off" },
        ])
        .status()?;
    in_time(status, NM, LIMIT)?;
    ensure!(status.success(), "nmcli radio {target} failed ({status})");
    Ok(())
}

pub(crate) fn radio_is(kind: &str, on: bool) -> Option<bool> {
    let target = if kind == "wlan" { "wifi" } else { "wwan" };
    let out = output(NM, LIMIT, &["radio", target])
        .ok()
        .filter(|out| out.status.success())?;
    radio_state(&String::from_utf8_lossy(&out.stdout), on)
}

fn radio_state(output: &str, on: bool) -> Option<bool> {
    match output.trim() {
        "enabled" => Some(on),
        "disabled" => Some(!on),
        _ => None,
    }
}

fn nmcli(args: &[&str]) -> Result<String> {
    let out = output(NM, LIMIT, args)?;
    ensure!(
        out.status.success(),
        "nmcli ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8(out.stdout)?)
}

/// The settings of one saved profile. The implementation for the host runs nmcli.
trait Profile {
    fn read(&self) -> Result<Values>;
    fn modify(&self, settings: &[(&str, &str)]) -> Result<()>;
}

struct Saved<'a>(&'a str);

impl Profile for Saved<'_> {
    fn read(&self) -> Result<Values> {
        let fields = format!("connection.type,{}", FIELDS.join(","));
        let text = nmcli(&[
            "--escape",
            "no",
            "-t",
            "-f",
            &fields,
            "connection",
            "show",
            "uuid",
            self.0,
        ])?;
        let values = parse(&text);
        ensure!(
            values.get("connection.type").map(String::as_str) == Some("802-11-wireless"),
            "Not a Wi-Fi profile"
        );
        Ok(values)
    }

    fn modify(&self, settings: &[(&str, &str)]) -> Result<()> {
        let mut args = vec!["--wait", "10", "connection", "modify", "uuid", self.0];
        args.extend(settings.iter().flat_map(|(field, value)| [*field, *value]));
        nmcli(&args).map(drop)
    }
}

/// `field:value` lines. An enumeration can be followed by its name in parentheses.
fn parse(text: &str) -> Values {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(field, value)| {
            let value = if field == PMF || field == WPS || field == POWERSAVE {
                value.split_whitespace().next().unwrap_or_default()
            } else {
                value.trim()
            };
            (field.to_owned(), value.to_owned())
        })
        .collect()
}

fn value<'a>(values: &'a Values, field: &str) -> &'a str {
    values.get(field).map_or("", String::as_str)
}

fn shown(value: &str) -> &str {
    if value.is_empty() { "(default)" } else { value }
}

/// Which case the profile is and what it must hold afterwards.
fn plan(current: &Values) -> Result<(&'static str, &'static Settings)> {
    Ok(match value(current, KEY_MGMT) {
        "wpa-psk" | "sae" => (
            "Personal profile: SAE (WPA3-Personal) with required PMF. A network without WPA3 no longer accepts it",
            &[
                (MAC, "random"),
                (POWERSAVE, "disable"),
                (KEY_MGMT, "sae"),
                (PMF, "3"),
                (PROTO, "rsn"),
                (PAIRWISE, "ccmp"),
                (GROUP, "ccmp"),
                (WPS, "0x1"),
            ],
        ),
        "wpa-eap" => (
            "Enterprise profile: the key management stays. PMF is required, RSN with CCMP only. With required PMF NetworkManager offers only SHA-256 and FT key management, so a network without WPA3-Enterprise or one of these no longer accepts it",
            &[
                (PMF, "3"),
                (PROTO, "rsn"),
                (PAIRWISE, "ccmp"),
                (GROUP, "ccmp"),
            ],
        ),
        // NetworkManager takes no GCMP cipher by name; this key management implies GCMP-256.
        "wpa-eap-suite-b-192" => (
            "Enterprise 192-bit profile: the key management and its GCMP-256 ciphers stay. PMF is required, RSN only",
            &[(PMF, "3"), (PROTO, "rsn")],
        ),
        "" => bail!(
            "The profile is for an open network, which has no management frame protection to require"
        ),
        "owe" => bail!(
            "The profile uses OWE (Enhanced Open), which authenticates no one. SAE needs a passphrase that such a network does not have"
        ),
        "none" => bail!(
            "The profile uses WEP. Replace it with a profile for a WPA3 or enterprise network"
        ),
        "ieee8021x" => bail!(
            "The profile uses dynamic WEP or LEAP. Replace it with a WPA2 or WPA3 enterprise profile"
        ),
        other => bail!("Unsupported key management: {other}"),
    })
}

fn differing<'a>(current: &Values, required: &'a Settings) -> Vec<(&'a str, &'a str)> {
    required
        .iter()
        .filter(|(field, target)| value(current, field) != *target)
        .copied()
        .collect()
}

fn holds(profile: &dyn Profile, required: &[(&str, &str)]) -> Result<()> {
    let now = profile.read()?;
    let wrong: Vec<_> = required
        .iter()
        .filter(|(field, target)| value(&now, field) != *target)
        .map(|(field, _)| *field)
        .collect();
    ensure!(
        wrong.is_empty(),
        "The profile reads back differently: {}",
        wrong.join(", ")
    );
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
struct Change {
    before: String,
    after: String,
}

type Record = BTreeMap<String, Change>;

fn load(path: &Path) -> Result<Option<Record>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Cannot read {}", path.display())),
    };
    let record: Record = serde_json::from_str(&text)
        .with_context(|| format!("Invalid record {}", path.display()))?;
    ensure!(
        record.keys().all(|field| FIELDS.contains(&field.as_str())),
        "Unexpected setting in {}",
        path.display()
    );
    Ok(Some(record))
}

/// Atomic and readable by the owner only.
fn store(path: &Path, record: Option<&Record>) -> Result<()> {
    let dir = path.parent().context("Missing parent")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if let Some(record) = record {
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(serde_json::to_string(record)?.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(path)?;
    } else {
        fs::remove_file(path)?;
    }
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Record the previous values, change the profile and read it back. A change that fails is undone.
fn change(profile: &dyn Profile, path: &Path, required: &Settings) -> Result<()> {
    let current = profile.read()?;
    let changes = differing(&current, required);
    if changes.is_empty() {
        return Ok(());
    }
    let earlier = load(path)?;
    let mut record = earlier.clone().unwrap_or_default();
    for (field, after) in &changes {
        let now = value(&current, field);
        // A value that is still the one written earlier keeps the previous value of that run.
        let before = match record.get(*field) {
            Some(old) if old.after == now => old.before.clone(),
            _ => now.to_owned(),
        };
        let after = (*after).to_owned();
        record.insert((*field).to_owned(), Change { before, after });
    }
    store(path, Some(&record))
        .context("Cannot save the previous values, so nothing was changed. This needs root")?;
    let Err(error) = profile
        .modify(&changes)
        .and_then(|()| holds(profile, required))
    else {
        return Ok(());
    };
    let previous: Vec<_> = changes
        .iter()
        .map(|(field, _)| (*field, value(&current, field)))
        .collect();
    let restored = profile
        .modify(&previous)
        .and_then(|()| holds(profile, &previous));
    match restored {
        Ok(()) => {
            store(path, earlier.as_ref())?;
            Err(error.context("The change failed and the previous values are restored"))
        }
        Err(restore) => Err(error.context(format!(
            "The change failed and the previous values could not be restored ({restore:#}). Run tungral wifi with --undo"
        ))),
    }
}

/// Put back the values that are still the written ones. Returns what was restored and what was
/// changed since, each with its previous value.
fn revert(profile: &dyn Profile, path: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let record = load(path)?.context("No change of this profile is recorded")?;
    let current = profile.read()?;
    let (mut settings, mut kept) = (Vec::new(), Vec::new());
    for (field, change) in &record {
        let now = value(&current, field);
        if now == change.after {
            settings.push((field.as_str(), change.before.as_str()));
        } else if now != change.before {
            kept.push(format!(
                "{field} is {}, previously {}",
                shown(now),
                shown(&change.before)
            ));
        }
    }
    if !settings.is_empty() {
        profile.modify(&settings)?;
        holds(profile, &settings)?;
    }
    store(path, None)?;
    let restored = settings
        .iter()
        .map(|(field, before)| format!("{field} = {}", shown(before)))
        .collect();
    Ok((restored, kept))
}

fn record_path(uuid: &str) -> Result<PathBuf> {
    ensure!(
        uuid.len() == 36
            && uuid
                .bytes()
                .enumerate()
                .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                }),
        "A valid connection UUID in lower case is required"
    );
    Ok(Path::new(RECORDS).join(format!("{uuid}.json")))
}

/// Print the case of the profile and what a commit would change.
pub fn preview(uuid: &str) -> Result<()> {
    record_path(uuid)?;
    let current = Saved(uuid).read()?;
    let (case, required) = plan(&current).context("Nothing was changed")?;
    println!("{case}.");
    let changes = differing(&current, required);
    if changes.is_empty() {
        println!("The saved profile already has these settings.");
        return Ok(());
    }
    for (field, after) in changes {
        println!("  {field}: {} -> {after}", shown(value(&current, field)));
    }
    println!("Nothing was changed. Add --commit to apply.");
    Ok(())
}

pub fn harden(uuid: &str) -> Result<()> {
    let path = record_path(uuid)?;
    let profile = Saved(uuid);
    let (case, required) = plan(&profile.read()?).context("Nothing was changed")?;
    eprintln!(
        "{case}. This changes only Wi-Fi profile {uuid}. Reconnect to negotiate the new settings."
    );
    // Names of the connection and its settings only, never a key or a network name.
    let mut keys = vec![format!("connection {uuid}")];
    keys.extend(required.iter().map(|(field, _)| (*field).to_owned()));
    history::recorded(
        "wifi",
        &keys,
        || change(&profile, &path, required),
        || {
            let now = profile.read().ok()?;
            Some(differing(&now, required).is_empty())
        },
    )?;
    println!(
        "Verified the saved profile. The live connection was not tested. Undo: tungral wifi --uuid {uuid} --undo"
    );
    Ok(())
}

pub fn undo(uuid: &str) -> Result<()> {
    let path = record_path(uuid)?;
    let keys = [format!("connection {uuid}")];
    let listed = nmcli(&["-g", "UUID", "connection", "show"])?;
    let exists = listed.lines().any(|line| line == uuid);
    let (restored, kept) = history::recorded(
        "wifi-undo",
        &keys,
        || {
            if exists {
                return revert(&Saved(uuid), &path);
            }
            load(&path)?.context("No change of this profile is recorded")?;
            store(&path, None)?;
            println!("The profile no longer exists. Its record is removed.");
            Ok(Default::default())
        },
        || path.try_exists().ok().map(|exists| !exists),
    )?;
    for line in restored {
        println!("Restored {line}");
    }
    for line in kept {
        println!("Changed since, left as it is: {line}");
    }
    Ok(())
}

/// The interface on which this profile is active.
fn active_device(uuid: &str) -> Result<Option<String>> {
    let listed = nmcli(&["-t", "-f", "UUID,DEVICE", "connection", "show", "--active"])?;
    Ok(listed
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(active, device)| *active == uuid && !device.is_empty())
        .map(|(_, device)| device.to_owned()))
}

fn association(interface: &str) -> Result<Values> {
    let out = output(WPA_CLI, 10, &["-p", WPA_SOCKETS, "-i", interface, "status"])?;
    ensure!(
        out.status.success(),
        "wpa_supplicant does not answer for {interface} ({}). The check needs root",
        out.status
    );
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect())
}

/// What the association lacks, or None when its state does not tell.
fn shortfalls(enterprise: bool, status: &Values) -> Option<Vec<String>> {
    if value(status, "wpa_state") != "COMPLETED" {
        return None;
    }
    let key_mgmt = status.get("key_mgmt")?;
    let mut found = Vec::new();
    let expected = if enterprise {
        key_mgmt.contains("EAP")
    } else {
        ["SAE", "SAE-EXT-KEY", "FT-SAE", "FT-SAE-EXT-KEY"].contains(&key_mgmt.as_str())
    };
    if !expected {
        let wanted = if enterprise { "802.1X" } else { "SAE" };
        found.push(format!("key management is {key_mgmt}, not {wanted}"));
    }
    // The line is absent when the association does not protect management frames.
    if !matches!(value(status, "pmf"), "1" | "2") {
        found.push("management frames are not protected (no PMF)".into());
    }
    for name in ["pairwise_cipher", "group_cipher"] {
        let cipher = status.get(name)?;
        if !["CCMP", "CCMP-256", "GCMP", "GCMP-256"].contains(&cipher.as_str()) {
            found.push(format!("{name} is {cipher}"));
        }
    }
    Some(found)
}

fn reactivate(uuid: &str) -> Result<()> {
    let out = output(NM, 60, &["--wait", "45", "connection", "up", "uuid", uuid])?;
    ensure!(
        out.status.success(),
        "The connection could not be activated: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Check what the live connection of this profile negotiated. Only a passing check succeeds.
pub fn verify(uuid: &str, reconnect: bool) -> Result<()> {
    record_path(uuid)?;
    let saved = Saved(uuid).read().context("Live link: unknown")?;
    let enterprise = match value(&saved, KEY_MGMT) {
        "wpa-psk" | "sae" => false,
        "wpa-eap" | "wpa-eap-suite-b-192" => true,
        _ => bail!("This profile has neither a personal nor an enterprise key management to check"),
    };
    if reconnect {
        eprintln!("Reconnecting profile {uuid}. The network is interrupted.");
        history::recorded(
            "wifi-reconnect",
            &[format!("connection {uuid}")],
            || reactivate(uuid),
            || active_device(uuid).ok().map(|device| device.is_some()),
        )?;
    }
    let device = active_device(uuid)
        .context("Live link: unknown")?
        .context("Live link: unknown. This profile is not connected")?;
    let status = association(&device).context("Live link: unknown")?;
    // The device may have moved to another profile while it was asked.
    ensure!(
        active_device(uuid).context("Live link: unknown")? == Some(device.clone()),
        "Live link: unknown. The connection changed during the check"
    );
    let found = shortfalls(enterprise, &status).with_context(|| {
        format!("Live link: unknown. wpa_supplicant reports no completed association on {device}")
    })?;
    for name in ["key_mgmt", "pairwise_cipher", "group_cipher", "pmf"] {
        let reported = status.get(name).map_or("absent", String::as_str);
        println!("{name}: {reported}");
    }
    ensure!(found.is_empty(), "Live link: failed. {}", found.join("; "));
    println!("Live link: passed on {device}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn values(pairs: &[(&str, &str)]) -> Values {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// A profile in memory. The next `fail` modifications drop `lost` instead of writing it.
    struct Fake {
        values: RefCell<Values>,
        lost: &'static str,
        fail: Cell<u32>,
    }

    impl Fake {
        fn new(key_mgmt: &str) -> Self {
            Self {
                values: RefCell::new(values(&[
                    (MAC, ""),
                    (POWERSAVE, "default"),
                    (KEY_MGMT, key_mgmt),
                    (PMF, "0"),
                    (PROTO, ""),
                    (PAIRWISE, ""),
                    (GROUP, ""),
                    (WPS, "0x0"),
                ])),
                lost: "",
                fail: Cell::new(0),
            }
        }
    }

    impl Profile for Fake {
        fn read(&self) -> Result<Values> {
            Ok(self.values.borrow().clone())
        }
        fn modify(&self, settings: &[(&str, &str)]) -> Result<()> {
            let failing = self.fail.get() > 0;
            self.fail.set(self.fail.get().saturating_sub(1));
            for (field, value) in settings {
                if !(failing && *field == self.lost) {
                    let mut values = self.values.borrow_mut();
                    values.insert((*field).to_owned(), (*value).to_owned());
                }
            }
            Ok(())
        }
    }

    #[test]
    fn each_key_management_has_its_case() {
        let case = |key: &str| plan(&values(&[(KEY_MGMT, key)])).map(|(_, settings)| settings);
        for personal in ["wpa-psk", "sae"] {
            assert!(case(personal).unwrap().contains(&(KEY_MGMT, "sae")));
        }
        for enterprise in ["wpa-eap", "wpa-eap-suite-b-192"] {
            let settings = case(enterprise).unwrap();
            assert!(settings.contains(&(PMF, "3")));
            assert!(settings.iter().all(|(field, _)| *field != KEY_MGMT));
        }
        for refused in ["", "owe", "none", "ieee8021x", "wpa-none"] {
            assert!(case(refused).is_err(), "{refused}");
        }
        assert!(plan(&values(&[])).is_err());
    }

    #[test]
    fn nmcli_fields_are_read_by_name() {
        let text = format!("{PMF}:3 (required)\n{MAC}:02:11:22:33:44:55\n{PROTO}:\n");
        let read = parse(&text);
        assert_eq!(value(&read, PMF), "3");
        assert_eq!(value(&read, MAC), "02:11:22:33:44:55");
        assert_eq!(value(&read, PROTO), "");
    }

    #[test]
    fn a_change_is_recorded_privately_and_undone_except_for_hand_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wifi/u.json");
        let profile = Fake::new("wpa-psk");
        let before = profile.read().unwrap();
        let (_, required) = plan(&before).unwrap();
        change(&profile, &path, required).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A second run keeps the first previous values.
        profile.modify(&[(PMF, "2")]).unwrap();
        change(&profile, &path, required).unwrap();
        assert_eq!(load(&path).unwrap().unwrap()[KEY_MGMT].before, "wpa-psk");
        assert_eq!(load(&path).unwrap().unwrap()[PMF].before, "2");
        profile.modify(&[(POWERSAVE, "enable")]).unwrap();
        let (restored, kept) = revert(&profile, &path).unwrap();
        assert_eq!(restored.len(), 7);
        assert_eq!(kept.len(), 1);
        let now = profile.read().unwrap();
        assert_eq!(value(&now, KEY_MGMT), "wpa-psk");
        assert_eq!(value(&now, POWERSAVE), "enable");
        assert_eq!(value(&now, PMF), "2");
        assert!(!path.exists());
        assert!(revert(&profile, &path).is_err());
    }

    #[test]
    fn a_failed_read_back_restores_the_previous_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("u.json");
        let mut profile = Fake::new("wpa-psk");
        profile.lost = PMF;
        profile.fail.set(1);
        let before = profile.read().unwrap();
        let (_, required) = plan(&before).unwrap();
        let error = format!("{:#}", change(&profile, &path, required).unwrap_err());
        assert!(error.contains("are restored"), "{error}");
        assert_eq!(profile.read().unwrap(), before);
        assert!(!path.exists());
    }

    #[test]
    fn only_a_completed_protected_association_passes() {
        let status = |key_mgmt: &str, pmf: &str, cipher: &str| {
            let mut status = values(&[
                ("wpa_state", "COMPLETED"),
                ("key_mgmt", key_mgmt),
                ("pairwise_cipher", cipher),
                ("group_cipher", cipher),
            ]);
            if !pmf.is_empty() {
                status.insert("pmf".to_owned(), pmf.to_owned());
            }
            status
        };
        let found = |enterprise, status: &Values| shortfalls(enterprise, status).unwrap().len();
        assert_eq!(found(false, &status("SAE", "2", "CCMP")), 0);
        assert_eq!(found(false, &status("WPA2-PSK", "1", "CCMP")), 1);
        assert_eq!(found(false, &status("WPA2-PSK", "", "CCMP")), 2);
        assert_eq!(found(false, &status("SAE", "", "TKIP")), 3);
        assert_eq!(found(true, &status("WPA2/IEEE 802.1X/EAP", "1", "CCMP")), 0);
        assert_eq!(
            found(true, &status("WPA2-EAP-SUITE-B-192", "2", "GCMP-256")),
            0
        );
        assert_eq!(found(true, &status("WPA2-PSK", "1", "CCMP")), 1);
        let mut scanning = status("SAE", "2", "CCMP");
        scanning.insert("wpa_state".to_owned(), "SCANNING".to_owned());
        assert_eq!(shortfalls(false, &scanning), None);
        assert_eq!(
            shortfalls(false, &values(&[("wpa_state", "COMPLETED")])),
            None
        );
        assert_eq!(shortfalls(false, &values(&[])), None);
    }

    #[test]
    fn a_radio_is_read_back_from_the_nmcli_answer() {
        assert_eq!(radio_state("enabled\n", true), Some(true));
        assert_eq!(radio_state("enabled\n", false), Some(false));
        assert_eq!(radio_state("disabled\n", false), Some(true));
        assert_eq!(radio_state("disabled\n", true), Some(false));
        assert_eq!(radio_state("", false), None);
        assert_eq!(radio_state("missing\n", false), None);
    }
}
