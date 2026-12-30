// SPDX-License-Identifier: MPL-2.0
use crate::execute;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::ErrorKind,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};
use tungral_kernel::Profile;
use tungral_kernel::{deployment::history, probe};

const BLUEZ: &str = "/usr/bin/bluetoothctl";
/// Above the limit that bluetoothctl is given itself, which a stuck one would not keep.
const ANSWER: Duration = Duration::from_secs(8);
/// Long enough for a restart of bluetoothd.
const SILENCE: Duration = Duration::from_secs(60);

fn bluetoothctl(args: &[&str]) -> Result<String> {
    let mut command = Command::new(BLUEZ);
    command.args(["--timeout", "5"]).args(args);
    let out = probe::bounded(&mut command, ANSWER).context("bluetoothctl gave no answer")?;
    ensure!(
        out.status.success(),
        "bluetoothctl {args:?} ({})",
        out.status
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The settings of the shipped fragment, to be merged into main.conf by the administrator.
const FRAGMENT: &str = include_str!("../../../configs/bluetooth/tungral.main.conf.fragment");

// A blocked adapter stays off across reboots because systemd-rfkill restores the switch.
pub fn power(on: bool) -> Result<()> {
    let rfkill = |action| execute(Command::new("/usr/sbin/rfkill").args([action, "bluetooth"]));
    if on {
        rfkill("unblock")?;
    }
    let state = if on { "on" } else { "off" };
    let powered = bluetoothctl(&["power", state]);
    if !on {
        // The block also switches the radio off when BlueZ did not answer.
        rfkill("block")?;
    }
    let blocked = switches(Path::new("/sys/class/rfkill"), "bluetooth")?;
    ensure!(
        blocked.iter().all(|soft| *soft != on),
        "The rfkill state of Bluetooth is not {state}"
    );
    // Without a switch nothing confirms the state, so the answer of BlueZ has to.
    if on || blocked.is_empty() {
        powered?;
    }
    if on {
        ensure!(
            bluetoothctl(&["show"])?
                .lines()
                .any(|l| l.trim() == "Powered: yes"),
            "The Bluetooth adapter is not powered"
        );
    }
    Ok(())
}

/// Whether each Bluetooth rfkill switch is soft blocked.
pub(crate) fn switches(class: &Path, kind: &str) -> Result<Vec<bool>> {
    let mut blocked = Vec::new();
    for entry in fs::read_dir(class).context("Cannot read rfkill")? {
        let base = entry?.path();
        let name = match fs::read_to_string(base.join("type")) {
            Ok(name) => name,
            // Removed meanwhile, or a Wi-Fi phy of another network namespace.
            Err(e) if e.kind() == ErrorKind::NotFound && kind != "wlan" => continue,
            Err(e) => return Err(e.into()),
        };
        if name.trim() == kind {
            blocked.push(fs::read_to_string(base.join("soft"))?.trim() == "1");
        }
    }
    Ok(blocked)
}

/// Lower case `section.key` and value of each setting.
fn settings(text: &str) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut found = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.to_owned();
        } else if !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
        {
            // GKeyFile takes the last of repeated keys and compares names with case.
            let name = format!("{section}.{}", key.trim());
            found.retain(|(known, _)| *known != name);
            found.push((name, value.trim().to_owned()));
        }
    }
    found
}

fn config_warnings(directory: &Path) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    match fs::read_to_string(directory.join("main.conf")) {
        Ok(text) => {
            let effective = settings(&text);
            if settings(FRAGMENT).iter().any(|s| !effective.contains(s)) {
                warnings
                    .push("BlueZ: /etc/bluetooth/main.conf lacks settings of the Tungral fragment");
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            warnings.push("BlueZ: /etc/bluetooth/main.conf lacks settings of the Tungral fragment")
        }
        Err(_) => warnings.push("BlueZ: state of /etc/bluetooth/main.conf unknown"),
    }
    match fs::read_dir(directory.join("main.conf.d")) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                warnings.push("BlueZ ignores the files in /etc/bluetooth/main.conf.d");
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => warnings.push("BlueZ: state of /etc/bluetooth/main.conf.d unknown"),
    }
    warnings
}

pub fn warnings() -> Vec<&'static str> {
    if !Path::new("/usr/libexec/bluetooth/bluetoothd").exists() {
        return Vec::new();
    }
    config_warnings(Path::new("/etc/bluetooth"))
}

/// Without a valid profile connections are still reported. No other profile's idle limit is
/// used, so the controller is not switched off until the profile is valid again.
fn idle_limit(profile: Result<Profile>, invalid: &mut Option<String>) -> Option<u32> {
    match profile {
        Ok(profile) => {
            *invalid = None;
            Some(profile.bluetooth_idle_s)
        }
        Err(e) => {
            let reason = format!("{e:#}");
            if invalid.as_ref() != Some(&reason) {
                eprintln!("Profile invalid, the idle power-off is suspended: {reason}");
            }
            *invalid = Some(reason);
            None
        }
    }
}

/// Addresses of the connected devices.
fn connected() -> Result<Vec<String>> {
    Ok(bluetoothctl(&["devices", "Connected"])?
        .lines()
        .filter_map(|line| line.strip_prefix("Device ")?.split_whitespace().next())
        .map(str::to_owned)
        .collect())
}

/// When the controller was last seen in use. While BlueZ does not answer, whether it is in use
/// is unknown, so the idle time starts anew. A silence longer than a restart ends the watch.
struct Activity {
    last: Instant,
    silent_since: Option<Instant>,
}

impl Activity {
    fn note(&mut self, devices: Result<Vec<String>>, now: Instant) -> Result<Vec<String>> {
        match devices {
            Ok(devices) => {
                self.silent_since = None;
                if !devices.is_empty() {
                    self.last = now;
                }
                Ok(devices)
            }
            Err(e) => {
                let since = *self.silent_since.get_or_insert_with(|| {
                    eprintln!("BlueZ does not answer, the idle time starts anew: {e:#}");
                    now
                });
                self.last = now;
                if now.duration_since(since) >= SILENCE {
                    return Err(e.context("Cannot read BlueZ state"));
                }
                Ok(Vec::new())
            }
        }
    }
}

pub fn watch(allowed: &str) -> Result<()> {
    let mut activity = Activity {
        last: Instant::now(),
        silent_since: None,
    };
    let mut invalid = None;
    loop {
        let idle = idle_limit(tungral_kernel::selected(None), &mut invalid);
        for address in activity.note(connected(), Instant::now())? {
            if !allowed
                .lines()
                .any(|a| a.trim().eq_ignore_ascii_case(&address))
            {
                eprintln!("BlueZ connection from an untrusted device");
            }
        }
        if activity.silent_since.is_none()
            && idle.is_some_and(|idle| activity.last.elapsed() >= Duration::from_secs(idle.into()))
        {
            return history::recorded_closing(
                "radio",
                &["bluetooth=off".to_owned()],
                || power(false),
                || {
                    let blocked = switches(Path::new("/sys/class/rfkill"), "bluetooth").ok()?;
                    (!blocked.is_empty()).then(|| blocked.iter().all(|blocked| *blocked))
                },
            );
        }
        thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_bluez_is_neither_idle_nor_in_use() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut activity = Activity {
            last: start,
            silent_since: None,
        };
        assert!(activity.note(Ok(Vec::new()), at(10)).unwrap().is_empty());
        assert_eq!(activity.last, start);
        // A restart: the idle time starts anew and the watch goes on.
        for s in [20, 79] {
            assert!(activity.note(Err(anyhow::anyhow!("x")), at(s)).is_ok());
            assert_eq!(activity.last, at(s));
        }
        assert!(activity.note(Ok(vec!["a".into()]), at(85)).unwrap() == ["a"]);
        assert_eq!((activity.last, activity.silent_since), (at(85), None));
        assert!(activity.note(Err(anyhow::anyhow!("x")), at(90)).is_ok());
        assert!(activity.note(Err(anyhow::anyhow!("x")), at(150)).is_err());
    }

    #[test]
    fn only_bluetooth_switches_count() {
        let dir = tempfile::tempdir().unwrap();
        assert!(switches(dir.path(), "bluetooth").unwrap().is_empty());
        for (name, kind, soft) in [("rfkill0", "wlan", "0"), ("rfkill1", "bluetooth", "1")] {
            let base = dir.path().join(name);
            fs::create_dir(&base).unwrap();
            fs::write(base.join("type"), format!("{kind}\n")).unwrap();
            fs::write(base.join("soft"), format!("{soft}\n")).unwrap();
        }
        fs::create_dir(dir.path().join("rfkill2")).unwrap();
        assert_eq!(switches(dir.path(), "bluetooth").unwrap(), [true]);
        assert!(switches(&dir.path().join("missing"), "bluetooth").is_err());
    }

    #[test]
    fn only_main_conf_counts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert_eq!(config_warnings(root).len(), 1);
        fs::create_dir(root.join("main.conf.d")).unwrap();
        fs::write(root.join("main.conf.d/99-tungral.conf"), FRAGMENT).unwrap();
        fs::write(root.join("main.conf"), "[General]\n#Privacy=device\n").unwrap();
        assert_eq!(config_warnings(root).len(), 2);
        fs::write(root.join("main.conf"), FRAGMENT).unwrap();
        assert_eq!(config_warnings(root).len(), 1);
        fs::remove_file(root.join("main.conf.d/99-tungral.conf")).unwrap();
        assert!(config_warnings(root).is_empty());
        let later = format!("{FRAGMENT}\n[Policy]\nAutoEnable=true\n");
        fs::write(root.join("main.conf"), later).unwrap();
        assert_eq!(config_warnings(root).len(), 1);
    }

    #[test]
    fn an_invalid_profile_has_no_idle_limit() {
        let mut invalid = None;
        let good = tungral_kernel::profile("balanced");
        assert!(idle_limit(good, &mut invalid).is_some() && invalid.is_none());
        let bad = idle_limit(tungral_kernel::profile("bogus"), &mut invalid);
        assert!(bad.is_none() && invalid.is_some());
        let again = tungral_kernel::profile("balanced");
        assert!(idle_limit(again, &mut invalid).is_some() && invalid.is_none());
    }
}
