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
use tungral_kernel::deployment::history;

const BLUEZ: &str = "/usr/bin/bluetoothctl";

/// The settings of the shipped fragment, to be merged into main.conf by the administrator.
const FRAGMENT: &str = include_str!("../../../configs/bluetooth/tungral.main.conf.fragment");

// A blocked adapter stays off across reboots because systemd-rfkill restores the switch.
pub fn power(on: bool) -> Result<()> {
    let rfkill = |action| execute(Command::new("/usr/sbin/rfkill").args([action, "bluetooth"]));
    if on {
        rfkill("unblock")?;
    }
    let state = if on { "on" } else { "off" };
    let powered = execute(Command::new(BLUEZ).args(["--timeout", "5", "power", state]));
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
        let shown = Command::new(BLUEZ)
            .args(["--timeout", "5", "show"])
            .output()?;
        ensure!(
            shown.status.success()
                && String::from_utf8_lossy(&shown.stdout)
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
        if fs::read_to_string(base.join("type"))?.trim() == kind {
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

pub fn watch(allowed: &str) -> Result<()> {
    let mut last = Instant::now();
    loop {
        let idle = tungral_kernel::selected(None)?.bluetooth_idle_s;
        let result = Command::new(BLUEZ)
            .args(["--timeout", "5", "devices", "Connected"])
            .output()?;
        ensure!(result.status.success(), "Cannot read BlueZ state");
        let text = String::from_utf8(result.stdout)?;
        for address in text
            .lines()
            .filter_map(|s| s.strip_prefix("Device ")?.split_whitespace().next())
        {
            if !allowed
                .lines()
                .any(|a| a.trim().eq_ignore_ascii_case(address))
            {
                eprintln!("BlueZ connection from an untrusted device");
            }
            last = Instant::now();
        }
        if last.elapsed() >= Duration::from_secs(idle.into()) {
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
    fn only_bluetooth_switches_count() {
        let dir = tempfile::tempdir().unwrap();
        assert!(switches(dir.path(), "bluetooth").unwrap().is_empty());
        for (name, kind, soft) in [("rfkill0", "wlan", "0"), ("rfkill1", "bluetooth", "1")] {
            let base = dir.path().join(name);
            fs::create_dir(&base).unwrap();
            fs::write(base.join("type"), format!("{kind}\n")).unwrap();
            fs::write(base.join("soft"), format!("{soft}\n")).unwrap();
        }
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
}
