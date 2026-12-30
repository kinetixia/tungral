// SPDX-License-Identifier: MPL-2.0
//! What the kernel, NetworkManager and BlueZ say about each kind of radio.
use crate::cached::Cache;
use anyhow::{Result, ensure};
use rustix::time::{ClockId, clock_gettime};
use serde_json::{Map, Value, json};
use std::{fs, io::ErrorKind, path::Path, process::Command};
use tungral_kernel::probe;

/// The rfkill types that are reported, each with the kernel class that lists its devices.
/// UWB has no class, so only a switch shows it.
const KINDS: [(&str, Option<&str>); 6] = [
    ("wlan", Some("ieee80211")),
    ("bluetooth", Some("bluetooth")),
    ("wwan", Some("wwan")),
    ("nfc", Some("nfc")),
    ("uwb", None),
    ("gps", Some("gnss")),
];

pub fn known(kind: &str) -> bool {
    KINDS.iter().any(|(name, _)| *name == kind)
}

/// Soft and hard block of one switch, or what kept them from being read.
type Switch = std::result::Result<(bool, bool), &'static str>;

const GONE: &str = "an rfkill switch has no attributes";
const HIDDEN: &str = "a Wi-Fi device of another network namespace cannot be read";

/// sysfs hides the attributes of a phy in another network namespace but keeps the class link.
/// None when the switch was removed meanwhile.
fn hidden(entry: &Path) -> Option<&'static str> {
    match fs::read_link(entry) {
        Ok(target) if target.components().any(|c| c.as_os_str() == "ieee80211") => Some(HIDDEN),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        _ => Some(GONE),
    }
}

struct Switches {
    of_kind: Vec<Switch>,
    /// A switch of unknown kind, or an unlisted directory, may belong to any kind.
    missed: Option<&'static str>,
}

fn attribute(path: &Path) -> std::result::Result<String, &'static str> {
    fs::read_to_string(path)
        .map(|text| text.trim().to_owned())
        .map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => "permission denied for an rfkill switch",
            ErrorKind::NotFound => GONE,
            _ => "an rfkill switch cannot be read",
        })
}

fn switches(class: &Path, kind: &str) -> Switches {
    let mut found = Switches {
        of_kind: Vec::new(),
        missed: None,
    };
    let entries = match fs::read_dir(class) {
        Ok(entries) => entries,
        // Without rfkill in the kernel there is no switch.
        Err(e) if e.kind() == ErrorKind::NotFound => return found,
        Err(_) => {
            found.missed = Some("the rfkill switches cannot be listed");
            return found;
        }
    };
    let flag = |path: std::path::PathBuf| match attribute(&path)?.as_str() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err("an rfkill switch holds an unexpected value"),
    };
    for entry in entries {
        let Ok(entry) = entry else {
            found.missed = Some("the rfkill switches cannot be listed");
            continue;
        };
        let base = entry.path();
        match attribute(&base.join("type")) {
            Ok(name) if name == kind => found.of_kind.push(
                flag(base.join("soft"))
                    .and_then(|soft| flag(base.join("hard")).map(|hard| (soft, hard))),
            ),
            Ok(_) => {}
            Err(GONE) => match hidden(&base) {
                Some(HIDDEN) if kind == "wlan" => found.of_kind.push(Err(HIDDEN)),
                Some(HIDDEN) | None => {}
                Some(reason) => found.missed = Some(reason),
            },
            Err(reason) => found.missed = Some(reason),
        }
    }
    found
}

/// Device names in a kernel class, empty when the kernel has no such class.
fn devices(class: &Path) -> std::result::Result<Vec<String>, &'static str> {
    match fs::read_dir(class) {
        Ok(entries) => entries
            .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<_>>()
            .map_err(|_| "the devices cannot be listed"),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err("the devices cannot be listed"),
    }
}

/// `off` only when every switch of the kind is blocked. `on` when one is known to be unblocked.
fn judge(sys: &Path, kind: &str, class: Option<&str>) -> Value {
    let Switches { of_kind, missed } = switches(&sys.join("rfkill"), kind);
    let mut reason = missed.or_else(|| of_kind.iter().find_map(|s| s.err()));
    let listed = class.map(|class| devices(&sys.join(class)));
    let present = match &listed {
        _ if !of_kind.is_empty() => Some(true),
        Some(Ok(names)) => Some(!names.is_empty()),
        Some(Err(why)) => {
            reason = reason.or(Some(why));
            None
        }
        None => None,
    };
    let read: Vec<(bool, bool)> = of_kind.iter().filter_map(|s| s.ok()).collect();
    let complete = !read.is_empty() && read.len() == of_kind.len() && missed.is_none();
    let all = |blocked: fn(&(bool, bool)) -> bool| complete.then(|| read.iter().all(blocked));
    let state = if read.iter().any(|(soft, hard)| !soft && !hard) {
        "on"
    } else if complete {
        "off"
    } else if reason.is_some() {
        "unknown"
    } else if present == Some(true) {
        "no_switch"
    } else if present == Some(false) {
        "absent"
    } else {
        reason = Some("no rfkill switch, and the kernel does not list these devices");
        "unknown"
    };
    json!({
        "state": state,
        "present": present,
        "switch": if of_kind.is_empty() && missed.is_some() { None } else { Some(!of_kind.is_empty()) },
        "soft_blocked": all(|s| s.0),
        "hard_blocked": all(|s| s.1),
        "powered": null,
        "reason": reason,
    })
}

/// A property of a service that already runs. The call never starts one.
fn property(service: &str, path: &str, interface: &str, name: &str) -> Option<bool> {
    let out = probe::output(
        Command::new("/usr/bin/busctl")
            .args(["--system", "--auto-start=no", "--timeout=2", "get-property"])
            .args([service, path, interface, name])
            .env("LC_ALL", "C"),
    )
    .ok()?;
    match String::from_utf8_lossy(&out.stdout).trim() {
        "b true" if out.status.success() => Some(true),
        "b false" if out.status.success() => Some(false),
        _ => None,
    }
}

/// Whether NetworkManager has the radio enabled, or BlueZ an adapter powered.
fn powered(kind: &str) -> Option<std::result::Result<bool, &'static str>> {
    let manager = |name| {
        property(
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            name,
        )
        .ok_or("NetworkManager reports no radio state")
    };
    match kind {
        "wlan" => Some(manager("WirelessEnabled")),
        "wwan" => Some(manager("WwanEnabled")),
        "bluetooth" => {
            let adapters = devices(Path::new("/sys/class/bluetooth")).ok()?;
            let mut any = None;
            // Connections are listed as hci0:N, adapters as hciN.
            for adapter in adapters.iter().filter(|name| !name.contains(':')) {
                let path = format!("/org/bluez/{adapter}");
                match property("org.bluez", &path, "org.bluez.Adapter1", "Powered") {
                    Some(on) => any = Some(on || any.unwrap_or(false)),
                    None => return Some(Err("BlueZ reports no power state")),
                }
            }
            any.map(Ok)
        }
        _ => None,
    }
}

/// What a change of a radio shows in without asking a service: the switches and the adapters.
fn signature(sys: &Path) -> String {
    let mut parts: Vec<String> = devices(&sys.join("rfkill"))
        .unwrap_or_default()
        .iter()
        .map(|name| {
            let of = |file| attribute(&sys.join("rfkill").join(name).join(file)).ok();
            format!("{name} {:?} {:?} {:?}", of("type"), of("soft"), of("hard"))
        })
        .chain(devices(&sys.join("bluetooth")).unwrap_or_default())
        .collect();
    parts.sort();
    parts.join(";")
}

type Powered = Option<std::result::Result<bool, &'static str>>;

/// NetworkManager answers for both Wi-Fi and mobile radios. One that did not answer is not
/// asked again in the same report, as every call would wait for its limit.
fn once(kind: &str, silent: &mut Option<&'static str>, ask: impl FnOnce() -> Powered) -> Powered {
    let manager = matches!(kind, "wlan" | "wwan");
    if manager && let Some(why) = *silent {
        return Some(Err(why));
    }
    let answer = ask();
    if manager && let Some(Err(why)) = answer {
        *silent = Some(why);
    }
    answer
}

pub fn report() -> Value {
    static POWERED: [Cache<Option<std::result::Result<bool, &str>>>; 3] =
        [Cache::new(), Cache::new(), Cache::new()];
    let key = signature(Path::new("/sys/class"));
    let time = clock_gettime(ClockId::Boottime);
    let now = time.tv_sec.unsigned_abs() * 1000 + time.tv_nsec.unsigned_abs() / 1_000_000;
    let mut radios = Map::new();
    let mut silent = None;
    for (kind, class) in KINDS {
        let mut radio = judge(Path::new("/sys/class"), kind, class);
        if radio["present"] == true {
            let cache = ["wlan", "wwan", "bluetooth"]
                .iter()
                .position(|k| *k == kind);
            let answer = cache.and_then(|i| {
                let (answer, asked) = POWERED[i].get(
                    &key,
                    now,
                    |_| true,
                    || once(kind, &mut silent, || powered(kind)),
                );
                radio["powered_sample_boot_seconds"] = json!(asked / 1000);
                // A cached answer counts too.
                once(kind, &mut silent, || answer)
            });
            match answer {
                Some(Ok(on)) => radio["powered"] = json!(on),
                Some(Err(why)) if radio["reason"].is_null() => radio["reason"] = json!(why),
                _ => {}
            }
        }
        radios.insert(kind.to_owned(), radio);
    }
    Value::Object(radios)
}

fn allowed(class: &Path, kind: &str, on: bool) -> Result<()> {
    let found = switches(class, kind);
    // NetworkManager and BlueZ can switch their radios off without an rfkill switch.
    let service = !on && matches!(kind, "wlan" | "wwan" | "bluetooth");
    ensure!(
        !found.of_kind.is_empty() || found.missed.is_some() || service,
        "No rfkill switch for {kind}, so it cannot be controlled"
    );
    ensure!(
        !on || !found.of_kind.iter().any(|s| matches!(s, Ok((_, true)))),
        "{kind} is hard blocked by a hardware switch or the firmware, software cannot turn it on"
    );
    Ok(())
}

/// Refuse a request that cannot succeed before anything is changed.
pub fn check(kind: &str, on: bool) -> Result<()> {
    allowed(Path::new("/sys/class/rfkill"), kind, on)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn switch(sys: &Path, name: &str, kind: &str, soft: &str, hard: &str) {
        let base = sys.join("rfkill").join(name);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("type"), format!("{kind}\n")).unwrap();
        fs::write(base.join("soft"), format!("{soft}\n")).unwrap();
        fs::write(base.join("hard"), format!("{hard}\n")).unwrap();
    }

    #[test]
    fn a_manager_that_did_not_answer_is_asked_once() {
        let mut silent = None;
        let mut calls = 0;
        for kind in ["wlan", "wwan", "bluetooth"] {
            once(kind, &mut silent, || {
                calls += 1;
                Some(Err("NetworkManager reports no radio state"))
            });
        }
        assert_eq!(calls, 2);
    }

    #[test]
    fn off_only_when_every_switch_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path();
        let nfc = || judge(sys, "nfc", Some("nfc"));
        assert_eq!(nfc()["state"], "absent");
        assert_eq!(judge(sys, "uwb", None)["state"], "unknown");
        fs::create_dir_all(sys.join("nfc/nfc0")).unwrap();
        assert_eq!(nfc()["state"], "no_switch");
        assert!(allowed(&sys.join("rfkill"), "nfc", true).is_err());
        assert!(allowed(&sys.join("rfkill"), "nfc", false).is_err());
        assert!(allowed(&sys.join("rfkill"), "wwan", false).is_ok());
        assert!(allowed(&sys.join("rfkill"), "wwan", true).is_err());
        switch(sys, "rfkill0", "nfc", "1", "0");
        assert_eq!(
            (&nfc()["state"], &nfc()["soft_blocked"]),
            (&json!("off"), &json!(true))
        );
        assert!(allowed(&sys.join("rfkill"), "nfc", true).is_ok());
        switch(sys, "rfkill1", "nfc", "0", "0");
        assert_eq!(nfc()["state"], "on");
        switch(sys, "rfkill1", "nfc", "0", "1");
        assert_eq!(
            (&nfc()["state"], &nfc()["hard_blocked"]),
            (&json!("off"), &json!(false))
        );
        let refused = allowed(&sys.join("rfkill"), "nfc", true).unwrap_err();
        assert!(refused.to_string().contains("hard blocked"));
        assert!(allowed(&sys.join("rfkill"), "nfc", false).is_ok());
        // A switch that cannot be read is never taken for a blocked one.
        switch(sys, "rfkill1", "nfc", "what", "0");
        assert_eq!(nfc()["state"], "unknown");
        assert!(nfc()["reason"].is_string() && nfc()["soft_blocked"].is_null());
        fs::remove_file(sys.join("rfkill/rfkill1/type")).unwrap();
        assert_eq!(nfc()["state"], "unknown");
        assert!(allowed(&sys.join("rfkill"), "bluetooth", false).is_ok());
    }

    #[test]
    fn a_phy_of_another_namespace_hides_only_wifi() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path();
        switch(sys, "rfkill0", "wlan", "1", "0");
        fs::create_dir_all(sys.join("devices/ieee80211/phy1/rfkill1")).unwrap();
        std::os::unix::fs::symlink(
            sys.join("devices/ieee80211/phy1/rfkill1"),
            sys.join("rfkill/rfkill1"),
        )
        .unwrap();
        assert_eq!(judge(sys, "nfc", Some("nfc"))["state"], "absent");
        let wlan = judge(sys, "wlan", Some("ieee80211"));
        assert_eq!(
            (&wlan["state"], &wlan["reason"]),
            (&json!("unknown"), &json!(HIDDEN))
        );
        switch(sys, "rfkill0", "wlan", "0", "0");
        assert_eq!(judge(sys, "wlan", Some("ieee80211"))["state"], "on");
    }
}
