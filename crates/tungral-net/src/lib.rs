// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
mod apt;
pub mod bluetooth;
pub mod cellular;
pub mod firewall;
mod offline;
pub use offline::warnings as offline_warnings;
pub mod wids;
pub mod wifi;

use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command, time::Duration};
use tungral_kernel::{
    deployment::{history, storage},
    evidence::{self, Observation},
    read,
};

pub fn execute(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    ensure!(status.success(), "{:?} ({status})", cmd.get_program());
    Ok(())
}

/// The soft state of every rfkill switch of this kind, or of the NetworkManager radio setting.
/// None when it cannot be read or there is no such radio.
fn radio_is(kind: &str, on: bool) -> Option<bool> {
    if let "wlan" | "wwan" = kind {
        return wifi::radio_is(kind, on);
    }
    rfkill_is(Path::new("/sys/class/rfkill"), kind, on)
}

fn rfkill_is(class: &Path, kind: &str, on: bool) -> Option<bool> {
    let blocked = bluetooth::switches(class, kind).ok()?;
    (!blocked.is_empty()).then(|| blocked.iter().all(|blocked| *blocked != on))
}

pub fn radio(kind: &str, on: bool) -> Result<()> {
    ensure!(
        matches!(kind, "wlan" | "wwan" | "bluetooth" | "nfc" | "uwb"),
        "Unknown radio"
    );
    // NetworkManager and systemd-rfkill keep the choice across reboots.
    let key = [format!("{kind}={}", if on { "on" } else { "off" })];
    let (run, verify) = (|| switch(kind, on), || radio_is(kind, on));
    if on {
        history::recorded("radio", &key, run, verify)
    } else {
        history::recorded_closing("radio", &key, run, verify)
    }
}

fn switch(kind: &str, on: bool) -> Result<()> {
    match kind {
        "wlan" | "wwan" => wifi::radio(kind, on),
        "bluetooth" => bluetooth::power(on),
        "nfc" | "uwb" => execute(
            Command::new("/usr/sbin/rfkill").args([if on { "unblock" } else { "block" }, kind]),
        ),
        _ => anyhow::bail!("Unknown radio"),
    }
}

fn recent(path: &str, ttl: u64) -> Option<Value> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > 4096 || meta.modified().ok()?.elapsed().ok()? > Duration::from_secs(ttl) {
        return None;
    }
    serde_json::from_str(&read(path)?).ok()
}

// Read whatever its age, so that a loader that stopped is told apart from one that never reported.
fn sample(path: &str) -> (Option<u64>, Option<Value>) {
    let age = fs::metadata(path)
        .ok()
        .filter(|meta| meta.len() <= 4096)
        .and_then(|meta| meta.modified().ok()?.elapsed().ok())
        .map(|age| age.as_secs());
    let mode = age.and_then(|_| serde_json::from_str::<Value>(&read(path)?).ok());
    (age, mode.map(|report| report["mode"].clone()))
}

/// The loader's report while it is current, and the age and mode of the last one at any age.
pub fn refresh_lsm(report: &mut Value) {
    let path = "/run/tungral-lsm/status.json";
    let (age, mode) = sample(path);
    report["lsm"] = json!(recent(path, 15));
    report["lsm_sample_age_seconds"] = json!(age);
    report["lsm_mode"] = json!(mode);
}

/// `stale` is a result of an earlier device instance, boot or suspend cycle, or an expired one.
fn attestation(
    device: Option<&str>,
    record: Option<&Value>,
    now: Option<&Observation>,
) -> &'static str {
    let (Some(path), Some(record), Some(now)) = (
        device.filter(|path| tungral_kernel::tpm_index(path).is_some()),
        record,
        now,
    ) else {
        return "unavailable";
    };
    let state = match record["state"].as_str() {
        Some("valid") if record["device"] == path => "valid",
        Some("failed") if record["device"] == path => "failed",
        _ => return "unavailable",
    };
    match Observation::deserialize(&record["observed"]) {
        Ok(then) if then.holds_at(now) => state,
        _ => "stale",
    }
}

fn wids_state(configured: bool, running: bool, fresh: bool) -> &'static str {
    match (configured, running, fresh) {
        (false, _, _) => "unconfigured",
        (true, false, _) => "inactive",
        (true, true, false) => "no_recent_frames",
        (true, true, true) => "monitoring",
    }
}

pub fn status() -> Result<Value> {
    let mut report = tungral_kernel::audit()?;
    let mut radios = serde_json::Map::new();
    if let Ok(entries) = fs::read_dir("/sys/class/rfkill") {
        for entry in entries.flatten() {
            let base = entry.path();
            if let (Some(kind), Some(soft), Some(hard)) = (
                read(base.join("type")),
                read(base.join("soft")),
                read(base.join("hard")),
            ) {
                let on = soft == "0" && hard == "0";
                let prev = radios.get(&kind).and_then(Value::as_bool).unwrap_or(false);
                radios.insert(kind, json!(prev || on));
            }
        }
    }
    report["radios"] = Value::Object(radios);
    // The daemon's own mount table hides /home, so ask for the one of PID 1.
    report["temporary_homes"] = json!(storage::temporary_homes(
        read("/proc/1/mountinfo").as_deref()
    ));
    report["wg0"] = json!(Path::new("/sys/class/net/wg0").exists());
    let wids = recent("/run/tungral-wids/status.json", 30);
    let running = Path::new("/run/tungral-wids").is_dir();
    report["wids_status"] = json!(wids_state(
        Path::new("/etc/tungral/wids.json").is_file(),
        running,
        wids.is_some()
    ));
    report["wids"] = json!(wids);
    refresh_lsm(&mut report);
    refresh_attestation(&mut report);
    Ok(report)
}

// The device and cache lifetime must be checked even on a cached D-Bus read.
pub fn refresh_attestation(report: &mut Value) {
    let device = tungral_kernel::tpm_device();
    report["tpm_device"] = json!(device.is_some());
    // The record's file time follows the settable clock, so its age is taken from its content.
    let record = fs::metadata("/run/tungral-attest/status.json")
        .ok()
        .filter(|meta| meta.len() <= 4096)
        .and_then(|_| read("/run/tungral-attest/status.json"))
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let now = device.as_deref().and_then(evidence::observe);
    let state = attestation(device.as_deref(), record.as_ref(), now.as_ref());
    report["attestation_status"] = json!(state);
    report["attestation"] = match state {
        "valid" => json!(true),
        "failed" => json!(false),
        _ => Value::Null,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_radio_is_read_back_from_every_switch_of_its_kind() {
        let d = tempfile::tempdir().unwrap();
        let switch = |name: &str, soft: &str| {
            let base = d.path().join(name);
            std::fs::create_dir_all(&base).unwrap();
            std::fs::write(base.join("type"), "nfc\n").unwrap();
            std::fs::write(base.join("soft"), soft).unwrap();
        };
        assert_eq!(rfkill_is(d.path(), "nfc", false), None);
        switch("rfkill0", "1\n");
        assert_eq!(rfkill_is(d.path(), "nfc", false), Some(true));
        assert_eq!(rfkill_is(d.path(), "nfc", true), Some(false));
        switch("rfkill1", "0\n");
        assert_eq!(rfkill_is(d.path(), "nfc", false), Some(false));
        assert_eq!(rfkill_is(d.path(), "nfc", true), Some(false));
        assert_eq!(rfkill_is(&d.path().join("absent"), "nfc", false), None);
    }

    #[test]
    fn hardware_cache_is_bound_to_device() {
        let seen = Observation {
            boot_id: "a".into(),
            device_number: 1,
            node_inode: 2,
            sysfs_inode: 3,
            boot_ms: 10_000,
            suspended_ms: 0,
            suspends: None,
        };
        let now = Some(&seen);
        let r = json!({"device":"/dev/tpmrm0","state":"valid","observed":seen});
        let sim = json!({"device":"/dev/tpmrm0","state":"simulated","observed":seen});
        assert_eq!(attestation(Some("/dev/tpmrm0"), Some(&r), now), "valid");
        for fake in ["/tmp/test.sock", "/dev/null", "/dev/tpm+1", "swtpm"] {
            let record = json!({"device":fake,"state":"valid","observed":seen});
            assert_eq!(attestation(Some(fake), Some(&record), now), "unavailable");
        }
        assert_eq!(attestation(None, Some(&r), now), "unavailable");
        assert_eq!(attestation(Some("/dev/tpm0"), Some(&r), now), "unavailable");
        assert_eq!(
            attestation(Some("/dev/tpmrm0"), Some(&sim), now),
            "unavailable"
        );
        assert_eq!(attestation(Some("/dev/tpm0"), None, now), "unavailable");
        assert_eq!(
            attestation(Some("/dev/tpmrm0"), Some(&r), None),
            "unavailable"
        );
        // The same path after the device was removed and added again, and a record without
        // an observation.
        let mut added = seen.clone();
        added.node_inode += 10;
        assert_eq!(
            attestation(Some("/dev/tpmrm0"), Some(&r), Some(&added)),
            "stale"
        );
        let unbound = json!({"device":"/dev/tpmrm0","state":"valid"});
        assert_eq!(
            attestation(Some("/dev/tpmrm0"), Some(&unbound), now),
            "stale"
        );
    }
    #[test]
    fn an_old_sample_keeps_its_age_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let path = path.to_str().unwrap();
        assert_eq!(sample(path), (None, None));
        let file = fs::File::create(path).unwrap();
        fs::write(path, r#"{"mode":"enforce"}"#).unwrap();
        file.set_modified(std::time::SystemTime::now() - Duration::from_secs(90))
            .unwrap();
        let (age, mode) = sample(path);
        assert!(age.is_some_and(|age| age >= 90));
        assert_eq!(mode, Some(json!("enforce")));
        assert!(recent(path, 15).is_none());
    }
    #[test]
    fn monitor_states() {
        assert_eq!(wids_state(false, false, false), "unconfigured");
        assert_eq!(wids_state(true, false, false), "inactive");
        assert_eq!(wids_state(true, true, false), "no_recent_frames");
        assert_eq!(wids_state(true, true, true), "monitoring");
    }
}
