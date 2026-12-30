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
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command, time::Duration};
use tungral_kernel::{deployment::storage, read};

pub fn execute(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    ensure!(status.success(), "{:?} ({status})", cmd.get_program());
    Ok(())
}

pub fn radio(kind: &str, on: bool) -> Result<()> {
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

fn attestation(device: Option<&str>, record: Option<&Value>) -> &'static str {
    if !matches!(device, Some("/dev/tpmrm0" | "/dev/tpm0")) {
        return "unavailable";
    }
    match (device, record) {
        (Some(path), Some(r)) if r["device"] == path && r["state"] == "valid" => "valid",
        (Some(path), Some(r)) if r["device"] == path && r["state"] == "failed" => "failed",
        _ => "unavailable",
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
    let state = attestation(
        device,
        recent("/run/tungral-attest/status.json", 3900).as_ref(),
    );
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
    fn hardware_cache_is_bound_to_device() {
        let r = json!({"device":"/dev/tpmrm0","state":"valid"});
        let sim = json!({"device":"/dev/tpmrm0","state":"simulated"});
        assert_eq!(attestation(Some("/dev/tpmrm0"), Some(&r)), "valid");
        for fake in ["/tmp/test.sock", "/dev/null", "/dev/tpm1", "swtpm"] {
            let record = json!({"device":fake,"state":"valid"});
            assert_eq!(attestation(Some(fake), Some(&record)), "unavailable");
        }
        assert_eq!(attestation(None, Some(&r)), "unavailable");
        assert_eq!(attestation(Some("/dev/tpm0"), Some(&r)), "unavailable");
        assert_eq!(attestation(Some("/dev/tpmrm0"), Some(&sim)), "unavailable");
        assert_eq!(attestation(Some("/dev/tpm0"), None), "unavailable");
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
