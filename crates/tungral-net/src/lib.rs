#![forbid(unsafe_code)]
pub mod bluetooth;
pub mod cellular;
pub mod wids;
pub mod wifi;

use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command, time::Duration};
use tungral_kernel::read;

pub fn execute(cmd: &mut Command) -> Result<()> {
    let status = cmd.status()?;
    ensure!(status.success(), "{:?} ({status})", cmd.get_program());
    Ok(())
}

pub fn firewall(commit: bool, tunnel: bool) -> Result<()> {
    let file = if tunnel {
        "/usr/local/share/tungral/configs/nftables/tunnel.nft"
    } else {
        "/usr/local/share/tungral/configs/nftables/tungral.nft"
    };
    execute(Command::new("/usr/sbin/nft").args(["--check", "-f", file]))?;
    if commit {
        execute(Command::new("/usr/sbin/nft").args(["-f", file]))?;
    }
    Ok(())
}

pub fn radio(kind: &str, on: bool) -> Result<()> {
    match kind {
        "wlan" | "wwan" => wifi::radio(kind, on),
        "bluetooth" => bluetooth::power(on),
        "nfc" | "uwb" => execute(
            Command::new("/usr/sbin/rfkill").args([if on { "unblock" } else { "block" }, kind]),
        ),
        _ => anyhow::bail!("Nieznane radio"),
    }
}

fn recent(path: &str, ttl: u64) -> Option<Value> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > 4096 || meta.modified().ok()?.elapsed().ok()? > Duration::from_secs(ttl) {
        return None;
    }
    serde_json::from_str(&read(path)?).ok()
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
    report["wg0"] = json!(Path::new("/sys/class/net/wg0").exists());
    report["wids"] = json!(recent("/run/tungral-wids/status.json", 30));
    report["lsm"] = json!(recent("/run/tungral-lsm/status.json", 15));
    report["attestation"] = json!(recent("/run/tungral-attest/status.json", 3900));
    Ok(report)
}
