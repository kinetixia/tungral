// SPDX-License-Identifier: MPL-2.0
//! A visible, opt-in workload. No input, keys or scheduling signals from Grid.
use aes::{
    Aes256,
    cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher},
};
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20::ChaCha20;
use rand::Rng;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const UNIT: &str = "tungral-grid-decoy.service";
const LIFETIME: Duration = Duration::from_secs(900);

fn limits(dir: &Path) -> Result<()> {
    let get = |key: &str| fs::read_to_string(dir.join(key));
    let cpu = get("cpu.max")?;
    let (quota, period) = cpu.trim().split_once(' ').context("Missing CPU quota")?;
    let quota = quota.parse::<u64>()?;
    let period = period.parse::<u64>()?;
    ensure!(
        quota > 0 && quota <= period / 20,
        "CPU quota must be at most 5%"
    );
    ensure!(
        get("memory.max")?.trim().parse::<u64>()? <= 64 * 1024 * 1024,
        "Memory limit exceeds 64 MiB"
    );
    if dir.join("memory.swap.max").try_exists()? {
        ensure!(
            get("memory.swap.max")?.trim() == "0",
            "Swap must be disabled for the unit"
        );
    }
    ensure!(
        get("pids.max")?.trim().parse::<u32>()? <= 4,
        "Task limit exceeds four"
    );
    Ok(())
}

fn sample() -> Option<u64> {
    fs::read_to_string("/sys/class/powercap/intel-rapl:0/energy_uj")
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn synthetic_sample() -> Result<()> {
    let key: [u8; 32] = rand::random();
    let mut buffer = [0u8; 1024];
    Aes256::new(&key.into()).encrypt_block((&mut buffer[..16]).into());
    ChaCha20::new(&key.into(), &rand::random::<[u8; 12]>().into()).apply_keystream(&mut buffer);
    let params = Params::new(4096, 1, 1, Some(32)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut digest = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(&buffer, &rand::random::<[u8; 16]>(), &mut digest)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::hint::black_box(digest);
    Ok(())
}

fn telemetry(energy: Option<u64>) -> Value {
    json!({"energy_measured":energy.is_some(),"package_energy_uj":energy})
}

// Let systemd finish the start job only after checking limits and publishing status.
fn notify_ready(socket: &std::ffi::OsStr) -> Result<()> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };
    let address = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

pub fn worker() -> Result<()> {
    let group = fs::read_to_string("/proc/self/cgroup")?;
    let path = group
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("cgroup v2 is required")?;
    ensure!(
        path.rsplit('/').next() == Some(UNIT) && !path.contains(".."),
        "Start this workload with grid decoy on"
    );
    let dir = Path::new("/sys/fs/cgroup").join(path);
    let runtime = PathBuf::from(
        std::env::var_os("XDG_RUNTIME_DIR").context("Missing user runtime directory")?,
    )
    .join("tungral-grid-decoy");
    let start = Instant::now();
    let mut previous = None;
    let mut notify = std::env::var_os("NOTIFY_SOCKET");
    while start.elapsed() < LIFETIME {
        limits(&dir).context("Required cgroup limits unavailable")?;
        let energy = sample();
        if previous != Some(energy.is_some()) {
            eprintln!(
                "Synthetic workload active. energy_measured={}",
                energy.is_some()
            );
            previous = Some(energy.is_some());
        }
        fs::write(runtime.join("next"), telemetry(energy).to_string())?;
        fs::rename(runtime.join("next"), runtime.join("status.json"))?;
        synthetic_sample()?;
        if let Some(socket) = notify.take() {
            notify_ready(&socket)?;
        }
        std::thread::sleep(
            Duration::from_secs(rand::rng().random_range(3..=8))
                .min(LIFETIME.saturating_sub(start.elapsed())),
        );
    }
    Ok(())
}

fn command(action: &str) -> Result<&'static str> {
    match action {
        "on" => Ok("start"),
        "off" => Ok("stop"),
        "status" => Ok("show"),
        _ => bail!("Expected on, off or status"),
    }
}

pub fn control(action: &str) -> Result<Value> {
    control_with(action, Path::new("/usr/bin/systemctl"))
}

fn control_with(action: &str, systemctl: &Path) -> Result<Value> {
    let verb = command(action)?;
    if verb != "show" {
        let status = Command::new(systemctl)
            .args(["--user", verb, UNIT])
            .status()?;
        ensure!(status.success(), "User service {verb} failed");
    }
    let out = Command::new(systemctl)
        .args(["--user", "show", UNIT, "--property=ActiveState", "--value"])
        .output()?;
    ensure!(out.status.success(), "User service manager unavailable");
    let state = std::str::from_utf8(&out.stdout)?.trim();
    if action == "on" {
        ensure!(state == "active", "Service did not start ({state})");
    }
    if action == "off" {
        ensure!(state == "inactive", "Service did not stop ({state})");
    }
    let energy = if state == "active" {
        std::env::var_os("XDG_RUNTIME_DIR")
            .and_then(|d| {
                fs::read_to_string(PathBuf::from(d).join("tungral-grid-decoy/status.json")).ok()
            })
            .and_then(|v| serde_json::from_str::<Value>(&v).ok())
            .and_then(|v| v["package_energy_uj"].as_u64())
    } else {
        None
    };
    let mut report = telemetry(energy);
    report["state"] = json!(state);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_readiness() {
        use std::os::unix::net::UnixDatagram;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        notify_ready(path.as_os_str()).unwrap();
        let mut buf = [0; 32];
        let n = listener.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
    #[test]
    fn control_and_sensor() {
        assert_eq!(command("on").unwrap(), "start");
        assert_eq!(command("off").unwrap(), "stop");
        assert!(command("enable").is_err());
        assert_eq!(telemetry(None)["energy_measured"], false);
        assert_eq!(telemetry(Some(42))["package_energy_uj"], 42);
    }
    #[test]
    fn on_off_cycle() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mock = dir.path().join("systemctl");
        fs::write(
            &mock,
            r#"#!/bin/sh
set -eu
[ "$1" = --user ] && [ "$3" = tungral-grid-decoy.service ] || exit 1
case "$2" in
    start) echo active > "$0.state" ;;
    stop) echo inactive > "$0.state" ;;
    show) cat "$0.state" ;;
    *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(control_with("on", &mock).unwrap()["state"], "active");
        synthetic_sample().unwrap();
        assert_eq!(control_with("status", &mock).unwrap()["state"], "active");
        assert_eq!(control_with("off", &mock).unwrap()["state"], "inactive");
        assert_eq!(
            control_with("status", &mock).unwrap()["energy_measured"],
            false
        );
    }
    #[test]
    fn enforce_limits() {
        let d = tempfile::tempdir().unwrap();
        for (f, v) in [
            ("cpu.max", "5000 100000"),
            ("memory.max", "67108864"),
            ("pids.max", "4"),
        ] {
            fs::write(d.path().join(f), v).unwrap();
        }
        limits(d.path()).unwrap();
        for (f, v) in [
            ("cpu.max", "max 100000"),
            ("memory.max", "67108865"),
            ("pids.max", "5"),
        ] {
            let path = d.path().join(f);
            let old = fs::read(&path).unwrap();
            fs::write(&path, v).unwrap();
            assert!(limits(d.path()).is_err());
            fs::write(&path, old).unwrap();
        }
    }
}
