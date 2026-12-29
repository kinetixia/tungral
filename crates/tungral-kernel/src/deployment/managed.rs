// SPDX-License-Identifier: MPL-2.0
//! Only change files owned by these operations. Never restart a live user manager.
use super::{Store, atomic, timestamp};
use anyhow::{Context, Result, bail, ensure};
use rustix::process::geteuid;
use serde_json::{Value, json};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
    process::Command,
};

pub const SESSION: &str = "/etc/systemd/system/user@.service.d/60-tungral.conf";
pub const AMNESIA: &str = "/etc/tungral/amnesia.conf";

fn current(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => ensure!(
            meta.is_file(),
            "Expected a regular file at {}",
            path.display()
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    Ok(Some(fs::read_to_string(path)?))
}

fn save(path: &Path, contents: Option<&str>) -> Result<()> {
    match contents {
        Some(text) => atomic(path, text.as_bytes(), 0o644),
        None => Ok(fs::remove_file(path)?),
    }
}

fn change(
    store: &Store,
    path: &Path,
    operation: &str,
    template: &str,
    enable: bool,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut log = store.open_log()?;
    let before = current(path)?;
    let target = enable.then_some(template);
    let mut record = |result: &str, error: Option<String>| -> Result<()> {
        writeln!(
            log,
            "{}",
            json!({"unix_time":timestamp()?,"boot_id":store.boot,
            "uid":geteuid().as_raw(),"sudo_uid":std::env::var("SUDO_UID").ok(),
            "operation":operation,"reason":if enable {"explicit activation"} else {"explicit rollback"},
            "path":path,"before":before.is_some(),"after":path.exists(),"result":result,"error":error})
        )?;
        Ok(log.sync_all()?)
    };
    record("begin", None)?;
    let result = (|| -> Result<()> {
        ensure!(
            before.is_none() || before.as_deref() == Some(template),
            "Preserving an existing or locally edited file at {}",
            path.display()
        );
        if before.as_deref() != target {
            save(path, target)?;
            if let Err(err) = reload() {
                save(path, before.as_deref()).context("Configuration rollback failed")?;
                reload().context("Reload after configuration rollback failed")?;
                bail!("Configuration rolled back: {err:#}");
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => record("complete", None),
        Err(e) => {
            record("failed", Some(format!("{e:#}")))?;
            Err(e)
        }
    }
}

/// Keep the template's introductory help out of the byte-for-byte rollback check.
pub fn session_template() -> &'static str {
    let source = include_str!("../../../../configs/systemd/user@.service.d/60-tungral.conf");
    source
        .strip_prefix("## ")
        .and_then(|intro| intro.split_once('\n'))
        .map_or(source, |(_, body)| body)
}

pub fn session(enable: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    change(
        &Store::host()?,
        Path::new(SESSION),
        "session-harden",
        session_template(),
        enable,
        || {
            ensure!(
                Command::new("/usr/bin/systemctl")
                    .arg("daemon-reload")
                    .status()?
                    .success(),
                "systemctl daemon-reload failed"
            );
            Ok(())
        },
    )
}

fn home_spec(uid: u32, passwd: &str) -> Result<String> {
    ensure!((1000..65534).contains(&uid), "Use a regular local account");
    for line in passwd.lines() {
        let f: Vec<_> = line.split(':').collect();
        if f.len() == 7 && f[2].parse::<u32>() == Ok(uid) {
            let name = f[0];
            ensure!(
                !name.is_empty()
                    && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && f[5] == format!("/home/{name}"),
                "Expected a simple /home/USER path"
            );
            let gid = f[3].parse::<u32>()?;
            return Ok(format!("{name} {uid} {gid}"));
        }
    }
    bail!("No matching local account")
}

const HEADER: &str = "# Managed by Tungral amnesia\n";

pub fn amnesia(enable: bool, home: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let path = Path::new(AMNESIA);
    let spec = if home {
        let uid = std::env::var("SUDO_UID")
            .context("Run via sudo from the intended account")?
            .parse()?;
        let spec = home_spec(uid, &fs::read_to_string("/etc/passwd")?)?;
        let dir = Path::new("/home").join(spec.split_whitespace().next().context("Missing login")?);
        ensure!(
            dir.canonicalize()? == dir && dir.is_dir(),
            "Unsafe home directory"
        );
        spec
    } else {
        "none".into()
    };
    let mut template = format!("{HEADER}{spec}\n");
    if !enable && let Some(old) = current(path)? {
        ensure!(
            old.starts_with(HEADER),
            "Preserving unmanaged amnesia configuration"
        );
        template = old;
    }
    if enable {
        ensure!(
            Path::new("/usr/local/lib/systemd/system-generators/tungral-amnesia").is_file()
                && Path::new("/usr/local/lib/systemd/system/tungral-memory-wipe.service").is_file(),
            "Install the amnesia generator and shutdown unit first"
        );
    }
    change(&Store::host()?, path, "amnesia", &template, enable, || {
        Ok(())
    })
}

pub fn storage_status() -> Result<Value> {
    let cfg = current(Path::new(AMNESIA))?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mut paths = vec!["/tmp".to_owned(), "/var/tmp".into(), "/run/user".into()];
    if let Some(name) = cfg
        .as_deref()
        .and_then(|s| s.lines().nth(1))
        .and_then(|s| s.split_once(' ').map(|p| p.0))
    {
        paths.push(format!("/home/{name}"));
    }
    let mut observed = serde_json::Map::new();
    for dir in paths {
        let fs = mounts
            .lines()
            .rev()
            .find(|line| line.split_whitespace().nth(4) == Some(&dir))
            .and_then(|line| line.split_once(" - "))
            .and_then(|p| p.1.split_whitespace().next());
        observed.insert(dir, json!(fs));
    }
    Ok(json!({"configured":cfg.is_some(),"mounts":observed}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_policy_matches_existing_installations() {
        assert_eq!(
            session_template(),
            "# Managed by Tungral session-harden\n[Service]\nLimitCORE=0\nNoNewPrivileges=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n"
        );
    }

    #[test]
    fn reversible_and_logged() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            sys: dir.path().into(),
            active: dir.path().join("active"),
            state: dir.path().join("state"),
            boot: "test".into(),
        };
        let file = dir.path().join("manager.d/control.conf");
        let apply = |on| {
            change(
                &store,
                &file,
                "session-harden",
                session_template(),
                on,
                || Ok(()),
            )
        };
        apply(true).unwrap();
        assert!(
            fs::read_to_string(&file)
                .unwrap()
                .contains("NoNewPrivileges=yes")
        );
        apply(false).unwrap();
        assert!(!file.exists());
        assert!(
            change(
                &store,
                &file,
                "session-harden",
                session_template(),
                true,
                || bail!("mock failure")
            )
            .is_err()
        );
        assert!(!file.exists());
        fs::write(&file, "local setting").unwrap();
        assert!(apply(true).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), "local setting");
        let rows = fs::read_to_string(store.state.join("audit.jsonl")).unwrap();
        assert_eq!(rows.lines().count(), 8);
        assert!(rows.contains("\"result\":\"failed\""));
    }

    #[test]
    fn only_dedicated_homes() {
        assert_eq!(
            home_spec(1000, "alice:x:1000:1001::/home/alice:/bin/sh").unwrap(),
            "alice 1000 1001"
        );
        assert!(home_spec(0, "root:x:0:0::/root:/bin/sh").is_err());
        assert!(home_spec(1000, "alice:x:1000:1001::/var:/bin/sh").is_err());
    }
}
