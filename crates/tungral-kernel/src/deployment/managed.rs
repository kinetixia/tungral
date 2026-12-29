// SPDX-License-Identifier: MPL-2.0
//! Only change files owned by these operations. Never restart a live user manager.
use super::{Store, atomic, timestamp};
use anyhow::{Context, Result, bail, ensure};
use rustix::process::geteuid;
use serde_json::json;
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
    process::Command,
};

pub const SESSION: &str = "/etc/systemd/system/user@.service.d/60-tungral.conf";

fn current(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => ensure!(
            meta.is_file(),
            "Expected a regular file at {}",
            path.display()
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Cannot inspect {}", path.display())),
    }
    fs::read_to_string(path)
        .map(Some)
        .with_context(|| format!("Preserving unreadable content at {}", path.display()))
}

fn save(path: &Path, contents: Option<&str>) -> Result<()> {
    match contents {
        Some(text) => atomic(path, text.as_bytes(), 0o644),
        None => Ok(fs::remove_file(path)?),
    }
}

/// `needed` judges the content found at `path` and returns false when it can stay as it is.
pub(super) fn change(
    store: &Store,
    path: &Path,
    operation: &str,
    target: Option<&str>,
    needed: impl Fn(Option<&str>) -> Result<bool>,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut log = store.open_log()?;
    let present = path.symlink_metadata().is_ok();
    let before = current(path);
    let mut record = |result: &str, error: Option<String>| -> Result<()> {
        writeln!(
            log,
            "{}",
            json!({"unix_time":timestamp()?,"boot_id":store.boot,
            "uid":geteuid().as_raw(),"sudo_uid":std::env::var("SUDO_UID").ok(),
            "operation":operation,"reason":if target.is_some() {"explicit activation"} else {"explicit rollback"},
            "path":path,"before":present,"after":path.exists(),"result":result,"error":error})
        )?;
        Ok(log.sync_all()?)
    };
    record("begin", None)?;
    let result = (|| -> Result<()> {
        let before = before?;
        if needed(before.as_deref())? {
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

fn drop_in(
    store: &Store,
    path: &Path,
    enable: bool,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let target = enable.then_some(session_template());
    let needed = |before: Option<&str>| {
        ensure!(
            before.is_none_or(|text| text == session_template()),
            "Preserving an existing or locally edited file at {}",
            path.display()
        );
        Ok(before != target)
    };
    change(store, path, "session-harden", target, needed, reload)
}

pub fn session(enable: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    drop_in(&Store::host()?, Path::new(SESSION), enable, || {
        ensure!(
            Command::new("/usr/bin/systemctl")
                .arg("daemon-reload")
                .status()?
                .success(),
            "systemctl daemon-reload failed"
        );
        Ok(())
    })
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
        let apply = |on| drop_in(&store, &file, on, || Ok(()));
        apply(true).unwrap();
        assert!(
            fs::read_to_string(&file)
                .unwrap()
                .contains("NoNewPrivileges=yes")
        );
        apply(false).unwrap();
        assert!(!file.exists());
        assert!(drop_in(&store, &file, true, || bail!("mock failure")).is_err());
        assert!(!file.exists());
        fs::write(&file, "local setting").unwrap();
        assert!(apply(true).is_err());
        assert_eq!(fs::read_to_string(file).unwrap(), "local setting");
        let rows = fs::read_to_string(store.state.join("audit.jsonl")).unwrap();
        assert_eq!(rows.lines().count(), 8);
        assert!(rows.contains("\"result\":\"failed\""));
    }
}
