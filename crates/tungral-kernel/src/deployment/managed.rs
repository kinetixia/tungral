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

const SESSION: &str = "/etc/systemd/system/user@.service.d/60-tungral.conf";
const LIMITS: &str = "/etc/security/limits.d/60-tungral.conf";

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

fn restore(path: &Path, before: Option<&str>) -> Result<()> {
    if current(path).is_ok_and(|now| now.as_deref() == before) {
        return Ok(());
    }
    save(path, before).with_context(|| format!("Cannot restore {}", path.display()))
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
    let judge = |_: &Path, before: Option<&str>| needed(before);
    change_all(store, operation, &[(path, target)], judge, reload)
}

/// Bring every file to its target and reload, or leave all of them as they were. A target of
/// None removes the file. Removal keeps a file that `needed` refuses and goes on with the rest.
fn change_all(
    store: &Store,
    operation: &str,
    files: &[(&Path, Option<&str>)],
    needed: impl Fn(&Path, Option<&str>) -> Result<bool>,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut log = store.open_log()?;
    let present: Vec<bool> = files
        .iter()
        .map(|(path, _)| path.symlink_metadata().is_ok())
        .collect();
    let mut record = |result: &str, error: Option<&str>| -> Result<()> {
        for ((path, target), present) in files.iter().zip(&present) {
            writeln!(
                log,
                "{}",
                json!({"unix_time":timestamp()?,"boot_id":store.boot,
                "uid":geteuid().as_raw(),"sudo_uid":std::env::var("SUDO_UID").ok(),
                "operation":operation,"reason":if target.is_some() {"explicit activation"} else {"explicit rollback"},
                "path":path,"before":present,"after":path.exists(),"result":result,"error":error})
            )?;
        }
        Ok(log.sync_all()?)
    };
    record("begin", None)?;
    let result = (|| -> Result<()> {
        // Every file is judged before the first one is written.
        let mut changes = Vec::new();
        let mut refused = Vec::new();
        for &(path, target) in files {
            let judged =
                current(path).and_then(|before| Ok((needed(path, before.as_deref())?, before)));
            match judged {
                Ok((true, before)) => changes.push((path, before, target)),
                Ok((false, _)) => {}
                Err(e) if target.is_none() => refused.push(format!("{e:#}")),
                Err(e) => return Err(e),
            }
        }
        if !changes.is_empty() {
            let mut touched = 0;
            let mut reloaded = false;
            let applied = (|| -> Result<()> {
                for (path, _, target) in &changes {
                    touched += 1;
                    save(path, *target)?;
                }
                reloaded = true;
                reload()
            })();
            if let Err(err) = applied {
                let failures: Vec<String> = changes[..touched]
                    .iter()
                    .rev()
                    .filter_map(|(path, before, _)| restore(path, before.as_deref()).err())
                    .map(|e| format!("{e:#}"))
                    .collect();
                ensure!(
                    failures.is_empty(),
                    "Configuration rollback failed: {}. The change failed with: {err:#}",
                    failures.join(", ")
                );
                if reloaded {
                    reload().context("Reload after configuration rollback failed")?;
                }
                bail!("Configuration rolled back: {err:#}");
            }
        }
        ensure!(refused.is_empty(), "{}", refused.join(". "));
        Ok(())
    })();
    match result {
        Ok(()) => record("complete", None),
        Err(e) => {
            record("failed", Some(&format!("{e:#}")))?;
            Err(e)
        }
    }
}

/// Keep the introductory help of a template out of the byte-for-byte rollback check.
fn managed_text(source: &'static str) -> &'static str {
    source
        .strip_prefix("## ")
        .and_then(|intro| intro.split_once('\n'))
        .map_or(source, |(_, body)| body)
}

/// The paths and contents of the session policy, in the order in which they are written.
pub fn session_files() -> [(&'static str, &'static str); 2] {
    [
        (
            SESSION,
            managed_text(include_str!(
                "../../../../configs/systemd/user@.service.d/60-tungral.conf"
            )),
        ),
        (
            LIMITS,
            managed_text(include_str!(
                "../../../../configs/security/limits.d/60-tungral.conf"
            )),
        ),
    ]
}

fn session_policy(
    store: &Store,
    files: [(&Path, &str); 2],
    enable: bool,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let targets = files.map(|(path, text)| (path, enable.then_some(text)));
    let needed = |path: &Path, before: Option<&str>| {
        let written = files.iter().find(|f| f.0 == path).map(|f| f.1);
        ensure!(
            before.is_none() || before == written,
            "Preserving an existing or locally edited file at {}",
            path.display()
        );
        Ok(before != written.filter(|_| enable))
    };
    change_all(store, "session-harden", &targets, needed, reload)
}

pub fn session(enable: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let files = session_files().map(|(path, text)| (Path::new(path), text));
    session_policy(&Store::host()?, files, enable, || {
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
    use std::{cell::Cell, path::PathBuf};

    #[test]
    fn session_policy_matches_existing_installations() {
        assert_eq!(
            session_files()[0].1,
            "# Managed by Tungral session-harden\n[Service]\nLimitCORE=0\nNoNewPrivileges=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n"
        );
    }

    #[test]
    fn session_limits_name_root() {
        let rules: Vec<_> = session_files()[1]
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            rules,
            [
                "* soft core 0",
                "* hard core 0",
                "root soft core 0",
                "root hard core 0"
            ]
        );
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        store: Store,
        drop_in: PathBuf,
        limits: PathBuf,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            sys: dir.path().into(),
            active: dir.path().join("active"),
            state: dir.path().join("state"),
            boot: "test".into(),
        };
        let drop_in = dir.path().join("manager.d/control.conf");
        let limits = dir.path().join("limits.d/control.conf");
        Fixture {
            _dir: dir,
            store,
            drop_in,
            limits,
        }
    }

    impl Fixture {
        fn apply(&self, enable: bool, reload: impl Fn() -> Result<()>) -> Result<()> {
            let [first, second] = session_files().map(|(_, text)| text);
            let files = [
                (self.drop_in.as_path(), first),
                (self.limits.as_path(), second),
            ];
            session_policy(&self.store, files, enable, reload)
        }

        fn found(&self) -> [Option<String>; 2] {
            [&self.drop_in, &self.limits].map(|path| fs::read_to_string(path).ok())
        }

        fn log(&self) -> String {
            fs::read_to_string(self.store.state.join("audit.jsonl")).unwrap()
        }
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn written() -> [Option<String>; 2] {
        session_files().map(|(_, text)| Some(text.to_owned()))
    }

    #[test]
    fn both_files_are_reversible_and_logged() {
        let f = fixture();
        f.apply(true, || Ok(())).unwrap();
        assert_eq!(f.found(), written());
        f.apply(false, || Ok(())).unwrap();
        assert_eq!(f.found(), [None, None]);
        assert!(f.apply(true, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), [None, None]);
        let log = f.log();
        assert_eq!(log.lines().count(), 12);
        assert!(log.contains("\"result\":\"failed\""));
        assert!(log.contains("limits.d/control.conf"));
    }

    #[test]
    fn older_installation_gains_and_loses_only_what_it_has() {
        let f = fixture();
        put(&f.drop_in, session_files()[0].1);
        f.apply(false, || Ok(())).unwrap();
        assert_eq!(f.found(), [None, None]);
        put(&f.drop_in, session_files()[0].1);
        assert!(f.apply(true, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), [written()[0].clone(), None]);
        f.apply(true, || Ok(())).unwrap();
        assert_eq!(f.found(), written());
    }

    #[test]
    fn a_failed_second_write_restores_the_first() {
        let f = fixture();
        // A file in place of the directory makes the second write fail.
        put(f.limits.parent().unwrap(), "occupied");
        let reloads = Cell::new(0);
        let count = || {
            reloads.set(reloads.get() + 1);
            Ok(())
        };
        assert!(f.apply(true, count).is_err());
        assert_eq!(f.found(), [None, None]);
        assert_eq!(reloads.get(), 0);
    }

    #[test]
    fn a_failed_removal_reload_restores_both() {
        let f = fixture();
        f.apply(true, || Ok(())).unwrap();
        assert!(f.apply(false, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), written());
    }

    #[test]
    fn local_content_is_preserved() {
        for edited in [0, 1] {
            let f = fixture();
            let paths = [&f.drop_in, &f.limits];
            put(paths[edited], "local setting");
            let error = f.apply(true, || Ok(())).unwrap_err().to_string();
            assert!(error.contains(paths[edited].to_str().unwrap()), "{error}");
            assert_eq!(fs::read_to_string(paths[edited]).unwrap(), "local setting");
            assert!(!paths[1 - edited].exists());

            put(paths[1 - edited], session_files()[1 - edited].1);
            let error = f.apply(false, || Ok(())).unwrap_err().to_string();
            assert!(error.contains(paths[edited].to_str().unwrap()), "{error}");
            assert_eq!(fs::read_to_string(paths[edited]).unwrap(), "local setting");
            assert!(!paths[1 - edited].exists());
        }
    }
}
