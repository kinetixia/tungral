// SPDX-License-Identifier: MPL-2.0
//! Only change files owned by these operations. Never restart a live user manager.
use super::{SYSCTL, Store, atomic, history, irreversible, settings, timestamp};
use crate::meets;
use anyhow::{Context, Result, bail, ensure};
use rustix::process::geteuid;
use serde_json::json;
use std::{fs, io::ErrorKind, path::Path, process::Command};

const SESSION: &str = "/etc/systemd/system/user@.service.d/60-tungral.conf";
const LIMITS: &str = "/etc/security/limits.d/60-tungral.conf";
/// The name of the file that systemd-coredump ships, which an /etc file of that name replaces.
const CORE: &str = "/etc/sysctl.d/50-coredump.conf";
const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";
const DISCARD: &str = "/dev/null/core";
/// The published drop-in. Its `RestrictSUIDSGID=` makes `openat2` fail with ENOSYS, which stops
/// bubblewrap. Commit replaces it and rollback removes it.
pub const PUBLISHED_SESSION: &str = "# Managed by Tungral session-harden\n[Service]\n\
LimitCORE=0\nNoNewPrivileges=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n";
/// Sorts after `99-sysctl.conf`, so these values are applied last.
const PERSIST: &str = "/etc/sysctl.d/99-tungral.conf";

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
    // Inside an operation that only closes something, a log that fails is only warned about.
    let mut log = if history::unrecorded() {
        None
    } else {
        match store.open_log() {
            Ok(log) => Some(log),
            Err(e) if history::closing() => {
                history::warn(&e);
                None
            }
            Err(e) => return Err(e),
        }
    };
    let present: Vec<bool> = files
        .iter()
        .map(|(path, _)| path.symlink_metadata().is_ok())
        .collect();
    let found: Vec<_> = files.iter().map(|(path, _)| current(path).ok()).collect();
    let event = history::event(store, operation)?;
    let mut record = |result: &str, error: Option<&str>| -> Result<()> {
        for (((path, target), present), found) in files.iter().zip(&present).zip(&found) {
            let mut event = event.clone();
            event["unix_time"] = json!(timestamp()?);
            event["reason"] = json!(if target.is_some() {
                "explicit activation"
            } else {
                "explicit rollback"
            });
            event["path"] = json!(path);
            event["before"] = json!(present);
            event["after"] = json!(path.exists());
            event["phase"] = json!(if result == "begin" {
                "begin"
            } else {
                "outcome"
            });
            event["result"] = json!(result);
            event["error"] = json!(error);
            if result != "begin" {
                // Success leaves the target, or a file that was not ours to change. A failure
                // leaves what was there before.
                let now = current(path).ok();
                let matches = now.as_ref().zip(found.as_ref()).map(|(now, before)| {
                    now == before || result == "complete" && now.as_deref() == *target
                });
                event["readback"] = json!(history::readback(matches));
            }
            let Some(open) = &mut log else {
                break;
            };
            if let Err(e) = history::append(open, &event) {
                if !history::closing() {
                    return Err(e);
                }
                history::warn(&e);
                log = None;
            }
        }
        Ok(())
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
pub fn session_files() -> [(&'static str, &'static str); 3] {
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
        (
            CORE,
            managed_text(include_str!("../../../../configs/sysctl/50-coredump.conf")),
        ),
    ]
}

fn session_policy(
    store: &Store,
    files: [(&Path, &str); 3],
    enable: bool,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let targets = files.map(|(path, text)| (path, enable.then_some(text)));
    let needed = |path: &Path, before: Option<&str>| {
        let written = files.iter().find(|f| f.0 == path).map(|f| f.1);
        let published = path == files[0].0 && before == Some(PUBLISHED_SESSION);
        ensure!(
            before.is_none() || before == written || published,
            "Preserving an existing or locally edited file at {}",
            path.display()
        );
        Ok(before != written.filter(|_| enable))
    };
    change_all(store, "session-harden", &targets, needed, reload)
}

/// Bring the running kernel in line with the sysctl file of the policy. The value found before
/// the first change is kept for the rest of this boot, for when no saved setting names one.
fn sync_core_pattern(
    store: &Store,
    live: &Path,
    installed: bool,
    configured: impl Fn() -> Option<String>,
) -> Result<()> {
    let record = store.state.join("core-pattern.before");
    let now = fs::read_to_string(live).context("Cannot read kernel.core_pattern")?;
    let now = now.trim_end_matches('\n');
    let set = |value: &str| -> Result<()> {
        fs::write(live, format!("{value}\n")).context("Cannot write kernel.core_pattern")
    };
    if installed {
        if now != DISCARD {
            // A later commit must not replace the value from before the first one.
            let kept = current(&record)?
                .is_some_and(|text| text.split_once('\n').is_some_and(|(b, _)| b == store.boot));
            if !kept {
                atomic(&record, format!("{}\n{now}", store.boot).as_bytes(), 0o600)?;
            }
            set(DISCARD)?;
        }
        return Ok(());
    }
    let recorded = current(&record)?;
    if now == DISCARD {
        let before = recorded
            .as_deref()
            .and_then(|text| text.split_once('\n'))
            .filter(|(boot, _)| *boot == store.boot)
            .map(|(_, value)| value.to_owned());
        let saved = configured().filter(|value| value != DISCARD);
        // The last choice is the kernel default.
        set(&saved.or(before).unwrap_or_else(|| "core".into()))?;
    }
    if recorded.is_some() {
        fs::remove_file(record)?;
    }
    Ok(())
}

pub fn session(enable: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let files = session_files().map(|(path, text)| (Path::new(path), text));
    let store = Store::host()?;
    let core = || {
        let installed = current(files[2].0).is_ok_and(|text| text.as_deref() == Some(files[2].1));
        sync_core_pattern(&store, Path::new(CORE_PATTERN), installed, || {
            crate::host::configured_value("kernel.core_pattern")
        })
    };
    session_policy(&store, files, enable, || {
        ensure!(
            Command::new("/usr/bin/systemctl")
                .arg("daemon-reload")
                .status()?
                .success(),
            "systemctl daemon-reload failed"
        );
        core()
    })?;
    // Also when every file was already as wanted, since the running value can differ.
    core()
}

/// Change several files as one. A file that exists must carry one of the marks. `apply` reads
/// the files and brings the running system in line, after the change and after a rollback.
pub fn transaction(
    operation: &str,
    files: &[(std::path::PathBuf, Option<String>)],
    marks: &[&str],
    apply: impl Fn() -> Result<()>,
) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    owned_transaction(&Store::host()?, operation, files, marks, apply)
}

fn owned_transaction(
    store: &Store,
    operation: &str,
    files: &[(std::path::PathBuf, Option<String>)],
    marks: &[&str],
    apply: impl Fn() -> Result<()>,
) -> Result<()> {
    let targets: Vec<(&Path, Option<&str>)> = files
        .iter()
        .map(|(path, text)| (path.as_path(), text.as_deref()))
        .collect();
    let needed = |path: &Path, before: Option<&str>| {
        ensure!(
            before.is_none_or(|text| marks.iter().any(|mark| text.contains(mark))),
            "Preserving a file that Tungral did not write at {}",
            path.display()
        );
        let wanted = targets.iter().any(|(p, t)| *p == path && t.is_some());
        Ok(before.is_some() || wanted)
    };
    change_all(store, operation, &targets, needed, apply)
}

/// Change only absent or byte-identical files. A conflict aborts the whole
/// operation, including removals, before writing anything.
pub fn exact(
    operation: &str,
    files: &[(std::path::PathBuf, String)],
    enable: bool,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let keys: Vec<_> = files.iter().map(|(p, _)| p.display().to_string()).collect();
    history::recorded(
        operation,
        &keys,
        || {
            for (path, text) in files {
                ensure!(
                    current(path)?.is_none_or(|old| old == *text),
                    "Preserving modified file at {}",
                    path.display()
                );
            }
            let targets: Vec<_> = files
                .iter()
                .map(|(p, t)| (p.as_path(), enable.then_some(t.as_str())))
                .collect();
            let needed = |path: &Path, before: Option<&str>| {
                ensure!(
                    before.is_none()
                        || files
                            .iter()
                            .any(|(p, t)| p == path && Some(t.as_str()) == before),
                    "File changed during operation"
                );
                Ok(before.is_some() != enable)
            };
            change_all(&Store::host()?, operation, &targets, needed, reload)
        },
        || {
            Some(files.iter().all(|(p, t)| {
                current(p).is_ok_and(|v| v.as_deref() == enable.then_some(t.as_str()))
            }))
        },
    )
}

pub const FIREWALL: &str = "/etc/tungral/firewall.nft";
/// First line of a saved policy. A file without it is not ours to replace or remove.
pub const FIREWALL_MARK: &str = "# Saved by tungral firewall --commit --persist.\n";

fn saved_firewall(
    store: &Store,
    path: &Path,
    target: Option<&str>,
    reload: impl Fn() -> Result<()>,
) -> Result<()> {
    let needed = |before: Option<&str>| {
        ensure!(
            before.is_none_or(|text| text.starts_with(FIREWALL_MARK)),
            "Preserving a file that Tungral did not write at {}",
            path.display()
        );
        // The unit state is brought in line even when the text is unchanged.
        Ok(target.is_some() || before.is_some())
    };
    change(store, path, "firewall-persist", target, needed, reload)
}

/// Save the policy and enable its boot unit, or remove both for a target of None.
pub fn firewall(target: Option<&str>) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let systemctl = |args: &[&str]| -> Result<()> {
        let status = Command::new("/usr/bin/systemctl").args(args).status()?;
        ensure!(status.success(), "systemctl {} failed", args.join(" "));
        Ok(())
    };
    // The unit follows the file, so the same step also serves a rollback.
    let reload = || {
        systemctl(&["daemon-reload"])?;
        if Path::new(FIREWALL).exists() {
            systemctl(&["enable", "tungral-firewall.service"])?;
            systemctl(&["restart", "tungral-firewall.service"])
        } else {
            systemctl(&["disable", "--now", "tungral-firewall.service"])?;
            // A failed load stays on record until it is reset, although nothing loads now.
            let failed = Command::new("/usr/bin/systemctl")
                .args(["is-failed", "--quiet", "tungral-firewall.service"])
                .status()?;
            if failed.success() {
                systemctl(&["reset-failed", "tungral-firewall.service"])?;
            }
            Ok(())
        }
    };
    saved_firewall(&Store::host()?, Path::new(FIREWALL), target, reload)?;
    if target.is_none() {
        reload()?;
    }
    Ok(())
}

/// The saved policy. A live value that is stricter than the baseline is kept.
fn persisted_text(store: &Store, include_locks: bool) -> Result<String> {
    let mut text = String::from("# Managed by Tungral sysctl-persist\n");
    for (key, target) in settings(SYSCTL)? {
        if irreversible(key) && !include_locks {
            continue;
        }
        let value = match store.value(key) {
            Ok(live) if meets(key, live, target) => live,
            _ => target,
        };
        text.push_str(&format!("{key} = {value}\n"));
    }
    Ok(text)
}

/// The copy in the state directory records what was written. Any other content is not ours.
fn persist(store: &Store, path: &Path, text: Option<&str>) -> Result<()> {
    let record = store.state.join("sysctl-persist.conf");
    let recorded = current(&record)?;
    let found = current(path)?;
    let foreign = found.is_some() && found != recorded && found.as_deref() != text;
    // A refused file keeps its record, so that restoring its content makes it removable again.
    let needed = |file: &Path, before: Option<&str>| {
        ensure!(
            !foreign || file == record,
            "Preserving an existing or locally edited file at {}",
            path.display()
        );
        Ok(!foreign && before != text)
    };
    // The record is written first and removed last.
    let mut files = [(record.as_path(), text), (path, text)];
    if text.is_none() {
        files.reverse();
    }
    change_all(store, "sysctl-persist", &files, needed, || Ok(()))
}

/// The path and content that `sysctl_persist` would write.
pub fn persisted_file(include_locks: bool) -> Result<(&'static str, String)> {
    Ok((PERSIST, persisted_text(&Store::host()?, include_locks)?))
}

/// Save the sysctl policy for later boots, or remove the saved file. Live values do not change.
pub fn sysctl_persist(enable: bool, include_locks: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let store = Store::host()?;
    let text = enable
        .then(|| persisted_text(&store, include_locks))
        .transpose()?;
    persist(&store, Path::new(PERSIST), text.as_deref())
}

const MODULES: &str = "/etc/modprobe.d/60-tungral.conf";
const MODULE_RULES: &str = include_str!("../../../../configs/modprobe.d/60-tungral.conf");
const IPSEC_RULES: &str = include_str!("../../../../configs/modprobe.d/60-tungral-ipsec.conf");

/// The path and content that `modules` would write.
pub fn module_file(block_ipsec: bool) -> (&'static str, String) {
    let extra = if block_ipsec { IPSEC_RULES } else { "" };
    (MODULES, format!("{MODULE_RULES}{extra}"))
}

/// Listed modules that are loaded now. A rule only stops later loading. None when unknown.
pub fn loaded_modules(block_ipsec: bool) -> Option<Vec<String>> {
    let loaded = crate::read("/proc/modules")?;
    let loaded: Vec<&str> = loaded
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .collect();
    Some(
        module_file(block_ipsec)
            .1
            .lines()
            .filter_map(|line| line.strip_prefix("install ")?.split_once(' '))
            .filter(|(name, _)| loaded.contains(name))
            .map(|(name, _)| name.to_owned())
            .collect(),
    )
}

/// Only the two published variants count as written by this command.
fn module_policy(store: &Store, path: &Path, enable: bool, block_ipsec: bool) -> Result<()> {
    let ours = [module_file(false).1, module_file(true).1];
    let target = enable.then(|| module_file(block_ipsec).1);
    let needed = |file: &Path, before: Option<&str>| {
        ensure!(
            before.is_none_or(|text| ours.iter().any(|known| known == text)),
            "Preserving an existing or locally edited file at {}",
            file.display()
        );
        Ok(before != target.as_deref())
    };
    let files = [(path, target.as_deref())];
    change_all(store, "module-harden", &files, needed, || Ok(()))
}

pub fn modules(enable: bool, block_ipsec: bool) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    module_policy(&Store::host()?, Path::new(MODULES), enable, block_ipsec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, path::PathBuf};

    #[test]
    fn a_closing_transaction_does_not_need_the_log() {
        let f = fixture();
        let path = f.drop_in.with_file_name("closing");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        // A file in place of the directory cannot be written, also not by root.
        fs::write(&f.store.state, "").unwrap();
        let files = [(path.clone(), Some("mark".to_owned()))];
        let apply = || owned_transaction(&f.store, "test", &files, &["mark"], || Ok(()));
        assert!(apply().is_err());
        assert!(!path.exists());
        history::record(&f.store, "test", &[], true, apply, || Some(true)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "mark");
    }

    #[test]
    fn a_transaction_is_applied_again_after_rollback() {
        let f = fixture();
        let first = f.drop_in.with_file_name("first");
        let second = f.drop_in.with_file_name("second");
        fs::create_dir_all(first.parent().unwrap()).unwrap();
        fs::write(&first, "mark old").unwrap();
        let files = [
            (first.clone(), Some("mark new".to_owned())),
            (second.clone(), Some("mark".to_owned())),
        ];
        let calls = Cell::new(0);
        let apply = || {
            calls.set(calls.get() + 1);
            ensure!(calls.get() > 1, "service failed");
            Ok(())
        };
        assert!(owned_transaction(&f.store, "test", &files, &["mark"], apply).is_err());
        assert_eq!(calls.get(), 2);
        assert_eq!(fs::read_to_string(&first).unwrap(), "mark old");
        assert!(!second.exists());
        fs::write(&second, "theirs").unwrap();
        assert!(owned_transaction(&f.store, "test", &files, &["mark"], || Ok(())).is_err());
        assert_eq!(fs::read_to_string(&first).unwrap(), "mark old");
    }

    #[test]
    fn saved_firewall_replaces_only_its_own_file_and_rolls_back() {
        let f = fixture();
        let path = f.drop_in.with_file_name("firewall.nft");
        let first = format!("{FIREWALL_MARK}first\n");
        let second = format!("{FIREWALL_MARK}second\n");
        saved_firewall(&f.store, &path, Some(&first), || Ok(())).unwrap();
        let failing = Cell::new(true);
        let reload = || {
            ensure!(!failing.replace(false), "unit failed");
            Ok(())
        };
        assert!(saved_firewall(&f.store, &path, Some(&second), reload).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), first);
        saved_firewall(&f.store, &path, None, || Ok(())).unwrap();
        assert!(!path.exists());
        fs::write(&path, "flush ruleset\n").unwrap();
        for target in [Some(second.as_str()), None] {
            assert!(saved_firewall(&f.store, &path, target, || Ok(())).is_err());
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "flush ruleset\n");
    }

    #[test]
    fn session_policy_matches_existing_installations() {
        assert_eq!(
            session_files()[0].1,
            "# Managed by Tungral session-harden\n[Service]\nLimitCORE=0\nNoNewPrivileges=yes\nLockPersonality=yes\n"
        );
    }

    #[test]
    fn the_published_drop_in_is_replaced_and_removed() {
        let f = fixture();
        put(&f.drop_in, PUBLISHED_SESSION);
        f.apply(true, || Ok(())).unwrap();
        assert_eq!(f.found(), written());
        put(&f.drop_in, PUBLISHED_SESSION);
        f.apply(false, || Ok(())).unwrap();
        assert_eq!(f.found(), [None, None, None]);
        put(&f.drop_in, PUBLISHED_SESSION);
        assert!(f.apply(true, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), [Some(PUBLISHED_SESSION.to_owned()), None, None]);
        // The old text in the other file is not this command's.
        put(&f.limits, PUBLISHED_SESSION);
        assert!(f.apply(true, || Ok(())).is_err());
    }

    #[test]
    fn the_core_pattern_follows_the_policy_and_returns() {
        let f = fixture();
        let live = f.drop_in.with_file_name("core_pattern");
        put(&live, "|/usr/lib/before %P\n");
        let found = || fs::read_to_string(&live).unwrap();
        let sync = |installed, saved: Option<&str>| {
            sync_core_pattern(&f.store, &live, installed, || saved.map(str::to_owned)).unwrap()
        };
        sync(true, None);
        sync(true, None);
        assert_eq!(found(), "/dev/null/core\n");
        sync(false, None);
        assert_eq!(found(), "|/usr/lib/before %P\n");
        // A saved setting, such as one of a package installed in the meantime, wins.
        sync(true, None);
        sync(false, Some("|/usr/lib/later"));
        assert_eq!(found(), "|/usr/lib/later\n");
        // A second commit keeps the value from before the first one.
        put(&live, "|/usr/lib/before %P\n");
        sync(true, None);
        put(&live, "changed\n");
        sync(true, None);
        sync(false, None);
        assert_eq!(found(), "|/usr/lib/before %P\n");
        // A value that another tool set is left alone.
        sync(true, None);
        put(&live, "mine\n");
        sync(false, Some("|/usr/lib/later"));
        assert_eq!(found(), "mine\n");
        assert!(!f.store.state.join("core-pattern.before").exists());
        assert!(
            session_files()[2]
                .1
                .ends_with("\nkernel.core_pattern = /dev/null/core\n")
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
        core: PathBuf,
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
        let core = dir.path().join("sysctl.d/control.conf");
        Fixture {
            _dir: dir,
            store,
            drop_in,
            limits,
            core,
        }
    }

    impl Fixture {
        fn apply(&self, enable: bool, reload: impl Fn() -> Result<()>) -> Result<()> {
            let [first, second, third] = session_files().map(|(_, text)| text);
            let files = [
                (self.drop_in.as_path(), first),
                (self.limits.as_path(), second),
                (self.core.as_path(), third),
            ];
            session_policy(&self.store, files, enable, reload)
        }

        fn found(&self) -> [Option<String>; 3] {
            [&self.drop_in, &self.limits, &self.core].map(|path| fs::read_to_string(path).ok())
        }

        fn log(&self) -> String {
            fs::read_to_string(self.store.state.join("audit.jsonl")).unwrap()
        }
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn written() -> [Option<String>; 3] {
        session_files().map(|(_, text)| Some(text.to_owned()))
    }

    #[test]
    fn both_files_are_reversible_and_logged() {
        let f = fixture();
        f.apply(true, || Ok(())).unwrap();
        assert_eq!(f.found(), written());
        f.apply(false, || Ok(())).unwrap();
        assert_eq!(f.found(), [None, None, None]);
        assert!(f.apply(true, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), [None, None, None]);
        let log = f.log();
        assert_eq!(log.lines().count(), 18);
        assert!(log.contains("\"result\":\"failed\""));
        assert!(log.contains("limits.d/control.conf"));
        let rows: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for row in &rows {
            assert!(
                row["id"].is_string() && row["login_uid"].is_string(),
                "{row}"
            );
            let outcome = row["phase"] == "outcome";
            assert_eq!(row["readback"] == "confirmed", outcome, "{row}");
        }
        assert_eq!(rows[0]["id"], rows[3]["id"]);
        assert_ne!(rows[0]["id"], rows[6]["id"]);
    }

    #[test]
    fn older_installation_gains_and_loses_only_what_it_has() {
        let f = fixture();
        put(&f.drop_in, session_files()[0].1);
        f.apply(false, || Ok(())).unwrap();
        assert_eq!(f.found(), [None, None, None]);
        put(&f.drop_in, session_files()[0].1);
        assert!(f.apply(true, || bail!("mock failure")).is_err());
        assert_eq!(f.found(), [written()[0].clone(), None, None]);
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
        assert_eq!(f.found(), [None, None, None]);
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
    fn saved_sysctls_are_removed_only_while_unchanged() {
        let f = fixture();
        let path = f.drop_in.as_path();
        persist(&f.store, path, Some("a = 1\n")).unwrap();
        persist(&f.store, path, Some("a = 2\n")).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), "a = 2\n");
        put(path, "a = 3\n");
        for text in [None, Some("a = 2\n"), Some("a = 4\n")] {
            // Content equal to the recorded copy would be accepted, "a = 3" is neither.
            assert!(persist(&f.store, path, text).is_err(), "{text:?}");
            assert_eq!(fs::read_to_string(path).unwrap(), "a = 3\n");
        }
        put(path, "a = 2\n");
        persist(&f.store, path, None).unwrap();
        assert!(!path.exists() && !f.store.state.join("sysctl-persist.conf").exists());
        put(path, "local setting");
        assert!(persist(&f.store, path, Some("a = 1\n")).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "local setting");
    }

    #[test]
    fn module_rules_are_reversible_and_keep_foreign_files() {
        let f = fixture();
        let path = f.drop_in.as_path();
        for ipsec in [false, true] {
            module_policy(&f.store, path, true, ipsec).unwrap();
            let text = fs::read_to_string(path).unwrap();
            assert_eq!(text.contains("install esp4 "), ipsec);
        }
        module_policy(&f.store, path, false, false).unwrap();
        assert!(!path.exists());
        put(path, "blacklist pcspkr\n");
        for enable in [true, false] {
            assert!(module_policy(&f.store, path, enable, false).is_err());
        }
        assert_eq!(fs::read_to_string(path).unwrap(), "blacklist pcspkr\n");
        assert!(f.log().contains("module-harden"));
    }

    #[test]
    fn module_rules_leave_needed_modules_alone() {
        let text = module_file(true).1;
        let names: Vec<&str> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let words: Vec<_> = line.split(' ').collect();
                assert_eq!((words[0], words[2]), ("install", "/bin/false"), "{line}");
                words[1]
            })
            .collect();
        for needed in [
            "algif_hash",
            "algif_skcipher",
            "af_alg",
            "dm_crypt",
            "dm_verity",
            "vfat",
            "ext4",
            "nls_cp437",
            "bluetooth",
            "cfg80211",
            "tun",
            "wireguard",
            "nf_tables",
            "autofs4",
            "fuse",
            "efivarfs",
            "bnep",
        ] {
            assert!(!names.contains(&needed), "{needed}");
        }
        assert!(names.contains(&"algif_aead") && names.contains(&"rxrpc"));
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
