// SPDX-License-Identifier: MPL-2.0
//! Only the embedded sysctl baseline supplies writable keys and target values.
//! Apply reversible settings first and record changes for recovery during the same boot.
pub mod kernel_args;
pub mod managed;
pub mod sessions;
pub mod storage;
use super::{SYSCTL, profile};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{FlockOperation, OFlags, fchown, flock},
    process::{Gid, geteuid},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub key: String,
    pub before: u64,
    pub after: u64,
}

fn irreversible(key: &str) -> bool {
    matches!(
        key,
        "kernel.yama.ptrace_scope"
            | "kernel.unprivileged_bpf_disabled"
            | "kernel.kexec_load_disabled"
    )
}

fn settings(policy: &str) -> Result<Vec<(&str, u64)>> {
    policy
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("Missing '=' on sysctl line {}", index + 1))?;
            let key = key.trim();
            ensure!(
                key.split('.').all(|part| !part.is_empty()
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')),
                "Invalid sysctl key on line {}",
                index + 1
            );
            let value = value
                .trim()
                .parse()
                .with_context(|| format!("Invalid sysctl value for {key} on line {}", index + 1))?;
            Ok((key, value))
        })
        .collect()
}

#[derive(Serialize, Deserialize, Default)]
struct Snapshot {
    boot: String,
    deployment: String,
    changes: Vec<Change>,
}

struct Store {
    sys: PathBuf,
    active: PathBuf,
    state: PathBuf,
    boot: String,
}

fn timestamp() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().context("Missing parent")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

impl Store {
    fn host() -> Result<Self> {
        Ok(Self {
            sys: "/proc/sys".into(),
            active: super::ACTIVE.into(),
            state: "/var/lib/tungral".into(),
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .to_owned(),
        })
    }
    fn path(&self, key: &str) -> PathBuf {
        self.sys.join(key.replace('.', "/"))
    }
    /// Baseline keys that this kernel does not have. Apply leaves them out and audit fails them.
    fn absent(&self) -> Result<Vec<String>> {
        Ok(settings(SYSCTL)?
            .into_iter()
            .filter(|(key, _)| {
                matches!(fs::symlink_metadata(self.path(key)),
                    Err(e) if e.kind() == ErrorKind::NotFound)
            })
            .map(|(key, _)| key.to_owned())
            .collect())
    }
    fn value(&self, key: &str) -> Result<u64> {
        let path = self.path(key);
        fs::read_to_string(path)
            .with_context(|| format!("Cannot read {key}"))?
            .trim()
            .parse()
            .with_context(|| format!("Invalid live sysctl value for {key}"))
    }
    fn write(&self, key: &str, value: u64) -> Result<()> {
        fs::write(self.sys.join(key.replace('.', "/")), format!("{value}\n"))
            .with_context(|| format!("Cannot write {key}"))?;
        ensure!(self.value(key)? == value, "Readback failed for {key}");
        Ok(())
    }
    fn plan(&self, include_locks: bool) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        let absent = self.absent()?;
        for (key, after) in settings(SYSCTL)? {
            if irreversible(key) && !include_locks || absent.iter().any(|k| k == key) {
                continue;
            }
            let before = self.value(key)?;
            if super::meets(key, before, after) {
                continue;
            }
            changes.push(Change {
                key: key.into(),
                before,
                after,
            });
        }
        changes.sort_by_key(|c| irreversible(&c.key));
        Ok(changes)
    }
    fn open_log(&self) -> Result<File> {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&self.state)?;
        let dir = fs::symlink_metadata(&self.state)?;
        ensure!(
            dir.is_dir() && dir.uid() == geteuid().as_raw() && dir.mode() & 0o022 == 0,
            "Unsafe administrative state directory"
        );
        let log = OpenOptions::new()
            .append(true)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
            .create(true)
            .mode(0o600)
            .open(self.state.join("audit.jsonl"))?;
        let meta = log.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.uid() == geteuid().as_raw(),
            "Unsafe audit log"
        );
        flock(&log, FlockOperation::LockExclusive)?;
        if geteuid().is_root() && meta.gid() != 0 {
            fchown(&log, None, Some(Gid::ROOT))?;
        }
        log.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(log)
    }
    fn save(&self, s: &Snapshot) -> Result<()> {
        atomic(
            &self.state.join("last-sysctl.json"),
            &serde_json::to_vec(s)?,
            0o600,
        )
    }
    fn load(&self) -> Result<Snapshot> {
        let bytes = match fs::read(self.state.join("last-sysctl.json")) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Snapshot::default()),
            Err(e) => return Err(e.into()),
        };
        let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
        if snapshot.boot != self.boot {
            return Ok(Snapshot::default());
        }
        let targets = settings(SYSCTL)?;
        for c in &snapshot.changes {
            ensure!(
                targets.contains(&(c.key.as_str(), c.after)),
                "Unknown snapshot key or target"
            );
        }
        Ok(snapshot)
    }
    fn restore(&self, changes: &[Change]) -> Vec<String> {
        let mut issues = Vec::new();
        for c in changes.iter().rev() {
            let result = (|| -> Result<()> {
                let current = self.value(&c.key)?;
                if current == c.before {
                    return Ok(());
                }
                if irreversible(&c.key) {
                    bail!("requires reboot");
                }
                ensure!(current == c.after, "changed since deployment, preserved");
                self.write(&c.key, c.before)
            })();
            if let Err(e) = result {
                issues.push(format!("{}: {e}", c.key));
            }
        }
        issues
    }
    fn execute(&self, action: Action<'_>, reason: &str) -> Result<Vec<String>> {
        ensure!(
            !reason.trim().is_empty()
                && reason.len() <= 512
                && !reason.chars().any(char::is_control),
            "Provide a single-line reason of 1–512 bytes"
        );
        let mut log = self.open_log()?;
        let prior = match fs::read_to_string(&self.active) {
            Ok(v) => v.trim().to_owned(),
            Err(e) if e.kind() == ErrorKind::NotFound => "balanced".into(),
            Err(e) => return Err(e.into()),
        };
        let id = format!(
            "{}-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            std::process::id()
        );
        let (op, target, mut snapshot) = match action {
            Action::Apply(name, sysctl) => {
                profile(name)?;
                let changes = match sysctl {
                    Some(locks) => self.plan(locks)?,
                    None => vec![],
                };
                (
                    "apply",
                    name,
                    Snapshot {
                        boot: self.boot.clone(),
                        deployment: id.clone(),
                        changes,
                    },
                )
            }
            Action::Recovery => ("recovery", "balanced", Snapshot::default()),
            Action::Reset => ("bypass", "balanced", Snapshot::default()),
        };
        let mut event = json!({"id":id,"boot_id":self.boot,"source_deployment":snapshot.deployment,
            "uid":geteuid().as_raw(),"sudo_uid":std::env::var("SUDO_UID").ok().and_then(|v|v.parse::<u32>().ok()),
            "login_uid":super::read("/proc/self/loginuid"),"operation":op,"reason":reason,
            "profile_before":prior,"target_profile":target,"sysctl":snapshot.changes});
        let mut record = |phase: &str, details: &[String], state: &Snapshot| -> Result<()> {
            event["result"] = json!(phase);
            event["sysctl"] = json!(state.changes);
            event["source_deployment"] = json!(state.deployment);
            event["unix_time"] = json!(timestamp()?);
            event["phase"] = json!(phase);
            if phase != "begin" {
                event["profile_after"] = json!(super::read(&self.active));
            }
            event["details"] = json!(details);
            writeln!(log, "{event}")?;
            log.sync_all()?;
            Ok(())
        };
        record("begin", &[], &snapshot)?;
        let mut issues = Vec::new();
        let mut previous = None;
        let mut written = 0;
        let result = (|| -> Result<()> {
            match action {
                Action::Apply(_, _) => {
                    if !snapshot.changes.is_empty() {
                        let last = self.load()?;
                        self.save(&snapshot)?;
                        previous = Some(last);
                    }
                    for change in &snapshot.changes {
                        ensure!(
                            self.value(&change.key)? == change.before,
                            "Concurrent change to {}",
                            change.key
                        );
                        written += 1;
                        self.write(&change.key, change.after)?;
                    }
                    atomic(&self.active, format!("{target}\n").as_bytes(), 0o644)?;
                }
                Action::Reset | Action::Recovery => {
                    if matches!(action, Action::Recovery) {
                        snapshot = self.load()?;
                    }
                    atomic(&self.active, b"balanced\n", 0o644)?;
                    if matches!(action, Action::Recovery) {
                        issues = self.restore(&snapshot.changes);
                        // Never revisit a conflict after a later manual change.
                        self.save(&Snapshot::default())?;
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            if let Some(last) = previous {
                snapshot.changes.truncate(written);
                issues.extend(self.restore(&snapshot.changes));
                if let Err(save_error) =
                    self.save(if issues.is_empty() { &last } else { &snapshot })
                {
                    issues.push(format!("Could not update rollback state: {save_error}"));
                }
            }
            issues.push(format!("{e:#}"));
            record("failed", &issues, &snapshot)?;
            bail!("Deployment failed: {}", issues.join(", "));
        }
        record(
            if issues.is_empty() {
                "complete"
            } else {
                "partial"
            },
            &issues,
            &snapshot,
        )?;
        Ok(issues)
    }
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    /// None selects only the profile. Some(true) also enables reboot-only settings.
    Apply(&'a str, Option<bool>),
    Recovery,
    Reset,
}

pub fn log_recovery_boot() -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    for expected in ["tungral.recovery=1", "systemd.unit=tungral-recovery.target"] {
        ensure!(
            cmdline
                .split_ascii_whitespace()
                .any(|token| token == expected),
            "Recovery boot required"
        );
    }
    // A recovery is most needed when storage is broken, so a lost record must not withhold it.
    if let Err(e) = Store::host().and_then(|store| record_recovery_boot(&store)) {
        eprintln!("Warning: the recovery boot is not recorded in the audit log: {e:#}");
    }
    Ok(())
}

fn record_recovery_boot(store: &Store) -> Result<()> {
    let mut log = store.open_log()?;
    let profile = super::read(&store.active).unwrap_or_else(|| "balanced".to_owned());
    let event = json!({"operation":"recovery-boot","uid":0,"boot_id":store.boot,
        "unix_time":timestamp()?,"reason":"Local recovery image selected",
        "profile_before":profile,"profile_after":profile,"result":"authentication-required"});
    writeln!(log, "{event}")?;
    log.sync_all()?;
    Ok(())
}

pub fn absent() -> Result<Vec<String>> {
    Store::host()?.absent()
}

pub fn preview(include_locks: bool) -> Result<Vec<Change>> {
    Store::host()?.plan(include_locks)
}

pub fn execute(action: Action<'_>, reason: &str) -> Result<Vec<String>> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    Store::host()?.execute(action, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(root: &Path) -> Store {
        let s = Store {
            sys: root.join("sys"),
            active: root.join("etc/active"),
            state: root.join("state"),
            boot: "test".into(),
        };
        for (key, after) in settings(SYSCTL).unwrap() {
            let p = s.sys.join(key.replace('.', "/"));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let loose = after == 0 || key == "kernel.sysrq";
            fs::write(p, if loose { "1" } else { "0" }).unwrap();
        }
        s
    }
    #[test]
    fn malformed_sysctl_is_reported_before_any_write() {
        for line in [
            "no separator",
            "= 0",
            "vm..key = 1",
            "vm.a = -1",
            "vm.a = 18446744073709551616",
        ] {
            assert!(settings(line).is_err());
        }
        let error = settings("vm.a = 1\nvm.b = invalid").unwrap_err();
        assert!(error.to_string().contains("vm.b on line 2"));
        let dir = tempfile::tempdir().unwrap();
        let store = fixture(dir.path());
        fs::write(store.sys.join("kernel/dmesg_restrict"), "invalid").unwrap();
        let error = store
            .execute(Action::Apply("developer", Some(false)), "test")
            .unwrap_err();
        assert!(error.to_string().contains("kernel.dmesg_restrict"));
        assert_eq!(store.value("kernel.kptr_restrict").unwrap(), 0);
        assert!(!store.active.exists());
    }

    #[test]
    fn apply_recover_preserves_edits() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        assert_eq!(s.plan(false).unwrap().len(), 12);
        assert_eq!(s.plan(true).unwrap().len(), 15);
        s.execute(Action::Apply("developer", Some(false)), "apply")
            .unwrap();
        assert_eq!(s.value("kernel.kptr_restrict").unwrap(), 2);
        s.write("kernel.kptr_restrict", 1).unwrap();
        let issues = s.execute(Action::Recovery, "repair").unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(s.value("kernel.kptr_restrict").unwrap(), 1);
        assert_eq!(s.value("kernel.dmesg_restrict").unwrap(), 0);
        assert_eq!(super::super::read(&s.active).unwrap(), "balanced");
        assert!(s.execute(Action::Recovery, "repeat").unwrap().is_empty());
    }
    #[test]
    fn absent_keys_are_skipped_by_apply_and_recovery() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        fs::remove_file(s.path("vm.unprivileged_userfaultfd")).unwrap();
        s.execute(Action::Apply("developer", Some(false)), "apply")
            .unwrap();
        assert_eq!(s.value("fs.protected_fifos").unwrap(), 2);
        assert_eq!(s.absent().unwrap(), ["vm.unprivileged_userfaultfd"]);
        assert!(s.execute(Action::Recovery, "repair").unwrap().is_empty());
        assert_eq!(s.value("fs.protected_fifos").unwrap(), 0);
    }
    #[test]
    fn stricter_values_are_kept() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        s.write("vm.mmap_min_addr", 131072).unwrap();
        s.write("kernel.sysrq", 0).unwrap();
        let keys: Vec<_> = s.plan(true).unwrap().into_iter().map(|c| c.key).collect();
        assert!(!keys.contains(&"vm.mmap_min_addr".to_owned()));
        assert!(!keys.contains(&"kernel.sysrq".to_owned()));
        for (value, passes) in [(0, true), (16, true), (176, true), (1, false), (438, false)] {
            assert_eq!(
                super::super::meets("kernel.sysrq", value, 176),
                passes,
                "{value}"
            );
        }
        assert!(!super::super::meets("vm.mmap_min_addr", 4096, 65536));
    }
    #[test]
    fn an_unwritable_recovery_record_is_an_error_of_its_own() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        record_recovery_boot(&s).unwrap();
        let log = fs::read_to_string(s.state.join("audit.jsonl")).unwrap();
        assert!(log.contains("authentication-required"));
        let broken = Store {
            state: PathBuf::from("/proc/tungral-test-state"),
            ..s
        };
        assert!(record_recovery_boot(&broken).is_err());
    }
    #[test]
    fn reason_and_reset() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        s.execute(Action::Apply("tinfoil-max", None), "select")
            .unwrap();
        assert!(s.execute(Action::Reset, " \n").is_err());
        s.execute(Action::Reset, "local repair").unwrap();
        assert_eq!(super::super::read(&s.active).unwrap(), "balanced");
        assert_eq!(s.value("kernel.kptr_restrict").unwrap(), 0);
        let audit = fs::read_to_string(s.state.join("audit.jsonl")).unwrap();
        assert_eq!(audit.lines().count(), 4);
        assert!(audit.contains("local repair"));
    }
    #[test]
    fn ignore_previous_boot() {
        let d = tempfile::tempdir().unwrap();
        let mut s = fixture(d.path());
        s.execute(Action::Apply("developer", Some(false)), "apply")
            .unwrap();
        s.boot = "new-boot".into();
        assert!(s.execute(Action::Recovery, "repair").unwrap().is_empty());
        assert_eq!(s.value("kernel.kptr_restrict").unwrap(), 2);
        assert_eq!(super::super::read(&s.active).unwrap(), "balanced");
    }
    #[test]
    fn irreversible_survives_recovery() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        s.execute(Action::Apply("developer", Some(true)), "test")
            .unwrap();
        let issues = s.execute(Action::Recovery, "recover").unwrap();
        assert_eq!(issues.len(), 3);
        assert_eq!(s.value("kernel.kexec_load_disabled").unwrap(), 1);
        assert_eq!(s.value("kernel.yama.ptrace_scope").unwrap(), 3);
        assert_eq!(s.value("kernel.unprivileged_bpf_disabled").unwrap(), 1);
    }
    #[test]
    fn rollback_on_profile_write_error() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        // Force a failed write through a read-only pseudo-filesystem.
        let s = Store {
            active: PathBuf::from("/proc/self/tungral-test-active"),
            ..s
        };
        assert!(
            s.execute(Action::Apply("balanced", Some(false)), "test")
                .is_err()
        );
        assert_eq!(s.plan(false).unwrap().len(), 12);
    }

    #[test]
    fn protected_append_log_records_outcome() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        let log = s.open_log().unwrap();
        assert!(
            rustix::fs::fcntl_getfl(&log)
                .unwrap()
                .contains(OFlags::APPEND)
        );
        log.set_permissions(fs::Permissions::from_mode(0o644))
            .unwrap();
        drop(log);
        for (action, op) in [(Action::Recovery, "recovery"), (Action::Reset, "bypass")] {
            s.execute(Action::Apply("developer", None), "prepare")
                .unwrap();
            s.execute(action, "test change").unwrap();
            let path = s.state.join("audit.jsonl");
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
            let text = fs::read_to_string(&path).unwrap();
            let row: serde_json::Value =
                serde_json::from_str(text.lines().last().unwrap()).unwrap();
            assert_eq!(row["operation"], op);
            assert_eq!(row["reason"], "test change");
            assert_eq!(row["profile_before"], "developer");
            assert_eq!(row["profile_after"], "balanced");
            assert_eq!(row["result"], "complete");
        }
    }

    #[test]
    fn invalid_snapshot_is_audited_and_log_symlinks_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let s = fixture(d.path());
        fs::create_dir(&s.state).unwrap();
        fs::write(s.state.join("last-sysctl.json"), b"invalid").unwrap();
        assert!(s.execute(Action::Recovery, "repair").is_err());
        let log = s.state.join("audit.jsonl");
        assert!(
            fs::read_to_string(&log)
                .unwrap()
                .contains(r#""result":"failed""#)
        );
        fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(d.path().join("other"), &log).unwrap();
        assert!(s.execute(Action::Reset, "restore").is_err());
        assert!(!d.path().join("other").exists());
    }
}
