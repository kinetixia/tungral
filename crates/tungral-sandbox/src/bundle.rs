// SPDX-License-Identifier: MPL-2.0
//! Each sandbox has a directory in the user's runtime directory, for gVisor the OCI bundle and
//! for both backends the record of the outcome. Its name carries the launcher, so a leftover
//! can be told from one in use.

use crate::supervise::{self, Process};
use anyhow::{Context, Result, ensure};
use rustix::process::Pid;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

const PARENT: &str = "tungral-sandbox";

fn runtime_dir() -> Result<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| format!("/run/user/{uid}").into());
    let meta = fs::metadata(&dir)
        .with_context(|| format!("Cannot use the runtime directory {}", dir.display()))?;
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0,
        "The runtime directory {} is not private to this user",
        dir.display()
    );
    Ok(dir)
}

// Only a launcher that is known to be gone releases its directory.
fn abandoned(name: &str) -> bool {
    let mut parts = name.split('-');
    let (Some(pid), Some(start)) = (
        parts
            .next()
            .and_then(|p| p.parse().ok())
            .and_then(Pid::from_raw),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
    ) else {
        return false;
    };
    match supervise::stat(pid) {
        Ok((_, current)) => current != start,
        Err(e) => e
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == ErrorKind::NotFound),
    }
}

fn sweep(parent: &Path, uid: u32) -> Result<()> {
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_dir() && meta.uid() == uid && entry.file_name().to_str().is_some_and(abandoned) {
            match fs::remove_dir_all(entry.path()) {
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    eprintln!("Cannot remove {}: {e}", entry.path().display());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn create_in(runtime: &Path, owner: Process) -> Result<tempfile::TempDir> {
    let parent = runtime.join(PARENT);
    match fs::DirBuilder::new().mode(0o700).create(&parent) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    let uid = rustix::process::getuid().as_raw();
    let meta = fs::symlink_metadata(&parent)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid,
        "{} is not a directory of this user",
        parent.display()
    );
    sweep(&parent, uid)?;
    Ok(tempfile::Builder::new()
        .prefix(&format!("{}-{}-", owner.pid.as_raw_nonzero(), owner.start))
        .tempdir_in(&parent)?)
}

pub fn create() -> Result<tempfile::TempDir> {
    create_in(&runtime_dir()?, Process::current()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leftovers_of_ended_launchers_are_removed() {
        let runtime = tempfile::tempdir().unwrap();
        let me = Process::current().unwrap();
        let used = create_in(runtime.path(), me).unwrap();
        let parent = runtime.path().join(PARENT);
        let pid = me.pid.as_raw_nonzero();
        let reused = parent.join(format!("{pid}-{}-x", me.start + 1));
        let ended = parent.join("4194999-5-x");
        let other = parent.join("notes");
        for dir in [&reused, &ended, &other] {
            fs::create_dir_all(dir.join("state")).unwrap();
        }
        let next = create_in(runtime.path(), me).unwrap();
        assert!(used.path().exists() && next.path().exists() && other.exists());
        assert!(!reused.exists() && !ended.exists());
    }
}
