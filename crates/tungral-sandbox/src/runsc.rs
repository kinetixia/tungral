// SPDX-License-Identifier: MPL-2.0
//! The first installed runsc decides. An old or broken one is never skipped over.

use std::{fs, io, path::PathBuf, process::Command, time::Duration};
use tungral_kernel::{probe, visible};

pub const DIRS: [&str; 2] = ["/usr/local/bin", "/usr/bin"];
/// Date and patch number of the oldest accepted release.
const REQUIRED: (u32, u32) = (20_261_130, 0);

pub struct Installation {
    pub path: PathBuf,
    pub version: Option<String>,
    pub problem: Option<String>,
    /// The version was not read in time, which says nothing about the release.
    pub timed_out: bool,
}

pub fn required() -> String {
    format!("release-{}.{}", REQUIRED.0, REQUIRED.1)
}

fn release(line: &str) -> Option<(u32, u32)> {
    let (date, patch) = line
        .strip_prefix("runsc version release-")?
        .split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if date.len() != 8 || !digits(date) || !digits(patch) {
        return None;
    }
    Some((date.parse().ok()?, patch.parse().ok()?))
}

const VERSION: Duration = Duration::from_secs(10);

pub fn find(dirs: &[&str]) -> Option<Installation> {
    for dir in dirs {
        let path = PathBuf::from(dir).join("runsc");
        match fs::symlink_metadata(&path) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => {
                return Some(Installation {
                    problem: Some(format!("Cannot inspect {}: {e}", path.display())),
                    path,
                    version: None,
                    timed_out: false,
                });
            }
            Ok(_) => return Some(probe(path)),
        }
    }
    None
}

fn probe(path: PathBuf) -> Installation {
    // A runtime that hangs must not hang its callers.
    let answered = probe::bounded(Command::new(&path).arg("--version"), VERSION);
    let timed_out = answered
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut);
    let version = answered
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.lines().next()?.trim();
            (!line.is_empty()).then(|| visible::line(line.as_bytes()))
        });
    let problem = match &version {
        None if timed_out => Some(format!(
            "{} did not report its version in time",
            path.display()
        )),
        None => Some(format!(
            "{} does not report a version. {} or later is required",
            path.display(),
            required()
        )),
        Some(line) if release(line).is_none_or(|found| found < REQUIRED) => Some(format!(
            "{} reports \"{line}\". {} or later is required",
            path.display(),
            required()
        )),
        Some(_) => None,
    };
    Installation {
        path,
        version,
        problem,
        timed_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Written by another process: a write descriptor inherited by a concurrently spawned
    // test would make the exec fail with ETXTBSY.
    fn stub(dir: &std::path::Path, script: &str) {
        let written = Command::new("/bin/sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 755 "$1""#,
                "sh",
            ])
            .arg(dir.join("runsc"))
            .arg(script)
            .status()
            .unwrap();
        assert!(written.success());
    }

    #[test]
    fn only_current_releases_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().to_str().unwrap()];
        for (version, accepted) in [
            ("release-20261130.0", true),
            ("release-20261229.0", true),
            ("release-20270105.2", true),
            ("release-20261109.0", false),
            ("release-20261129.9", false),
            ("0.0~20240729.0-4", false),
            ("release-20261229", false),
            ("release-20261229.0-rc1", false),
        ] {
            stub(dir.path(), &format!("echo 'runsc version {version}'"));
            let found = find(&dirs).unwrap();
            assert_eq!(found.problem.is_none(), accepted, "{version}");
            if let Some(problem) = found.problem {
                assert!(problem.contains(version) && problem.contains("release-20261130.0"));
            }
        }
    }

    #[test]
    fn the_first_installation_decides() {
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dirs = [
            first.path().to_str().unwrap(),
            second.path().to_str().unwrap(),
        ];
        assert!(find(&dirs).is_none());
        stub(second.path(), "echo 'runsc version release-20261229.0'");
        assert!(find(&dirs).unwrap().problem.is_none());
        for script in ["exit 1", "echo 'runsc version release-20261019.0'"] {
            stub(first.path(), script);
            let found = find(&dirs).unwrap();
            assert!(found.path.starts_with(first.path()) && found.problem.is_some());
        }
        fs::remove_file(first.path().join("runsc")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", first.path().join("runsc")).unwrap();
        assert!(find(&dirs).unwrap().problem.is_some());
    }
}
