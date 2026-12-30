// SPDX-License-Identifier: MPL-2.0
use crate::{diagnostics::command, local::Switch};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{path::Path, process::Command, time::Duration};
use tungral_kernel::{deployment::managed, probe, read};

const MONITOR: &str = "/usr/local/libexec/tungral/tungral-monitor";
const CONFIG: &str = "/run/systemd/system/tungral-lsm.service.d/80-tungral-exec.conf";
const CONTENT: &str = "[Service]\nEnvironment=TUNGRAL_EXEC_POLICY=block\n";

pub fn warning(report: &Value) -> Option<&'static str> {
    if ["exec_downloads", "exec_tmp", "exec_startup"]
        .iter()
        .any(|k| report[*k].as_u64().is_some_and(|n| n > 0))
    {
        Some(
            "Execution attempts from temporary, download or startup paths. Review the LSM counts and compare the startup inventory.",
        )
    } else if report["exec_unresolved"].as_u64().is_some_and(|n| n > 0) {
        Some("Some executable paths could not be resolved by the LSM.")
    } else {
        None
    }
}

fn active() -> bool {
    tungral_net::lsm::bpf_listed(read("/sys/kernel/security/lsm").as_deref()) == Some(true)
}

fn pinned() -> String {
    if active()
        && let Some(s) = command(MONITOR, &["--verify-exec"])
        && matches!(s.as_str(), "block" | "alert")
    {
        return s;
    }
    "unknown".into()
}

fn reload() -> Result<()> {
    for args in [
        vec!["daemon-reload"],
        vec!["restart", "tungral-lsm.service"],
    ] {
        ensure!(
            Command::new("/usr/bin/systemctl")
                .args(args)
                .status()?
                .success(),
            "Cannot reload execution policy"
        );
    }
    let expected = if Path::new(CONFIG).try_exists()? {
        "block"
    } else {
        "alert"
    };
    let result = probe::bounded(
        Command::new(MONITOR).arg("--verify-exec"),
        Duration::from_secs(30),
    )?;
    ensure!(
        active()
            && result.status.success()
            && String::from_utf8_lossy(&result.stdout).trim() == expected,
        "Pinned execution policy differs from the requested mode"
    );
    Ok(())
}

pub fn run(s: Switch) -> Result<()> {
    if s.commit || s.rollback {
        ensure!(active(), "An active BPF LSM is required");
        let p = Path::new(CONFIG);
        if p.try_exists()? != s.commit {
            managed::exact(
                "exec-policy",
                &[(p.into(), CONTENT.into())],
                s.commit,
                reload,
            )?;
        } else {
            ensure!(
                !s.commit || std::fs::read_to_string(p)? == CONTENT,
                "Preserving modified execution policy"
            );
            ensure!(
                pinned() == if s.commit { "block" } else { "alert" },
                "Execution policy differs. Review the systemd overrides"
            );
        }
    } else if !s.status {
        println!(
            "Preview. With --commit, block non-root execution from temporary, download and startup directories until --rollback or reboot."
        );
    }
    let mut report = json!({});
    tungral_net::refresh_lsm(&mut report);
    println!(
        "{}",
        json!({"state":pinned(),"sample":report["lsm"],"warning":warning(&report["lsm"])})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn alerts_require_evidence() {
        assert_eq!(warning(&Value::Null), None);
        assert_eq!(warning(&json!({"exec_tmp":0})), None);
        for key in [
            "exec_tmp",
            "exec_downloads",
            "exec_startup",
            "exec_unresolved",
        ] {
            assert!(warning(&json!({key:1})).is_some());
        }
    }
}
