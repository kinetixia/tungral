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
    if report["root_guard"] == true && report["trusted_loaders_ready"] != true {
        return Some(
            "Root loader identities could not be refreshed. Review installed file ownership and restart from a console.",
        );
    }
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

pub struct Policy {
    path: &'static str,
    content: &'static str,
    verify: &'static str,
    on: &'static str,
    off: &'static str,
    operation: &'static str,
    effect: &'static str,
}

pub const EXEC: Policy = Policy {
    path: CONFIG,
    content: CONTENT,
    verify: "--verify-exec",
    on: "block",
    off: "alert",
    operation: "exec-policy",
    effect: "block non-root execution from temporary, download and startup directories and unresolved paths",
};
pub const ROOT: Policy = Policy {
    path: "/run/systemd/system/tungral-lsm.service.d/80-tungral-root.conf",
    content: "[Service]\nEnvironment=TUNGRAL_ROOT_GUARD=on\n",
    verify: "--verify-root",
    on: "on",
    off: "off",
    operation: "root-guard",
    effect: "deny root ptrace attach and limit root BPF loads to PID 1 and its supervised Tungral loader",
};

impl Policy {
    pub fn pinned(&self) -> String {
        if active()
            && let Some(s) = command(MONITOR, &[self.verify])
            && (s == self.on || s == self.off)
        {
            return s;
        }
        "unknown".into()
    }

    fn reload(&self) -> Result<()> {
        for args in [
            vec!["daemon-reload"],
            vec!["restart", "tungral-lsm.service"],
        ] {
            ensure!(
                Command::new("/usr/bin/systemctl")
                    .args(args)
                    .status()?
                    .success(),
                "Cannot reload LSM policy"
            );
        }
        let expected = if Path::new(self.path).try_exists()? {
            self.on
        } else {
            self.off
        };
        let result = probe::bounded(
            Command::new(MONITOR).arg(self.verify),
            Duration::from_secs(30),
        )?;
        ensure!(
            active()
                && result.status.success()
                && String::from_utf8_lossy(&result.stdout).trim() == expected,
            "Pinned LSM policy differs from the requested mode"
        );
        Ok(())
    }

    pub fn run(&self, s: Switch) -> Result<()> {
        if s.commit || s.rollback {
            crate::local::admin()?;
            ensure!(active(), "An active BPF LSM is required");
            let p = Path::new(self.path);
            if p.try_exists()? != s.commit {
                managed::exact(
                    self.operation,
                    &[(p.into(), self.content.into())],
                    s.commit,
                    || self.reload(),
                )?;
            } else {
                ensure!(
                    !s.commit || std::fs::read_to_string(p)? == self.content,
                    "Preserving modified LSM policy"
                );
                ensure!(
                    self.pinned() == if s.commit { self.on } else { self.off },
                    "LSM policy differs. Review the systemd overrides"
                );
            }
        } else if !s.status {
            println!(
                "Preview. With --commit, {} until --rollback or reboot.",
                self.effect
            );
        }
        let mut report = json!({});
        tungral_net::refresh_lsm(&mut report);
        println!(
            "{}",
            json!({"state":self.pinned(),"sample":report["lsm"],"warning":warning(&report["lsm"])})
        );
        Ok(())
    }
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
