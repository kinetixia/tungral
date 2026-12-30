// SPDX-License-Identifier: MPL-2.0
//! Whether gVisor starts here: one launch of a trivial program through the code path of `run`,
//! and the causes of a failed launch.

use crate::{
    Unit, bundle, gvisor, kvm_available,
    outcome::{Failure, Outcome, Stage},
    relay, runsc, unit_name,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};
use tungral_kernel::{Profile, probe, selected, visible};

const PROGRAM: &str = "/usr/bin/true";
/// systemd ends the unit after this, whatever happens to the caller.
const UNIT_SECONDS: u32 = 60;
const CLIENT: Duration = Duration::from_secs(75);
const DETAIL: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    RunscMissing,
    RunscUnsupported,
    AttachDenied,
    Kvm,
    Limits,
    Delegation,
    NoUserManager,
    Program,
    TimedOut,
    Sandbox,
}

impl Cause {
    pub fn name(self) -> &'static str {
        match self {
            Self::RunscMissing => "runsc_missing",
            Self::RunscUnsupported => "runsc_unsupported",
            Self::AttachDenied => "attach_denied",
            Self::Kvm => "kvm_unusable",
            Self::Limits => "limits_missing",
            Self::Delegation => "cgroup_delegation_missing",
            Self::NoUserManager => "no_user_manager",
            Self::Program => "program_failed",
            Self::TimedOut => "timed_out",
            Self::Sandbox => "sandbox_failed",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Self::RunscMissing => "Install runsc under /usr/local/bin or /usr/bin.",
            Self::RunscUnsupported => "Install a supported runsc release.",
            Self::AttachDenied => {
                "gVisor systrap needs ptrace attach, which the kernel policy denies to this \
                 account. gVisor starts here on the KVM platform, which needs read and write \
                 access to /dev/kvm. A login at the machine itself has it on Debian. Otherwise run \
                 `sudo usermod -aG kvm $USER` and reboot. Without /dev/kvm, enable virtualization \
                 in the firmware. The policy stays as it is."
            }
            Self::Kvm => {
                "/dev/kvm opened here, but the sandbox could not use it. A user manager that \
                 started before the account joined the kvm group lacks it: reboot, or run \
                 `sudo systemctl restart user@$(id -u).service`, which ends the account's units. \
                 Otherwise check that kvm_intel or kvm_amd is loaded."
            }
            Self::Limits => {
                "The unit has no effective memory, swap or task limit. The memory and pids \
                 controllers must be delegated to the user manager."
            }
            Self::Delegation => {
                "The unit cannot manage its own cgroup. Check the delegation of the user manager."
            }
            Self::NoUserManager => {
                "No systemd user manager of this account is reachable. Start a login session or \
                 enable lingering."
            }
            Self::Program => "The sandbox started and the program ended with an error.",
            Self::TimedOut => "The launch did not end in time and its unit was stopped.",
            Self::Sandbox => "See the reported error and the journal of the user manager.",
        }
    }
}

fn yama_forbids_attach(scope: Option<&str>) -> bool {
    scope.map(str::trim) == Some("3")
}

fn restriction(scope: Option<&str>, lsms: Option<&str>, mode: Option<&str>) -> Option<bool> {
    if yama_forbids_attach(scope) {
        return Some(true);
    }
    if !lsms?.trim().split(',').any(|name| name == "bpf") {
        return Some(false);
    }
    match mode? {
        "enforce" => Some(true),
        "monitor" => Some(false),
        _ => None,
    }
}

/// Whether the kernel denies ptrace attach to this account, as far as an ordinary user can read
/// it. The pinned links need root, so the fresh report of the loader stands for them.
pub fn ptrace_attach_restricted() -> Option<bool> {
    let report = Path::new("/run/tungral-lsm/status.json");
    let fresh = fs::metadata(report).ok().is_some_and(|meta| {
        meta.len() <= DETAIL
            && meta
                .modified()
                .ok()
                .and_then(|at| at.elapsed().ok())
                .is_some_and(|age| age <= Duration::from_secs(15))
    });
    let mode = fresh
        .then(|| fs::read(report).ok())
        .flatten()
        .and_then(|text| serde_json::from_slice::<Value>(&text).ok())
        .and_then(|value| value["mode"].as_str().map(str::to_owned));
    restriction(
        fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .ok()
            .as_deref(),
        fs::read_to_string("/sys/kernel/security/lsm")
            .ok()
            .as_deref(),
        mode.as_deref(),
    )
}

/// A single message never decides between causes: the stage, the platform and what can be read
/// about the policy are weighed with it.
pub fn cause(failure: &Failure, systrap: bool, attach: Option<bool>) -> Cause {
    match failure.stage {
        Stage::Limits => Cause::Limits,
        Stage::Cgroup => Cause::Delegation,
        Stage::Setup | Stage::Runtime => Cause::Sandbox,
        Stage::Sandbox => {
            let text = failure.detail.to_ascii_lowercase();
            let attaching = text.contains("unable to attach") || text.contains("ptrace");
            let refused = text.contains("operation not permitted");
            if systrap && attaching && refused && attach != Some(false) {
                Cause::AttachDenied
            } else if !systrap && text.contains("kvm") {
                Cause::Kvm
            } else {
                Cause::Sandbox
            }
        }
    }
}

fn query_user_manager() -> std::io::Result<bool> {
    let mut command = Command::new("/usr/bin/systemctl");
    command.args(["--user", "show", "-p", "Version"]);
    probe::bounded(&mut command, probe::HELPER).map(|out| out.status.success())
}

pub fn user_manager() -> bool {
    query_user_manager().unwrap_or(false)
}

struct Launch {
    status: Option<ExitStatus>,
    outcome: Option<Outcome>,
    stderr: String,
}

fn launch(p: &Profile, runsc: &Path) -> Result<Launch> {
    let dir = bundle::create()?;
    let name = unit_name()?;
    let unit = Unit {
        name: &name,
        seconds: Some(UNIT_SECONDS),
    };
    let mut command = gvisor(p, &unit, None, &[PROGRAM.into()], dir.path(), runsc)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .context("Cannot launch the sandbox")?;
    drop(command);
    let source = child.stderr.take().context("Missing error stream")?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut source = source.take(DETAIL);
        let mut text = Vec::new();
        let _ = source.read_to_end(&mut text);
        let _ = sender.send(text);
        let _ = std::io::copy(&mut source.into_inner(), &mut std::io::sink());
    });
    let begin = Instant::now();
    let deadline = begin + CLIENT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            relay::stop(&name, &mut child);
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let stderr = receiver
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or_default();
    let outcome = Outcome::read(dir.path());
    // At its own limit systemd ends the whole unit, so nothing is recorded.
    let expired = outcome.is_none() && begin.elapsed() >= Duration::from_secs(UNIT_SECONDS.into());
    Ok(Launch {
        status: status.filter(|_| !expired),
        outcome,
        stderr: visible::line(&stderr),
    })
}

fn judge(launch: Launch, systrap: bool, attach: Option<bool>) -> (&'static str, Value, String) {
    let failed = |cause: Cause, detail: String| ("failed", json!(cause.name()), detail);
    let Some(status) = launch.status else {
        return failed(Cause::TimedOut, launch.stderr);
    };
    match launch.outcome {
        Some(Outcome {
            failure: Some(failure),
            ..
        }) => failed(
            cause(&failure, systrap, attach),
            visible::line(failure.detail.as_bytes()),
        ),
        Some(outcome) if outcome.status == 0 && status.success() => {
            ("ok", Value::Null, String::new())
        }
        Some(outcome) => failed(
            Cause::Program,
            format!("{PROGRAM} ended with status {}", outcome.status),
        ),
        None => failed(Cause::Sandbox, format!("{status}. {}", launch.stderr)),
    }
}

/// `result` is `ok`, `failed` with a cause, or `not_tested` with the reason.
pub fn check(profile: Option<&str>) -> Value {
    check_in(&runsc::DIRS, profile)
}

fn check_in(dirs: &[&str], profile: Option<&str>) -> Value {
    let systrap = !kvm_available();
    let attach = ptrace_attach_restricted();
    let report = |result: &str, cause: Value, detail: String| {
        let advice = cause
            .as_str()
            .and_then(|name| ALL.iter().find(|c| c.name() == name))
            .map(|c| c.advice());
        json!({"result":result,"cause":cause,"detail":(!detail.is_empty()).then_some(detail),
            "advice":advice,"platform":if systrap {"systrap"} else {"kvm"},"ptrace_attach_restricted":attach})
    };
    let untested = |cause: Option<Cause>, why: String| {
        report("not_tested", json!(cause.map(Cause::name)), why)
    };
    let Some(found) = runsc::find(dirs) else {
        return untested(Some(Cause::RunscMissing), "No runsc is installed".into());
    };
    if let Some(problem) = found.problem {
        let cause = if found.timed_out {
            Cause::TimedOut
        } else {
            Cause::RunscUnsupported
        };
        return untested(Some(cause), problem);
    }
    if rustix::process::getuid().is_root() {
        return untested(
            None,
            "Run as the account that uses the sandbox, not as root".into(),
        );
    }
    let profile = match selected(profile) {
        Ok(profile) => profile,
        Err(e) => return untested(None, format!("{e:#}")),
    };
    match query_user_manager() {
        Ok(true) => {}
        Ok(false) => return untested(Some(Cause::NoUserManager), "No user manager".into()),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            return untested(
                Some(Cause::TimedOut),
                "The user manager did not answer".into(),
            );
        }
        Err(e) => return untested(Some(Cause::NoUserManager), format!("{e:#}")),
    }
    match launch(&profile, &found.path) {
        Ok(launch) => {
            let (result, cause, detail) = judge(launch, systrap, attach);
            report(result, cause, detail)
        }
        Err(e) => report("failed", json!(Cause::Sandbox.name()), format!("{e:#}")),
    }
}

const ALL: [Cause; 10] = [
    Cause::RunscMissing,
    Cause::RunscUnsupported,
    Cause::AttachDenied,
    Cause::Kvm,
    Cause::Limits,
    Cause::Delegation,
    Cause::NoUserManager,
    Cause::Program,
    Cause::TimedOut,
    Cause::Sandbox,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn failure(stage: Stage, detail: &str) -> Failure {
        Failure {
            stage,
            detail: detail.into(),
        }
    }

    #[test]
    fn attach_denial_is_read_before_a_launch() {
        let bpf = Some("lockdown,capability,bpf\n");
        assert_eq!(restriction(None, bpf, Some("enforce")), Some(true));
        assert_eq!(restriction(None, bpf, Some("monitor")), Some(false));
        assert_eq!(restriction(None, bpf, None), None);
        assert_eq!(restriction(None, None, Some("enforce")), None);
        assert_eq!(restriction(Some("0"), Some("apparmor"), None), Some(false));
        assert_eq!(restriction(Some("3\n"), None, None), Some(true));
    }

    #[test]
    fn causes_need_their_evidence() {
        let ptrace = failure(
            Stage::Sandbox,
            "initialize systrap: unable to attach: operation not permitted",
        );
        assert_eq!(cause(&ptrace, true, Some(true)), Cause::AttachDenied);
        assert_eq!(cause(&ptrace, true, None), Cause::AttachDenied);
        assert_eq!(cause(&ptrace, true, Some(false)), Cause::Sandbox);
        assert_eq!(cause(&ptrace, false, Some(true)), Cause::Sandbox);
        let other = failure(Stage::Sandbox, "failed to load /usr/bin/x: no such file");
        assert_eq!(cause(&other, true, Some(true)), Cause::Sandbox);
        let kvm = failure(Stage::Sandbox, "opening device file for platform \"kvm\"");
        assert_eq!(cause(&kvm, false, None), Cause::Kvm);
        let limits = failure(Stage::Limits, "Missing memory.max");
        assert_eq!(cause(&limits, true, Some(true)), Cause::Limits);
        let group = failure(Stage::Cgroup, "Cannot create the sandbox cgroup");
        assert_eq!(cause(&group, true, Some(true)), Cause::Delegation);
    }

    #[test]
    fn without_a_supported_runsc_nothing_is_launched() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().to_str().unwrap()];
        let report = check_in(&dirs, None);
        assert_eq!(report["result"], "not_tested");
        assert_eq!(report["cause"], "runsc_missing");
        std::os::unix::fs::symlink("/bin/false", dir.path().join("runsc")).unwrap();
        let report = check_in(&dirs, None);
        assert_eq!(report["result"], "not_tested");
        assert_eq!(report["cause"], "runsc_unsupported");
    }

    #[test]
    fn a_runsc_that_hangs_is_timed_out_and_not_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        // Written by another process, so that no open write descriptor fails the exec.
        let written = Command::new("/bin/sh")
            .args([
                "-c",
                r#"printf '#!/bin/sh\nexec sleep 30\n' >"$1" && chmod 755 "$1""#,
                "sh",
            ])
            .arg(dir.path().join("runsc"))
            .status()
            .unwrap();
        assert!(written.success());
        let dirs = [dir.path().to_str().unwrap()];
        let begin = Instant::now();
        let (report, errors) = probe::report(|| check_in(&dirs, None));
        assert!(begin.elapsed() < Duration::from_secs(10));
        assert_eq!(report["result"], "not_tested");
        assert_eq!(report["cause"], "timed_out", "{report}");
        assert_eq!(errors[0]["reason"], "timed_out");
    }

    #[test]
    fn only_a_clean_run_is_ok() {
        let launch = |code: Option<i32>, outcome| Launch {
            status: code.map(|code| ExitStatus::from_raw(code << 8)),
            outcome,
            stderr: String::new(),
        };
        let ran = |status| {
            Some(Outcome {
                status,
                failure: None,
            })
        };
        assert_eq!(judge(launch(Some(0), ran(0)), true, None).0, "ok");
        for (launch, expected) in [
            (launch(None, ran(0)), "timed_out"),
            (launch(Some(128), ran(128)), "program_failed"),
            (launch(Some(1), None), "sandbox_failed"),
            (launch(Some(0), None), "sandbox_failed"),
            (
                launch(
                    Some(1),
                    Some(Outcome {
                        status: 1,
                        failure: Some(failure(Stage::Limits, "Missing pids.max")),
                    }),
                ),
                "limits_missing",
            ),
        ] {
            let (result, cause, _) = judge(launch, true, None);
            assert_eq!((result, cause.as_str()), ("failed", Some(expected)));
        }
    }
}
