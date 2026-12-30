// SPDX-License-Identifier: MPL-2.0
//! What the supervisor knows about a launch: whether the program was started, and if not, where
//! the launch ended. It is written to the runtime directory, which the program cannot reach.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{fs, os::unix::process::ExitStatusExt, path::Path, process::ExitStatus};

const OUTCOME: &str = "outcome";
/// bwrap reports an exit code only for a command that it executed.
pub const BWRAP_STATUS: &str = "bwrap-status";
/// Bound into the native sandbox for the confinement step alone. Landlock denies it to the program.
pub const CONFINE_REPORT: &str = "report";
/// runsc writes here only the errors that end it.
pub const RUNSC_LOG: &str = "runsc.log";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Limits,
    Cgroup,
    Setup,
    Sandbox,
    /// The runtime ended without a status of the program, after it had started.
    Runtime,
}

impl Stage {
    const ALL: [(Self, &str); 5] = [
        (Self::Limits, "limits"),
        (Self::Cgroup, "cgroup"),
        (Self::Setup, "setup"),
        (Self::Sandbox, "sandbox"),
        (Self::Runtime, "runtime"),
    ];
    fn name(self) -> &'static str {
        Self::ALL[self as usize].1
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub stage: Stage,
    pub detail: String,
}

/// No failure means that the program ran and the status is its own.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub status: i32,
    pub failure: Option<Failure>,
}

impl Outcome {
    pub fn write(&self, dir: &Path) -> Result<()> {
        let value = json!({"status":self.status,
            "stage":self.failure.as_ref().map(|f| f.stage.name()),
            "detail":self.failure.as_ref().map(|f| &f.detail)});
        fs::write(dir.join(OUTCOME), serde_json::to_vec(&value)?)
            .context("Cannot record the outcome of the sandbox")
    }

    pub fn read(dir: &Path) -> Option<Self> {
        let value: Value = serde_json::from_slice(&fs::read(dir.join(OUTCOME)).ok()?).ok()?;
        let status = i32::try_from(value["status"].as_i64()?).ok()?;
        let failure = match value["stage"].as_str() {
            None => None,
            Some(name) => Some(Failure {
                stage: Stage::ALL.iter().find(|(_, n)| *n == name)?.0,
                detail: value["detail"].as_str()?.to_owned(),
            }),
        };
        Some(Self { status, failure })
    }
}

/// runsc exits with 128 for its own errors and also passes a program's 128 through. Only its
/// error log tells the two apart.
pub fn runsc_failure(dir: &Path, status: ExitStatus) -> Option<Failure> {
    if let Some(signal) = status.signal() {
        return Some(Failure {
            stage: Stage::Runtime,
            detail: format!("runsc was ended by signal {signal}"),
        });
    }
    let Ok(log) = fs::read_to_string(dir.join(RUNSC_LOG)) else {
        return Some(Failure {
            stage: Stage::Sandbox,
            detail: "runsc did not run".into(),
        });
    };
    if status.code() != Some(128) {
        return None;
    }
    // The sentry and the launcher both append here, without a newline between their entries.
    let errors: Vec<String> = serde_json::Deserializer::from_str(&log)
        .into_iter::<Value>()
        .map_while(Result::ok)
        .filter(|entry| entry["level"] == "error")
        .filter_map(|entry| entry["msg"].as_str().map(str::to_owned))
        .collect();
    if errors.is_empty() {
        return None;
    }
    let detail = errors.join("; ");
    // runsc names the step that failed. Without one of these it failed while waiting.
    let starting = ["creating container", "starting container"]
        .iter()
        .any(|step| detail.contains(step));
    Some(Failure {
        stage: if starting {
            Stage::Sandbox
        } else {
            Stage::Runtime
        },
        detail,
    })
}

pub fn bwrap_failure(dir: &Path, status: ExitStatus) -> Option<Failure> {
    let failure = |stage, detail: String| Some(Failure { stage, detail });
    let reported = fs::read_to_string(dir.join(CONFINE_REPORT)).unwrap_or_default();
    if !reported.is_empty() {
        return failure(Stage::Sandbox, reported);
    }
    if let Some(signal) = status.signal() {
        return failure(
            Stage::Runtime,
            format!("bwrap was ended by signal {signal}"),
        );
    }
    let executed =
        fs::read_to_string(dir.join(BWRAP_STATUS)).is_ok_and(|text| text.contains("\"exit-code\""));
    if executed {
        return None;
    }
    failure(Stage::Sandbox, "bwrap could not set up the sandbox".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn the_status_128_of_a_program_is_not_a_runsc_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(runsc_failure(dir.path(), exited(128)).is_some());
        fs::write(dir.path().join(RUNSC_LOG), "").unwrap();
        for code in [0, 1, 128, 137] {
            assert_eq!(runsc_failure(dir.path(), exited(code)), None, "{code}");
        }
        assert!(runsc_failure(dir.path(), ExitStatus::from_raw(9)).is_some());
        for (message, stage) in [
            ("running container: starting container: no", Stage::Sandbox),
            ("running container: lost the sandbox", Stage::Runtime),
        ] {
            let entry = json!({"msg":message,"level":"error"}).to_string();
            fs::write(dir.path().join(RUNSC_LOG), entry).unwrap();
            let failure = runsc_failure(dir.path(), exited(128)).unwrap();
            assert_eq!((failure.stage, failure.detail.as_str()), (stage, message));
        }
        assert_eq!(runsc_failure(dir.path(), exited(1)), None);
        let joined = concat!(
            r#"{"msg":"creating platform: unable to attach","level":"error"}"#,
            r#"{"msg":"running container: starting container: reset","level":"error"}"#
        );
        fs::write(dir.path().join(RUNSC_LOG), joined).unwrap();
        let failure = runsc_failure(dir.path(), exited(128)).unwrap();
        assert_eq!(failure.stage, Stage::Sandbox);
        assert!(
            failure
                .detail
                .starts_with("creating platform: unable to attach; ")
        );
    }

    #[test]
    fn bwrap_must_report_the_exit_of_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let status = dir.path().join(BWRAP_STATUS);
        fs::write(&status, "{ \"child-pid\": 2 }\n").unwrap();
        assert!(bwrap_failure(dir.path(), exited(1)).is_some());
        fs::write(&status, "{ \"child-pid\": 2 }\n{ \"exit-code\": 1 }\n").unwrap();
        assert_eq!(bwrap_failure(dir.path(), exited(1)), None);
        fs::write(dir.path().join(CONFINE_REPORT), "no Landlock").unwrap();
        assert_eq!(
            bwrap_failure(dir.path(), exited(1)).unwrap().detail,
            "no Landlock"
        );
    }

    #[test]
    fn outcomes_are_read_back() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Outcome::read(dir.path()), None);
        for (stage, _) in Stage::ALL {
            let failure = Some(Failure {
                stage,
                detail: "why".into(),
            });
            for failure in [failure, None] {
                let outcome = Outcome { status: 7, failure };
                outcome.write(dir.path()).unwrap();
                assert_eq!(Outcome::read(dir.path()), Some(outcome));
            }
        }
    }
}
