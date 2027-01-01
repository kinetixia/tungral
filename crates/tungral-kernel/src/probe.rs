// SPDX-License-Identifier: MPL-2.0
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    ffi::OsString,
    io::{self, Read},
    os::{fd::AsFd, unix::process::CommandExt},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

pub const HELPER: Duration = Duration::from_secs(3);
pub const REPORT: Duration = Duration::from_secs(6);
const LATE: Duration = Duration::from_millis(500);
const OUTPUT: usize = 4 << 20;

struct Collection {
    deadline: Instant,
    failed: Vec<Value>,
    stalled: Vec<OsString>,
}

thread_local! {
    static CURRENT: RefCell<Option<Collection>> = const { RefCell::new(None) };
}

fn swap(next: Option<Collection>) -> Option<Collection> {
    CURRENT.with(|current| current.replace(next))
}

fn deadline() -> Option<Instant> {
    CURRENT.with(|current| current.borrow().as_ref().map(|c| c.deadline))
}

fn nested<T>(deadline: Option<Instant>, collect: impl FnOnce() -> T) -> (T, Vec<Value>) {
    let mut outer = swap(None);
    swap(Some(Collection {
        deadline: deadline.unwrap_or_else(|| Instant::now() + REPORT),
        failed: Vec::new(),
        stalled: outer.as_ref().map_or_else(Vec::new, |c| c.stalled.clone()),
    }));
    let result = collect();
    let inner = swap(None);
    let (failed, stalled) = inner.map(|c| (c.failed, c.stalled)).unwrap_or_default();
    if let Some(c) = outer.as_mut() {
        c.stalled = stalled;
    }
    swap(outer);
    (result, failed)
}

pub fn report<T>(collect: impl FnOnce() -> T) -> (T, Vec<Value>) {
    nested(deadline(), collect)
}

pub fn apart<T>(check: impl FnOnce() -> T) -> T {
    let begin = Instant::now();
    let (result, failed) = nested(None, check);
    CURRENT.with(|current| {
        if let Some(c) = current.borrow_mut().as_mut() {
            c.deadline += begin.elapsed();
            for entry in failed {
                if !c.failed.contains(&entry) {
                    c.failed.push(entry);
                }
            }
        }
    });
    result
}

pub fn failed(check: &str, reason: &str) {
    CURRENT.with(|current| {
        if let Some(c) = current.borrow_mut().as_mut() {
            let entry = json!({"check":check,"reason":reason});
            if !c.failed.contains(&entry) {
                c.failed.push(entry);
            }
        }
    });
}

fn name(command: &Command) -> String {
    let program = std::path::Path::new(command.get_program())
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let word = command
        .get_args()
        .filter_map(|arg| arg.to_str())
        .find(|arg| !arg.starts_with('-') && !arg.contains(['/', ' ']));
    word.map_or_else(|| program.to_string(), |w| format!("{program} {w}"))
}

pub fn output(command: &mut Command) -> io::Result<Output> {
    match deadline() {
        Some(_) => bounded(command, HELPER),
        None => command.output(),
    }
}

pub fn bounded(command: &mut Command, limit: Duration) -> io::Result<Output> {
    let limit = match deadline() {
        Some(at) => limit.min(at.saturating_duration_since(Instant::now()).max(LATE)),
        None => limit,
    };
    let at = Instant::now() + limit;
    let check = name(command);
    let program = command.get_program().to_owned();
    let stalled = CURRENT.with(|current| {
        let current = current.borrow();
        current
            .as_ref()
            .is_some_and(|c| c.stalled.contains(&program))
    });
    if stalled {
        failed(&check, "timed_out");
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let written = drain(&mut child, at);
    if let Some(group) = Pid::from_raw(child.id().cast_signed()) {
        let _ = kill_process_group(group, Signal::KILL);
    }
    let status = child.wait();
    let result = written.and_then(|(stdout, stderr)| {
        Ok(Output {
            status: status?,
            stdout,
            stderr,
        })
    });
    if let Err(e) = &result {
        match e.kind() {
            io::ErrorKind::TimedOut => {
                failed(&check, "timed_out");
                CURRENT.with(|current| {
                    if let Some(c) = current.borrow_mut().as_mut() {
                        c.stalled.push(program);
                    }
                });
            }
            io::ErrorKind::FileTooLarge => failed(&check, "too much output"),
            _ => failed(&check, "its output cannot be read"),
        }
    }
    result
}

fn take(pipe: &mut Option<impl Read + AsFd>, into: &mut Vec<u8>) -> io::Result<bool> {
    let Some(source) = pipe else { return Ok(true) };
    let mut block = [0; 8192];
    loop {
        match source.read(&mut block) {
            Ok(0) => {
                *pipe = None;
                return Ok(true);
            }
            Ok(n) if into.len() + n > OUTPUT => return Err(io::ErrorKind::FileTooLarge.into()),
            Ok(n) => into.extend_from_slice(&block[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn ended(child: &Child) -> io::Result<bool> {
    let pid = Pid::from_raw(child.id().cast_signed()).ok_or(io::ErrorKind::InvalidInput)?;
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    Ok(waitid(WaitId::Pid(pid), options)?.is_some())
}

fn drain(child: &mut Child, at: Instant) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (mut out, mut err) = (child.stdout.take(), child.stderr.take());
    if let Some(pipe) = &out {
        rustix::io::ioctl_fionbio(pipe, true)?;
    }
    if let Some(pipe) = &err {
        rustix::io::ioctl_fionbio(pipe, true)?;
    }
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut pause = Duration::from_millis(1);
    loop {
        let ended = ended(child)?;
        let closed = take(&mut out, &mut stdout)? & take(&mut err, &mut stderr)?;
        if ended {
            return Ok((stdout, stderr));
        }
        if Instant::now() >= at {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(if closed {
            Duration::from_millis(1)
        } else {
            pause
        });
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn timed(script: &str, limit: Duration) -> (io::Result<Output>, Duration) {
        let begin = Instant::now();
        let result = bounded(&mut shell(script), limit);
        (result, begin.elapsed())
    }

    #[test]
    fn a_helper_cannot_outlast_its_limit() {
        let limit = Duration::from_millis(500);
        for script in [
            "exec sleep 30",
            "trap '' TERM INT HUP; sleep 30; sleep 30",
            "sleep 30 & sleep 30",
        ] {
            let (result, took) = timed(script, limit);
            assert_eq!(
                result.unwrap_err().kind(),
                io::ErrorKind::TimedOut,
                "{script}"
            );
            assert!(took < Duration::from_secs(5), "{script}: {took:?}");
        }
        let (result, took) = timed(
            "while :; do echo yyyyyyyyyyyyyyyy; done",
            Duration::from_secs(20),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert!(took < Duration::from_secs(20), "{took:?}");
    }

    #[test]
    fn a_child_that_keeps_the_pipe_does_not_hold_the_output() {
        let (result, took) = timed("echo done; sleep 30 &", Duration::from_secs(20));
        let result = result.unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout, b"done\n");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn the_helpers_of_a_report_share_one_limit() {
        let begin = Instant::now();
        let stall = || {
            let mut command = Command::new("/bin/sleep");
            command.arg("30");
            command
        };
        let (_, errors) = report(|| {
            assert!(output(&mut stall()).is_err());
            let again = Instant::now();
            assert!(output(&mut stall()).is_err());
            report(|| assert!(output(&mut stall()).is_err()));
            apart(|| assert!(bounded(&mut stall(), HELPER).is_err()));
            assert!(again.elapsed() < Duration::from_millis(400));
            assert!(output(&mut shell("exec sleep 30")).is_err());
            assert!(
                output(&mut Command::new("/bin/true"))
                    .unwrap()
                    .status
                    .success()
            );
            let (_, inner) = report(|| failed("inner", "kept apart"));
            assert_eq!(inner.len(), 1);
        });
        assert!(begin.elapsed() < REPORT + Duration::from_secs(2));
        let reason = |check| json!({"check":check,"reason":"timed_out"});
        assert_eq!(errors, [reason("sleep 30"), reason("sh")]);
    }
}
