// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use signal_hook::{
    consts::signal::{SIGHUP, SIGTERM},
    flag,
};
use std::{
    io::{self, Write},
    os::unix::process::ExitStatusExt,
    process::{Command, Output},
    sync::{Arc, atomic::AtomicBool, mpsc},
    thread,
    time::{Duration, Instant},
};
use tungral_amnesia::panic::{Mode, bounded, report};

const SCRUB: &str = "tungral-memory-wipe.service";
const QUOTE: Duration = Duration::from_secs(5);
const MANAGER: Duration = Duration::from_secs(10);
const OUTPUT: Duration = Duration::from_secs(2);

/// How the machine goes down. Without power the memory loses its contents, while a reboot can
/// leave it powered, so only an explicit request reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    PowerOff,
    Reboot,
}

impl Shutdown {
    pub fn new(reboot: bool) -> Self {
        if reboot { Self::Reboot } else { Self::PowerOff }
    }

    fn action(self) -> &'static str {
        match self {
            Self::PowerOff => "poweroff",
            Self::Reboot => "reboot",
        }
    }

    /// systemd(1): SIGRTMIN+4 starts poweroff.target, SIGRTMIN+5 reboot.target.
    fn signal(self) -> u8 {
        match self {
            Self::PowerOff => 4,
            Self::Reboot => 5,
        }
    }
}

/// Lock, wipe and quote as far as each succeeds in time, arm the scrub and shut down.
/// The target is started through the system manager, which does not consult logind
/// inhibitor locks. Nothing here can confirm that the scrub completes.
pub fn full_wipe(shutdown: Shutdown) -> Result<()> {
    let action = shutdown.action();
    let mut result = report(Mode::Wipe);
    result["mode"] = json!("full-wipe");
    result["action"] = json!(action);
    result["tpm_quote"] = match tungral_kernel::tpm_device() {
        Some(device) => quote_within(QUOTE, move || tungral_attest::tpm::quote(&device)),
        None => json!({"state":"unavailable"}),
    };
    let armed = arm(&mut systemctl);
    result["scrub_armed"] = json!(armed.is_ok());
    result["scrub_error"] = json!(armed.as_ref().err().map(|e| format!("{e:#}")));
    // Log the results before asking PID 1 to shut down. No persistent local copy.
    emit(json!({"before_shutdown":result}));
    let target = format!("{action}.target");
    // The shutdown soon stops the caller's unit or session. Stay to confirm the job.
    for signal in [SIGHUP, SIGTERM] {
        let _ = flag::register(signal, Arc::new(AtomicBool::new(false)));
    }
    let (requested, queued) = start(&target, &mut systemctl);
    let outcome = confirm(&target, &requested, &queued);
    let signalled = outcome.is_err().then(|| signal(shutdown));
    emit(json!({
        "action":action, "scrub_armed":armed.is_ok(), "shutdown_requested":requested.is_ok(),
        "shutdown_queued":queued.ok(), "shutdown_error":outcome.as_ref().err(),
        "shutdown_signalled":signalled.as_ref().map(Result::is_ok),
        "shutdown_signal_error":signalled.and_then(Result::err).map(|e| format!("{e:#}"))
    }));
    outcome
        .map_err(anyhow::Error::msg)
        .context("Shutdown not confirmed. The machine may stay up")
}

// A request that the manager accepted stands when its own stop jobs end the query that would show
// the queued job. The report then leaves that job unknown.
fn confirm(target: &str, requested: &Result<()>, queued: &Result<bool>) -> Result<(), String> {
    let stopped = |e: &anyhow::Error| {
        e.downcast_ref::<Unanswered>()
            .is_some_and(|by| [SIGHUP, SIGTERM].contains(&by.0))
    };
    match (requested, queued) {
        (Ok(()), Err(e)) if stopped(e) => Ok(()),
        (Err(e), _) | (_, Err(e)) => Err(format!("{e:#}")),
        (Ok(()), Ok(false)) => Err(format!("No start job for {target} is queued")),
        (Ok(()), Ok(true)) => Ok(()),
    }
}

/// PID 1 starts the target on this signal without systemctl or D-Bus. Nothing reports whether a
/// job followed, so the signal does not turn an unconfirmed shutdown into a confirmed one.
fn signal(shutdown: Shutdown) -> Result<()> {
    let mut command = Command::new("/usr/bin/bash");
    command.args(["-c", &format!("kill -s RTMIN+{} 1", shutdown.signal())]);
    let output = bounded(command, Instant::now() + MANAGER).context("Cannot signal PID 1")?;
    signal_sent(&output)
}

fn signal_sent(output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "Cannot signal PID 1 ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

// systemctl was killed before it could answer, so the answer is unknown rather than no.
#[derive(Debug)]
struct Unanswered(i32);
impl std::fmt::Display for Unanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ended by signal {}", self.0)
    }
}
impl std::error::Error for Unanswered {}

fn systemctl(args: &[&str]) -> Result<String> {
    let mut command = Command::new("/usr/bin/systemctl");
    command.args(["--no-ask-password", "--no-pager"]).args(args);
    answer(command, &format!("systemctl {}", args.join(" ")))
}

fn answer(command: Command, call: &str) -> Result<String> {
    let output = bounded(command, Instant::now() + MANAGER).with_context(|| call.to_owned())?;
    if let Some(signal) = output.status.signal() {
        return Err(Unanswered(signal)).with_context(|| call.to_owned());
    }
    ensure!(
        output.status.success(),
        "{call} ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

// The unit can be active even if a new start request fails.
fn arm(run: &mut impl FnMut(&[&str]) -> Result<String>) -> Result<()> {
    let started = run(&["start", SCRUB]);
    match run(&["is-active", "--quiet", SCRUB]) {
        Ok(_) => Ok(()),
        Err(inactive) => {
            Err(started.err().unwrap_or(inactive)).context("Shutdown scrub not confirmed as armed")
        }
    }
}

/// Returns the outcome of the request and whether the manager lists the job.
/// The shutdown itself can end either query together with the caller's other processes.
fn start(
    target: &str,
    run: &mut impl FnMut(&[&str]) -> Result<String>,
) -> (Result<()>, Result<bool>) {
    let requested = run(&[
        "--no-block",
        "--job-mode=replace-irreversibly",
        "start",
        target,
    ])
    .map(drop);
    let list = ["list-jobs", "--no-legend", target];
    let queued = run(&list).or_else(|_| run(&list)).map(|jobs| {
        jobs.lines().any(|job| {
            let mut columns = job.split_whitespace().skip(1);
            columns.next() == Some(target) && columns.next() == Some("start")
        })
    });
    // A listed job shows that an unanswered request arrived.
    let requested = match requested {
        Err(e) if e.downcast_ref::<Unanswered>().is_some() && matches!(queued, Ok(true)) => Ok(()),
        requested => requested,
    };
    (requested, queued)
}

// A hung device can leave its client unkillable, so the wait is bounded, not the process.
fn quote_within(limit: Duration, quote: impl FnOnce() -> Result<Value> + Send + 'static) -> Value {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || send.send(quote()));
    match receive.recv_timeout(limit) {
        Ok(Ok(quote)) => quote,
        Ok(Err(e)) => json!({"state":"failed","error":format!("{e:#}")}),
        Err(_) => json!({"state":"failed","error":"No TPM quote within the time limit"}),
    }
}

// A stalled or closed output must not hold back the shutdown.
fn emit(line: Value) {
    let (done, written) = mpsc::channel();
    thread::spawn(move || {
        let mut output = io::stdout().lock();
        let _ = writeln!(output, "{line}").and_then(|()| output.flush());
        let _ = done.send(());
    });
    let _ = written.recv_timeout(OUTPUT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;

    // Answers like systemctl. Calls that start with a refused prefix fail.
    fn manager(
        refused: &'static [&str],
        jobs: &'static str,
        calls: &mut Vec<String>,
    ) -> impl FnMut(&[&str]) -> Result<String> {
        move |args| {
            let call = args.join(" ");
            calls.push(call.clone());
            if refused.iter().any(|prefix| call.starts_with(prefix)) {
                bail!("refused: {call}");
            }
            Ok(if args[0] == "list-jobs" { jobs } else { "" }.into())
        }
    }

    #[test]
    fn an_unarmed_scrub_does_not_stop_the_shutdown() {
        let mut calls = Vec::new();
        let jobs = "212 reboot.target start waiting\n";
        let mut run = manager(&["start tungral", "is-active"], jobs, &mut calls);
        assert!(arm(&mut run).is_err());
        let (requested, queued) = start("reboot.target", &mut run);
        assert!(requested.is_ok() && queued.unwrap());
    }

    #[test]
    fn an_active_scrub_is_armed() {
        let mut calls = Vec::new();
        assert!(arm(&mut manager(&["start tungral"], "", &mut calls)).is_ok());
    }

    #[test]
    fn the_target_is_started_through_the_manager() {
        let mut calls = Vec::new();
        let jobs = "7 poweroff.target start running\n";
        let (requested, queued) = start("poweroff.target", &mut manager(&[], jobs, &mut calls));
        assert!(requested.is_ok() && queued.unwrap());
        assert_eq!(
            calls,
            [
                "--no-block --job-mode=replace-irreversibly start poweroff.target",
                "list-jobs --no-legend poweroff.target"
            ]
        );
    }

    #[test]
    fn a_refused_or_missing_job_is_not_a_queued_shutdown() {
        let mut calls = Vec::new();
        let (requested, queued) = start(
            "reboot.target",
            &mut manager(&["--no-block"], "", &mut calls),
        );
        assert!(requested.is_err() && !queued.unwrap());
        let other = "7 poweroff.target start waiting\n8 reboot.target stop waiting\n";
        let (requested, queued) = start("reboot.target", &mut manager(&[], other, &mut calls));
        assert!(requested.is_ok() && !queued.unwrap());
        let (_, queued) = start(
            "reboot.target",
            &mut manager(&["list-jobs"], "", &mut calls),
        );
        assert!(
            queued.is_err(),
            "an unreadable job list is not a queued job"
        );
    }

    #[test]
    fn a_request_cut_off_by_its_own_shutdown_counts_only_with_a_job() {
        for (jobs, accepted) in [("7 reboot.target start waiting\n", true), ("", false)] {
            let (requested, _) = start("reboot.target", &mut |args: &[&str]| {
                if args[0] == "list-jobs" {
                    return Ok(jobs.to_owned());
                }
                Err(anyhow::Error::new(Unanswered(15)).context("systemctl"))
            });
            assert_eq!(requested.is_ok(), accepted, "{jobs:?}");
        }
    }

    // A stand-in for systemctl that the manager's stop ends before it answers.
    fn stopped(number: i32) -> anyhow::Error {
        let mut helper = Command::new("/bin/sh");
        helper.args(["-c", &format!("kill -{number} $$")]);
        answer(helper, "systemctl list-jobs").unwrap_err()
    }

    #[test]
    fn the_shutdown_ending_the_confirmation_does_not_undo_an_accepted_request() {
        for number in [SIGTERM, SIGHUP] {
            let outcome = confirm("reboot.target", &Ok(()), &Err(stopped(number)));
            assert_eq!(outcome, Ok(()), "signal {number}");
        }
        // Not accepted, another signal, an unreadable list and an absent job stay failures.
        for (requested, queued) in [
            (Err(stopped(SIGTERM)), Err(stopped(SIGTERM))),
            (Err(anyhow::anyhow!("refused")), Err(stopped(SIGTERM))),
            (Ok(()), Err(stopped(9))),
            (Ok(()), Err(anyhow::anyhow!("Failed to list jobs"))),
            (Ok(()), Ok(false)),
        ] {
            assert!(confirm("reboot.target", &requested, &queued).is_err());
        }
    }

    #[test]
    fn a_failed_signal_to_pid_1_has_a_reason() {
        for (script, reason) in [
            ("kill -TERM $$", "signal: 15"),
            ("exit 1", "exit status: 1"),
        ] {
            let output = Command::new("/bin/sh")
                .args(["-c", script])
                .output()
                .unwrap();
            let message = signal_sent(&output).unwrap_err().to_string();
            assert!(message.contains(reason), "{message:?}");
        }
    }

    #[test]
    fn a_hung_quote_is_abandoned() {
        let start = Instant::now();
        let result = quote_within(Duration::from_millis(50), || {
            thread::sleep(Duration::from_secs(30));
            Ok(json!({"quote":[]}))
        });
        assert_eq!(result["state"], "failed");
        assert!(start.elapsed() < Duration::from_secs(5));
        let failed = quote_within(QUOTE, || bail!("no key"));
        assert_eq!(failed["error"], "no key");
        assert_eq!(quote_within(QUOTE, || Ok(json!(1))), json!(1));
    }
}
