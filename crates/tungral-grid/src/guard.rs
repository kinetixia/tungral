// SPDX-License-Identifier: MPL-2.0
//! A second process that cleans up if Grid is killed. It is started before anything is asked for
//! and never receives a secret, only which state the terminal is in and the PID of GPG.
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{self, Pid, PidfdFlags, Signal},
    termios::{self, LocalModes, OptionalActions, Termios},
};
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
    flag,
};
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    os::fd::OwnedFd,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use tungral_amnesia::panic::{bounded, flush_agent};

const LIMIT: Duration = Duration::from_secs(3);

pub(crate) struct Guard {
    child: Child,
    pipe: File,
}

impl Guard {
    /// `tty` is the terminal before Grid changes it. Returns once the guard has read its settings.
    pub(crate) fn start(tty: &File) -> Result<Self> {
        // A unit of its own is not ended with the session or scope that Grid runs in.
        let mut child = match std::env::current_exe()
            .map_err(Into::into)
            .and_then(|exe| spawn(service(&exe), tty))
        {
            Ok(child) => child,
            Err(_) => {
                let mut direct = Command::new("/proc/self/exe");
                direct.args(["grid", "guard"]);
                let child = spawn(direct, tty)?;
                // A terminal that cannot take the notice fails at the first prompt.
                let _ = writeln!(
                    io::stderr(),
                    "No user service manager. A kill of this session also ends the Grid guard."
                );
                child
            }
        };
        let pipe = child.stdin.take().context("Missing guard pipe")?;
        Ok(Self {
            child,
            pipe: File::from(OwnedFd::from(pipe)),
        })
    }

    pub(crate) fn tell(&self, message: &str) -> Result<()> {
        (&self.pipe)
            .write_all(format!("{message}\n").as_bytes())
            .context("The Grid guard is gone")
    }

    /// Grid has cleaned up itself.
    pub(crate) fn done(mut self) -> Result<()> {
        self.tell("done")?;
        drop(self.pipe);
        ensure!(self.child.wait()?.success(), "The Grid guard failed");
        Ok(())
    }
}

// systemd runs this when the unit ends, also when the guard itself was killed. A guard that ends
// with success has cleaned up or was told that Grid did.
const AFTER: &str = concat!(
    "ExecStopPost=:/bin/sh -c '[ \"$SERVICE_RESULT\" = success ] || { ",
    "/usr/bin/gpg-connect-agent --no-autostart reloadagent /bye; ",
    "/usr/bin/gpg-connect-agent --no-autostart killagent /bye; }'"
);

// A service that gets these descriptors. Unlike a scope it lets systemd act after the process.
fn service(exe: &Path) -> Command {
    let mut command = Command::new("/usr/bin/systemd-run");
    command
        .args(["--user", "--pipe", "--wait", "--collect", "--quiet"])
        .args(["--same-dir", "--property", AFTER]);
    // The unit starts with the environment of the manager, not with the one of Grid.
    for name in ["HOME", "GNUPGHOME"] {
        if std::env::var_os(name).is_some() {
            command.arg(format!("--setenv={name}"));
        }
    }
    command.arg("--").arg(exe).args(["grid", "guard"]);
    // The manager is found there even when Grid uses a runtime directory of its own.
    let standard = format!("/run/user/{}", process::getuid().as_raw());
    if Path::new(&standard).join("systemd").is_dir() {
        command.env("XDG_RUNTIME_DIR", standard);
    }
    command
}

// Returns once the guard has answered. An error message in place of the answer is a failure.
fn spawn(mut command: Command, tty: &File) -> Result<Child> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(tty.try_clone()?)
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot start the Grid guard")?;
    let mut ready = [1];
    let answered = child
        .stderr
        .take()
        .context("Missing guard pipe")?
        .read_exact(&mut ready);
    if answered.is_err() || ready != [0] {
        let _ = child.kill();
        let _ = child.wait();
        bail!("The Grid guard did not start");
    }
    Ok(child)
}

#[derive(Default)]
struct State {
    screen: bool,
    gpg: Option<OwnedFd>,
    done: bool,
}

fn follow(messages: impl BufRead) -> State {
    let mut state = State::default();
    for line in messages.lines().map_while(io::Result::ok) {
        match line.as_str() {
            "screen" => state.screen = true,
            "normal" => state.screen = false,
            "done" => state.done = true,
            other => {
                // Opened at once, while Grid still holds the child and the PID cannot be reused.
                state.gpg = other
                    .strip_prefix("gpg ")
                    .and_then(|pid| Pid::from_raw(pid.parse().ok()?))
                    .and_then(|pid| process::pidfd_open(pid, PidfdFlags::empty()).ok());
            }
        }
    }
    state
}

// GPG can outlive Grid and unlock a key with a passphrase it already has.
fn stop(gpg: &OwnedFd) -> Result<()> {
    let _ = process::pidfd_send_signal(gpg, Signal::KILL);
    let mut fds = [PollFd::new(gpg, PollFlags::IN)];
    ensure!(
        poll(&mut fds, Some(&Timespec::try_from(LIMIT)?))? > 0,
        "GPG did not exit"
    );
    Ok(())
}

// An agent that is still working on a request would cache after a reload. Ending it does not.
fn forget() -> Result<()> {
    let deadline = Instant::now() + LIMIT;
    let flushed = flush_agent(deadline)?;
    if flushed == tungral_amnesia::panic::Agent::Flushed {
        let mut kill = Command::new("/usr/bin/gpg-connect-agent");
        kill.args(["--no-autostart", "killagent", "/bye"]);
        ensure!(
            bounded(kill, deadline)?.status.success(),
            "gpg-agent did not stop"
        );
    }
    Ok(())
}

/// The body of `grid guard`. Standard input is the pipe from Grid, standard output the terminal.
pub fn run() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    // The end of the pipe is the only thing that ends the guard early or late: a manager that
    // stops units on logout or shutdown sends these first.
    let ignored = Arc::new(AtomicBool::new(false));
    for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
        flag::register(signal, Arc::clone(&ignored))?;
    }
    // Without a controlling terminal no terminal signal arrives and the settings can be restored.
    // A service process already leads a session of its own.
    if process::getsid(None)? != process::getpid() {
        process::setsid().context("Cannot leave the terminal session")?;
    }
    let tty = io::stdout();
    let original = termios::tcgetattr(&tty)?;
    io::stderr().write_all(&[0])?;
    let state = follow(io::stdin().lock());
    if state.done {
        return Ok(());
    }
    let stopped = state.gpg.as_ref().map_or(Ok(()), stop);
    // The agent comes first: the terminal can be gone together with its session.
    let forgotten = forget();
    let restored = if state.screen {
        restore(&tty, &original)
    } else {
        Ok(())
    };
    stopped.and(forgotten).and(restored)
}

fn restore(tty: &io::Stdout, original: &Termios) -> Result<()> {
    if !termios::tcgetattr(tty)?
        .local_modes
        .contains(LocalModes::ICANON | LocalModes::ECHO)
    {
        termios::tcsetattr(tty, OptionalActions::Now, original)?;
    }
    let mut out = tty.lock();
    out.write_all(b"\x1b[2J\x1b[H\x1b[?1049l")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_state_counts_and_only_done_ends_quietly() {
        let state = follow(&b"screen\nnormal\n"[..]);
        assert!(!state.screen && !state.done && state.gpg.is_none());
        assert!(follow(&b"screen\n"[..]).screen);
        assert!(follow(&b"screen\nnormal\ndone\n"[..]).done);
        let own = format!("gpg {}\n", std::process::id());
        assert!(follow(own.as_bytes()).gpg.is_some());
    }
}
