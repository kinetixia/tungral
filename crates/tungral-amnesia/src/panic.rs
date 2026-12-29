// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, anyhow, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt::socket_peercred},
    process::geteuid,
};
use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const ACK: u8 = 1;
const TIMEOUT: Duration = Duration::from_secs(5);
// LockedHint changes only if a locker handles the request.
const CONFIRM: Duration = Duration::from_secs(2);

/// Run a short-lived client and kill it at the deadline.
pub fn bounded(mut command: Command, deadline: Instant) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(child.wait_with_output()?)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Agent {
    Flushed,
    NotRunning,
}

/// Make this user's local gpg-agent forget every cached passphrase, SSH keys included.
/// An agent is never started for this.
pub fn flush_agent(deadline: Instant) -> Result<Agent> {
    if !agent_running(Path::new("/proc")) {
        return Ok(Agent::NotRunning);
    }
    let mut connect = Command::new("/usr/bin/gpg-connect-agent");
    connect
        .args(["--no-autostart", "reloadagent", "/bye"])
        .env("LC_ALL", "C");
    reload(connect, deadline)
}

// gpgconf and gpg-connect-agent can exit zero after a refusal, so the reply decides.
fn reload(connect: Command, deadline: Instant) -> Result<Agent> {
    let output = bounded(connect, deadline).context("gpg-agent reload")?;
    let reply = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        if reply.lines().any(|line| line == "OK") {
            return Ok(Agent::Flushed);
        }
        if reply.is_empty() && errors.contains("no gpg-agent running") {
            return Ok(Agent::NotRunning);
        }
    }
    bail!(
        "gpg-agent did not confirm the reload ({}): {}",
        output.status,
        format!("{reply}{errors}").trim()
    )
}

// The service manager can hold the agent socket, and connecting to it would start an agent.
// Whatever cannot be read counts as running.
fn agent_running(proc: &Path) -> bool {
    if fs::read_to_string(proc.join("self/status")).is_err() {
        return true;
    }
    let Ok(entries) = fs::read_dir(proc) else {
        return true;
    };
    let uid = geteuid().as_raw().to_string();
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
            return false;
        }
        match fs::read_to_string(entry.path().join("status")) {
            Ok(status) => {
                status.lines().any(|line| line == "Name:\tgpg-agent")
                    && status.lines().any(|line| {
                        line.strip_prefix("Uid:").is_some_and(|ids| {
                            ids.split_ascii_whitespace().nth(1) == Some(uid.as_str())
                        })
                    })
            }
            Err(e) => e.kind() == ErrorKind::PermissionDenied,
        }
    })
}

fn private(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o777 == 0o700,
        "Unsafe runtime directory: {}",
        path.display()
    );
    Ok(())
}

pub fn runtime() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", geteuid().as_raw())));
    ensure!(base.is_absolute(), "XDG_RUNTIME_DIR must be absolute");
    private(&base).context("A private user runtime directory is required")?;
    let dir = base.join("tungral");
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
        _ => (),
    }
    private(&dir)?;
    Ok(dir)
}

/// A private Grid cancellation socket for one process.
/// A same-user connection requests cancellation. No passphrase crosses the socket.
pub struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
}

fn check_poll(events: PollFlags, source: &str) -> Result<()> {
    ensure!(
        !events.contains(PollFlags::NVAL),
        "{source}: invalid descriptor (POLLNVAL)"
    );
    ensure!(
        !events.contains(PollFlags::ERR),
        "{source}: I/O error (POLLERR)"
    );
    ensure!(
        !events.contains(PollFlags::HUP),
        "{source}: disconnected (POLLHUP)"
    );
    Ok(())
}

impl Endpoint {
    pub fn register() -> Result<Self> {
        Self::bind(&runtime()?)
    }
    fn bind(dir: &Path) -> Result<Self> {
        let path = dir.join(format!("grid-{}.sock", std::process::id()));
        // This PID now belongs to us. Only remove an orphaned socket in the private directory.
        if fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == geteuid().as_raw())
        {
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, path })
    }

    fn try_accept(&self) -> io::Result<Option<UnixStream>> {
        match self.listener.accept() {
            Ok((peer, _)) => Ok(Some(peer)),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Handle cancellation before returning to the prompt. Acknowledge only after wiping.
    /// A readable `interrupt` also wipes and fails. Returns false if `timeout` passes first.
    pub fn wait_input(
        &self,
        tty: &fs::File,
        interrupt: &UnixStream,
        timeout: Option<Duration>,
        wipe: impl FnOnce(),
    ) -> Result<bool> {
        let mut fds = [
            PollFd::new(&self.listener, PollFlags::IN),
            PollFd::new(tty, PollFlags::IN),
            PollFd::new(interrupt, PollFlags::IN),
        ];
        let timeout = timeout.map(Timespec::try_from).transpose()?;
        loop {
            match poll(&mut fds, timeout.as_ref()) {
                Err(Errno::INTR) => continue,
                Ok(0) => return Ok(false),
                result => {
                    result?;
                }
            }
            if !fds[2].revents().is_empty() {
                wipe();
                bail!("Grid entry interrupted by a signal");
            }
            check_poll(fds[0].revents(), "Grid listener")?;
            if fds[0].revents().contains(PollFlags::IN) {
                let Some(mut peer) = self.try_accept()? else {
                    continue;
                };
                // An unauthorized connection must not cancel an active prompt.
                if !socket_peercred(&peer).is_ok_and(|cred| cred.uid == geteuid()) {
                    continue;
                }
                wipe();
                // A request without confirmation may have disconnected already.
                let _ = peer.write_all(&[ACK]);
                bail!("Grid entry cancelled and cleared");
            }
            check_poll(fds[1].revents(), "Terminal")?;
            if fds[1].revents().contains(PollFlags::IN) {
                return Ok(true);
            }
        }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let result = net::connect(&fd, &SocketAddrUnix::new(path)?);
    connecting(fd.into(), result)
}

fn connecting(stream: UnixStream, result: rustix::io::Result<()>) -> io::Result<UnixStream> {
    match result {
        Ok(()) | Err(Errno::INPROGRESS) => Ok(stream),
        Err(error) => Err(error.into()),
    }
}

// Never wait on a single peer while other Grid prompts need cancellation.
fn connected(peer: &UnixStream, pid: u32) -> io::Result<bool> {
    let mut fds = [PollFd::new(peer, PollFlags::OUT)];
    if poll(&mut fds, Some(&Timespec::default()))? == 0 {
        return Ok(false);
    }
    // Read SO_ERROR before accepting credentials or a queued acknowledgment.
    if let Some(error) = peer.take_error()? {
        return Err(error);
    }
    let cred = socket_peercred(peer)?;
    if cred.uid != geteuid() || cred.pid.as_raw_pid() as u32 != pid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Grid peer mismatch",
        ));
    }
    Ok(true)
}

#[derive(Default, Debug)]
struct Report {
    requested: Vec<u32>,
    acknowledged: Vec<u32>,
    failed: Vec<u32>,
    stale: Vec<u32>,
}

struct Pending {
    pid: u32,
    path: PathBuf,
    socket: Option<UnixStream>,
    dispatched: bool,
}

impl Pending {
    fn advance(&mut self, confirm: bool, report: &mut Report) -> io::Result<bool> {
        let peer = match self.socket {
            Some(ref mut stream) => stream,
            None => self.socket.insert(connect(&self.path)?),
        };
        if !self.dispatched {
            if !connected(peer, self.pid)? {
                return Ok(false);
            }
            report.requested.push(self.pid);
            self.dispatched = true;
            if !confirm {
                return Ok(true);
            }
        }
        let mut byte = [0];
        peer.read_exact(&mut byte)?;
        if byte[0] != ACK {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "Invalid Grid acknowledgment",
            ));
        }
        report.acknowledged.push(self.pid);
        Ok(true)
    }

    fn stale(&self, error: &io::Error) -> bool {
        // Fail closed on restricted or missing procfs and after dispatch.
        !self.dispatched
            && matches!(
                error.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound
            )
            && Path::new("/proc/self").is_dir()
            && matches!(
                Path::new("/proc").join(self.pid.to_string()).try_exists(),
                Ok(false)
            )
    }
}

fn request(dir: &Path, deadline: Instant, confirm: bool, report: &mut Report) -> Result<()> {
    private(dir)?;
    let mut pending = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| {
            n.strip_prefix("grid-")?
                .strip_suffix(".sock")?
                .parse::<u32>()
                .ok()
        }) else {
            continue;
        };
        if entry.file_type()?.is_socket() {
            pending.push(Pending {
                pid,
                path: entry.path(),
                socket: None,
                dispatched: false,
            });
        }
    }
    while !pending.is_empty() {
        pending.retain_mut(|peer| {
            match peer.advance(confirm, report) {
                Ok(true) => return false,
                // On Linux an AF_UNIX backlog can return EAGAIN from connect.
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Ok(false) => {}
                Err(e) if peer.stale(&e) => {
                    report.stale.push(peer.pid);
                    return false;
                }
                Err(e) => {
                    // A closed stderr must not abort an emergency request.
                    let _ = writeln!(io::stderr(), "Grid {}: {e}", peer.pid);
                    report.failed.push(peer.pid);
                    return false;
                }
            }
            if Instant::now() >= deadline {
                report.failed.push(peer.pid);
                return false;
            }
            true
        });
        if !pending.is_empty() {
            std::thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Request,
    Wipe,
    LockOnly,
}

type Login<'a> = &'a (dyn Fn() -> Command + Sync);

fn loginctl(login: Login, args: &[&str], deadline: Instant) -> Result<String> {
    let mut command = login();
    command.args(["--no-ask-password", "--no-pager"]).args(args);
    let output = bounded(command, deadline)?;
    ensure!(
        output.status.success(),
        "loginctl ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn property<'a>(show: &'a str, name: &str) -> Option<&'a str> {
    show.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
}

#[derive(Default)]
struct Sessions {
    lockable: Vec<String>,
    graphical: Vec<String>,
    unread: bool,
}

/// Sessions that can be locked, limited to one account if `user` is set.
fn sessions(login: Login, user: Option<u32>, deadline: Instant) -> Result<Sessions> {
    let mut found = Sessions::default();
    for line in loginctl(login, &["list-sessions", "--no-legend"], deadline)?.lines() {
        let mut columns = line.split_whitespace();
        let (Some(id), Some(uid)) = (columns.next(), columns.next()) else {
            continue;
        };
        if user.is_some_and(|user| uid.parse() != Ok(user)) {
            continue;
        }
        let properties = ["show-session", id, "-pClass", "-pType", "-pState"];
        let Ok(show) = loginctl(login, &properties, deadline) else {
            found.unread = true;
            continue;
        };
        // Service manager, greeter and background sessions have no lock screen.
        if !matches!(property(&show, "Class"), Some("user" | "user-early"))
            || property(&show, "State") == Some("closing")
        {
            continue;
        }
        if matches!(property(&show, "Type"), Some("x11" | "wayland" | "mir")) {
            found.graphical.push(id.into());
        }
        found.lockable.push(id.into());
    }
    Ok(found)
}

struct Lock {
    accepted: Result<()>,
    /// None if there is no graphical session. An unreadable state is not a confirmation.
    confirmed: Option<bool>,
}

fn lock(login: Login, user: Option<u32>, deadline: Instant) -> Lock {
    // Locking every session needs authorization. Root has it and asks at once.
    let all = user
        .is_none()
        .then(|| loginctl(login, &["lock-sessions"], deadline).map(drop));
    let found = sessions(login, user, deadline);
    let accepted = all.unwrap_or_else(|| {
        let found = found
            .as_ref()
            .map_err(|e| anyhow!("Cannot list login sessions: {e:#}"))?;
        ensure!(
            !found.lockable.is_empty(),
            if found.unread {
                "Cannot read the login sessions"
            } else {
                "No session of this user can be locked"
            }
        );
        let mut args = vec!["lock-session"];
        args.extend(found.lockable.iter().map(String::as_str));
        loginctl(login, &args, deadline).map(drop)
    });
    let accepted = accepted.context("Lock not accepted by logind");
    let confirmed = match found {
        Err(_) => Some(false),
        Ok(found) if found.graphical.is_empty() && !found.unread => None,
        Ok(found) => {
            let until = deadline.min(Instant::now() + CONFIRM);
            let mut waiting = found.graphical;
            loop {
                waiting.retain(|id| {
                    let hint = ["show-session", id, "-pLockedHint"];
                    !loginctl(login, &hint, deadline)
                        .is_ok_and(|show| property(&show, "LockedHint") == Some("yes"))
                });
                if waiting.is_empty() {
                    break Some(!found.unread);
                }
                if accepted.is_err() || Instant::now() >= until {
                    break Some(false);
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    };
    Lock {
        accepted,
        confirmed,
    }
}

struct Host<'a> {
    login: Login<'a>,
    /// None for root.
    user: Option<u32>,
    flush: &'a (dyn Fn(Instant) -> Result<Agent> + Sync),
}

fn perform(
    mode: Mode,
    host: Host,
    directory: impl FnOnce() -> Result<PathBuf>,
    timeout: Duration,
) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    let mut report = Report::default();
    // The lock, the agent and the Grid prompts share one deadline and do not wait for each other.
    let (locked, agent, grid) = thread::scope(|scope| {
        let locked = scope.spawn(|| lock(host.login, host.user, deadline));
        let agent = (mode != Mode::LockOnly).then(|| scope.spawn(|| (host.flush)(deadline)));
        let grid = if mode == Mode::LockOnly {
            Ok(())
        } else {
            directory().and_then(|path| request(&path, deadline, mode == Mode::Wipe, &mut report))
        };
        let locked = locked.join().unwrap_or_else(|_| Lock {
            accepted: Err(anyhow!("The lock request failed")),
            confirmed: Some(false),
        });
        let agent = agent.map(|task| {
            task.join()
                .unwrap_or_else(|_| Err(anyhow!("The gpg-agent reload failed")))
        });
        (locked, agent, grid)
    });
    report.requested.sort_unstable();
    report.acknowledged.sort_unstable();
    report.failed.sort_unstable();
    report.stale.sort_unstable();
    let agent_state = agent.as_ref().map(|result| match result {
        Ok(Agent::Flushed) => "flushed",
        Ok(Agent::NotRunning) => "not_running",
        Err(_) => "failed",
    });
    serde_json::json!({
        "ok":locked.accepted.is_ok() && grid.is_ok() && report.failed.is_empty()
            && !matches!(agent, Some(Err(_))),
        "lock_accepted":locked.accepted.is_ok(),
        "lock_confirmed":locked.confirmed,
        "lock_error":locked.accepted.err().map(|e|format!("{e:#}")),
        "gpg_agent":agent_state,
        "gpg_agent_error":agent.and_then(Result::err).map(|e|format!("{e:#}")),
        "grid_error":grid.err().map(|e|format!("{e:#}")),
        "mode":match mode {Mode::LockOnly=>"lock-only",Mode::Request=>"request",Mode::Wipe=>"wipe"},
        "requested":report.requested, "confirmed":report.acknowledged, "unconfirmed":report.failed, "stale":report.stale
    })
}

pub fn report(mode: Mode) -> serde_json::Value {
    let uid = geteuid();
    let host = Host {
        login: &|| Command::new("/usr/bin/loginctl"),
        user: (!uid.is_root()).then(|| uid.as_raw()),
        flush: &flush_agent,
    };
    perform(mode, host, runtime, TIMEOUT)
}

pub fn run(mode: Mode) -> Result<()> {
    let report = report(mode);
    println!("{report}");
    ensure!(
        report["ok"] == true,
        "Panic operation incomplete. See the JSON report."
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    // A shell script stands in for loginctl. `$1` is the verb.
    fn client(script: &str) -> impl Fn() -> Command + Sync {
        move || {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", &format!("shift 2\n{script}"), "loginctl"]);
            command
        }
    }
    fn no_agent(_: Instant) -> Result<Agent> {
        Ok(Agent::NotRunning)
    }
    fn root<'a>(login: Login<'a>) -> Host<'a> {
        Host {
            login,
            user: None,
            flush: &no_agent,
        }
    }
    #[test]
    fn missing_ack_is_failure() {
        let dir = private_dir();
        let _endpoint = Endpoint::bind(dir.path()).unwrap();
        let r = perform(
            Mode::Wipe,
            root(&client("")),
            || Ok(dir.path().into()),
            Duration::from_millis(500),
        );
        assert_eq!(r["ok"], false);
        assert_eq!(r["lock_accepted"], true);
        assert_eq!(r["unconfirmed"], serde_json::json!([std::process::id()]));
        assert_eq!(r["confirmed"], serde_json::json!([]));
    }
    #[test]
    fn ack_follows_zeroization() {
        use std::os::fd::OwnedFd;
        let dir = private_dir();
        let endpoint = Endpoint::bind(dir.path()).unwrap();
        let (reader, _writer) = UnixStream::pair().unwrap();
        let tty = fs::File::from(OwnedFd::from(reader));
        let thread = std::thread::spawn(move || {
            let mut secret = [1; 32];
            let (quiet, _keep) = UnixStream::pair().unwrap();
            assert!(
                endpoint
                    .wait_input(&tty, &quiet, None, || secret.fill(0))
                    .is_err()
            );
            assert_eq!(secret, [0; 32]);
        });
        let r = perform(
            Mode::Wipe,
            root(&client("exit 1")),
            || Ok(dir.path().into()),
            TIMEOUT,
        );
        assert_eq!(r["ok"], false);
        assert_eq!(r["lock_accepted"], false);
        assert_eq!(r["lock_confirmed"], false);
        assert_eq!(r["confirmed"], serde_json::json!([std::process::id()]));
        thread.join().unwrap();
    }
    #[test]
    fn reject_public_directory() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private(d.path()).is_err());
    }

    #[test]
    fn lock_only_never_opens_grid() {
        let dir = private_dir();
        let log = dir.path().join("calls");
        let script = format!(r#"echo "$*" >>'{}'"#, log.display());
        let r = perform(
            Mode::LockOnly,
            Host {
                login: &client(&script),
                user: None,
                flush: &|_| panic!("unexpected gpg-agent request"),
            },
            || panic!("unexpected Grid request"),
            TIMEOUT,
        );
        assert_eq!(r["ok"], true);
        assert_eq!(r["requested"], serde_json::json!([]));
        assert_eq!(r["gpg_agent"], serde_json::Value::Null);
        assert_eq!(r["lock_confirmed"], serde_json::Value::Null);
        assert!(
            fs::read_to_string(log)
                .unwrap()
                .starts_with("lock-sessions\n")
        );
    }

    // Sessions 4 and 9 belong to the caller, c2 is their service manager, 7 is someone else.
    fn desk(log: &Path, locked: &str) -> String {
        format!(
            r#"case "$1" in
list-sessions) printf '%s\n' '4 1000 alice seat0' 'c2 1000 alice -' '7 1001 bob -' '9 1000 alice -' ;;
show-session) case "$2" in
    4) printf 'Class=user\nType=wayland\nState=active\nLockedHint={locked}\n' ;;
    9) printf 'Class=user\nType=tty\nState=online\nLockedHint=no\n' ;;
    c2) printf 'Class=manager\nType=unspecified\nState=active\n' ;;
    *) exit 1 ;;
    esac ;;
*) echo "$*" >>'{}' ;;
esac"#,
            log.display()
        )
    }
    fn lock_as(user: u32, script: &str) -> serde_json::Value {
        let host = Host {
            login: &client(script),
            user: Some(user),
            flush: &no_agent,
        };
        perform(Mode::LockOnly, host, || unreachable!(), TIMEOUT)
    }

    #[test]
    fn an_ordinary_user_locks_only_their_own_sessions() {
        let dir = private_dir();
        let log = dir.path().join("calls");
        let r = lock_as(1000, &desk(&log, "yes"));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["lock_accepted"], true);
        assert_eq!(r["lock_confirmed"], true);
        assert_eq!(fs::read_to_string(log).unwrap(), "lock-session 4 9\n");
    }

    #[test]
    fn a_silent_locker_leaves_the_lock_unconfirmed() {
        let dir = private_dir();
        let r = lock_as(1000, &desk(&dir.path().join("calls"), "no"));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["lock_accepted"], true);
        assert_eq!(r["lock_confirmed"], false);
    }

    #[test]
    fn no_own_session_is_not_an_accepted_lock() {
        let dir = private_dir();
        let log = dir.path().join("calls");
        let r = lock_as(1002, &desk(&log, "yes"));
        assert_eq!(r["ok"], false, "{r}");
        assert_eq!(r["lock_accepted"], false);
        assert_eq!(r["lock_confirmed"], serde_json::Value::Null);
        assert!(!log.exists());
    }

    #[test]
    fn a_failed_agent_reload_fails_the_report() {
        let dir = private_dir();
        let r = perform(
            Mode::Request,
            Host {
                login: &client(""),
                user: None,
                flush: &|_| bail!("no reply"),
            },
            || Ok(dir.path().into()),
            TIMEOUT,
        );
        assert_eq!(r["ok"], false);
        assert_eq!(r["lock_accepted"], true);
        assert_eq!(r["gpg_agent"], "failed");
        assert_eq!(r["gpg_agent_error"], "no reply");
    }

    #[test]
    fn only_the_agent_reply_confirms_a_reload() {
        let run = |script: &str, limit| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            reload(command, Instant::now() + limit)
        };
        assert_eq!(run("echo OK", TIMEOUT).unwrap(), Agent::Flushed);
        let absent = "echo 'gpg-connect-agent: no gpg-agent running in this session' >&2";
        assert_eq!(run(absent, TIMEOUT).unwrap(), Agent::NotRunning);
        // A refusal still exits zero.
        assert!(run("echo 'ERR 67109139 refused'", TIMEOUT).is_err());
        assert!(run("true", TIMEOUT).is_err());
        assert!(run("echo OK; exit 2", TIMEOUT).is_err());
        let start = Instant::now();
        assert!(run("exec sleep 30", Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < TIMEOUT);
    }

    #[test]
    fn agent_search_counts_what_it_cannot_read() {
        let proc = tempfile::tempdir().unwrap();
        let entry = |name: &str, body: String| {
            fs::create_dir_all(proc.path().join(name)).unwrap();
            fs::write(proc.path().join(name).join("status"), body).unwrap();
        };
        let status = |name: &str, uid: u32| format!("Name:\t{name}\nUid:\t{uid}\t{uid}\t0\t0\n");
        let own = geteuid().as_raw();
        assert!(agent_running(proc.path()), "no readable /proc");
        entry("self", status("test", own));
        entry("10", status("sshd", own));
        entry("11", status("gpg-agent", own + 1));
        assert!(!agent_running(proc.path()));
        entry("12", status("gpg-agent", own));
        assert!(agent_running(proc.path()));
    }

    #[test]
    fn a_signal_or_timeout_ends_the_wait() {
        use std::os::fd::OwnedFd;
        let dir = private_dir();
        let endpoint = Endpoint::bind(dir.path()).unwrap();
        let (input, _writer) = UnixStream::pair().unwrap();
        let tty = fs::File::from(OwnedFd::from(input));
        let (interrupt, mut raise) = UnixStream::pair().unwrap();
        let limit = Some(Duration::from_millis(20));
        let waited = endpoint.wait_input(&tty, &interrupt, limit, || panic!("unexpected wipe"));
        assert!(!waited.unwrap());
        raise.write_all(&[0]).unwrap();
        let mut secret = [1; 32];
        assert!(
            endpoint
                .wait_input(&tty, &interrupt, None, || secret.fill(0))
                .is_err()
        );
        assert_eq!(secret, [0; 32]);
    }
    #[test]
    fn request_does_not_claim_confirmation() {
        let d = private_dir();
        let _endpoint = Endpoint::bind(d.path()).unwrap();
        let r = perform(
            Mode::Request,
            root(&client("")),
            || Ok(d.path().into()),
            TIMEOUT,
        );
        assert_eq!(r["ok"], true);
        assert_eq!(r["requested"], serde_json::json!([std::process::id()]));
        assert_eq!(r["confirmed"], serde_json::json!([]));
    }
    #[test]
    fn eof_is_not_an_acknowledgment() {
        let d = private_dir();
        let ep = Endpoint::bind(d.path()).unwrap();
        ep.listener.set_nonblocking(false).unwrap();
        let peer = std::thread::spawn(move || {
            drop(ep.listener.accept().unwrap());
        });
        let r = perform(
            Mode::Wipe,
            root(&client("")),
            || Ok(d.path().into()),
            TIMEOUT,
        );
        peer.join().unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["unconfirmed"], serde_json::json!([std::process::id()]));
    }

    #[test]
    fn in_progress_waits_for_a_verified_socket() {
        let (client, mut server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let stream = connecting(client, Err(Errno::INPROGRESS)).unwrap();
        assert_eq!(
            connected(&stream, u32::MAX).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        let mut pending = Pending {
            pid: std::process::id(),
            path: PathBuf::new(),
            socket: Some(stream),
            dispatched: false,
        };
        let mut report = Report::default();
        assert_eq!(
            pending.advance(true, &mut report).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert!(report.acknowledged.is_empty());
        server.write_all(&[ACK]).unwrap();
        assert!(pending.advance(true, &mut report).unwrap());
        assert_eq!(report.requested, [std::process::id()]);
        assert_eq!(report.acknowledged, report.requested);
    }

    #[test]
    fn hangup_and_poll_errors_identify_the_source() {
        use std::os::fd::OwnedFd;
        let dir = private_dir();
        let endpoint = Endpoint::bind(dir.path()).unwrap();
        let (input, writer) = UnixStream::pair().unwrap();
        let tty = fs::File::from(OwnedFd::from(input));
        drop(writer);
        let (quiet, _keep) = UnixStream::pair().unwrap();
        let err = endpoint
            .wait_input(&tty, &quiet, None, || panic!("unexpected cancellation"))
            .unwrap_err();
        assert_eq!(err.to_string(), "Terminal: disconnected (POLLHUP)");
        for (flag, name) in [(PollFlags::NVAL, "POLLNVAL"), (PollFlags::ERR, "POLLERR")] {
            let err = check_poll(flag | PollFlags::IN, "Grid listener").unwrap_err();
            assert!(err.to_string().contains(name));
            assert!(err.to_string().contains("Grid listener"));
        }
    }

    #[test]
    fn spurious_readiness_does_not_close_the_prompt() {
        let dir = private_dir();
        let endpoint = Endpoint::bind(dir.path()).unwrap();
        assert!(endpoint.try_accept().unwrap().is_none());
        let _client = UnixStream::connect(&endpoint.path).unwrap();
        assert!(endpoint.try_accept().unwrap().is_some());
    }

    #[test]
    fn refused_socket_is_stale_only_when_the_pid_is_gone() {
        let dir = private_dir();
        let path = |pid| dir.path().join(format!("grid-{pid}.sock"));
        let dead = u32::MAX;
        drop(UnixListener::bind(path(dead)).unwrap());
        let run = || {
            perform(
                Mode::Wipe,
                root(&client("")),
                || Ok(dir.path().into()),
                TIMEOUT,
            )
        };
        let stale = run();
        assert_eq!(stale["ok"], true);
        assert_eq!(stale["stale"], serde_json::json!([dead]));
        assert_eq!(stale["unconfirmed"], serde_json::json!([]));
        let live = std::process::id();
        drop(UnixListener::bind(path(live)).unwrap());
        let failed = run();
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["unconfirmed"], serde_json::json!([live]));
    }
}
