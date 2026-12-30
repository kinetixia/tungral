// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, anyhow, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt::socket_peercred},
    process::{self, PidfdFlags, Signal, geteuid},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{self, ErrorKind, Read, Write},
    os::fd::{AsFd, BorrowedFd},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        mpsc::{self, TryRecvError},
    },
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
    // This fails only when the child has already been reaped, so no process is left behind then.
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
    owned(path, geteuid().as_raw())
}

fn owned(path: &Path, uid: u32) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700,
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

/// The requests that asked a prompt to stop and wait for its answer.
#[derive(Debug)]
pub struct Cancellation(Vec<UnixStream>);
impl Cancellation {
    /// Call only after the prompt has cleared what it holds.
    pub fn acknowledge(self) {
        for mut peer in self.0 {
            // A request without confirmation may have disconnected already.
            let _ = peer.write_all(&[ACK]);
        }
    }
}
impl AsFd for Endpoint {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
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

    /// Every request that is queued now, without blocking. Another user's connection must not
    /// cancel an active prompt. Root's may.
    pub fn cancellation(&self) -> io::Result<Option<Cancellation>> {
        let mut peers = Vec::new();
        // Bounded, so that requests that keep arriving do not hold back the wipe.
        for _ in 0..SOCKETS {
            let Some(peer) = self.try_accept()? else {
                break;
            };
            if socket_peercred(&peer).is_ok_and(|c| c.uid == geteuid() || c.uid.is_root()) {
                peers.push(peer);
            }
        }
        Ok((!peers.is_empty()).then_some(Cancellation(peers)))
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
                let Some(requests) = self.cancellation()? else {
                    continue;
                };
                wipe();
                requests.acknowledge();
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
fn connected(peer: &UnixStream, pid: u32, uid: u32) -> io::Result<bool> {
    let mut fds = [PollFd::new(peer, PollFlags::OUT)];
    if poll(&mut fds, Some(&Timespec::default()))? == 0 {
        return Ok(false);
    }
    // Read SO_ERROR before accepting credentials or a queued acknowledgment.
    if let Some(error) = peer.take_error()? {
        return Err(error);
    }
    let cred = socket_peercred(peer)?;
    if cred.uid.as_raw() != uid || cred.pid.as_raw_pid() as u32 != pid {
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
    ended: Vec<u32>,
}

struct Pending {
    pid: u32,
    uid: u32,
    path: PathBuf,
    socket: Option<UnixStream>,
    dispatched: bool,
}

impl Pending {
    fn new(pid: u32, uid: u32, path: PathBuf) -> Self {
        Self {
            pid,
            uid,
            path,
            socket: None,
            dispatched: false,
        }
    }

    fn advance(&mut self, confirm: bool, report: &mut Report) -> io::Result<bool> {
        let peer = match self.socket {
            Some(ref mut stream) => stream,
            None => self.socket.insert(connect(&self.path)?),
        };
        if !self.dispatched {
            if !connected(peer, self.pid, self.uid)? {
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

// No more sockets are read from one directory or listed for one account, so that one account
// cannot use up the descriptors.
const SOCKETS: usize = 64;
// No more entries are read from one directory, so that one account cannot use up the deadline.
const ENTRIES: usize = 4096;
// The pause between two searches and between two lock state queries. It doubles up to the second
// value, so that concurrent requests do not starve each other with repeated work.
const AGAIN: Duration = Duration::from_millis(100);
const AGAIN_MOST: Duration = Duration::from_millis(800);

fn prompts(dir: &Path, uid: u32, pending: &mut Vec<Pending>) -> Result<()> {
    owned(dir, uid)?;
    let mut found = 0;
    for (read, entry) in fs::read_dir(dir)?.enumerate() {
        ensure!(read < ENTRIES, "Too many entries in {}", dir.display());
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
            found += 1;
            ensure!(
                found <= SOCKETS,
                "Too many Grid sockets in {}",
                dir.display()
            );
            pending.push(Pending::new(pid, uid, entry.path()));
        }
    }
    Ok(())
}

enum Found {
    Prompt(Pending),
    Unreached(String),
    /// The caller's own runtime directory cannot be used.
    Own(anyhow::Error),
    Done,
}

type Search = Arc<dyn Fn(&dyn Fn(Found)) + Send + Sync>;

#[derive(Default)]
struct Discovery {
    /// Every prompt that was found, with its account.
    owners: BTreeSet<(u32, u32)>,
    unreached: BTreeSet<String>,
    own: Option<anyhow::Error>,
    /// At least one pass ran to its end.
    complete: bool,
}

struct Pass {
    found: mpsc::Receiver<Found>,
    /// The lock and the agent had ended when it started.
    last: bool,
    new: bool,
}

fn cannot_open(pid: u32) -> String {
    format!("Cannot open the Grid socket of PID {pid}")
}

/// Ask every prompt that `search` reports to stop, and search again until a pass that started
/// after `settled` finds nothing new, or the deadline ends. A search that hangs is left behind.
fn request(
    search: Search,
    settled: impl Fn() -> bool,
    deadline: Instant,
    confirm: bool,
    report: &mut Report,
) -> Discovery {
    let mut discovery = Discovery::default();
    let mut pending = Vec::<Pending>::new();
    let mut pass: Option<Pass> = None;
    let mut next = Instant::now();
    let mut pause = AGAIN;
    // A pass has started since the lock and the agent ended.
    let mut followed = false;
    let mut done = false;
    loop {
        let due = Instant::now() >= next || (!followed && settled());
        if pass.is_none() && !done && due && Instant::now() < deadline {
            let (send, found) = mpsc::channel();
            let search = Arc::clone(&search);
            let last = settled();
            followed |= last;
            thread::spawn(move || {
                search(&|item| drop(send.send(item)));
                let _ = send.send(Found::Done);
            });
            pass = Some(Pass {
                found,
                last,
                new: false,
            });
        }
        while let Some(current) = &mut pass {
            match current.found.try_recv() {
                Ok(Found::Prompt(peer)) => {
                    if discovery.owners.insert((peer.pid, peer.uid)) {
                        current.new = true;
                        pending.push(peer);
                    }
                }
                Ok(Found::Unreached(why)) => drop(discovery.unreached.insert(why)),
                Ok(Found::Own(e)) => discovery.own = Some(e),
                Ok(Found::Done) => {
                    discovery.complete = true;
                    done = current.last && !current.new && pending.is_empty();
                    if current.new {
                        pause = AGAIN;
                        next = Instant::now();
                    } else {
                        next = Instant::now() + pause;
                        pause = (pause * 2).min(AGAIN_MOST);
                    }
                    pass = None;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    discovery.unreached.insert("Grid discovery failed".into());
                    done = true;
                    pass = None;
                }
            }
        }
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
        if pending.is_empty() && (done || Instant::now() >= deadline) {
            break;
        }
        thread::sleep(
            Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    if !discovery.complete {
        discovery
            .unreached
            .insert("Grid discovery did not finish before the deadline".into());
    }
    // A prompt that ends between two passes can leave its listing behind for a moment.
    for (pid, _) in &discovery.owners {
        discovery.unreached.remove(&cannot_open(*pid));
    }
    discovery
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

/// Sessions with a lock screen, limited to one account if `user` is set. One client, so that
/// little runs ahead of the lock request. Service manager, greeter and background sessions have
/// no lock screen.
fn sessions(login: Login, user: Option<u32>, deadline: Instant) -> Result<Vec<String>> {
    let list = loginctl(login, &["list-sessions", "--json=short"], deadline)?;
    let list: Vec<serde_json::Value> =
        serde_json::from_str(&list).context("Unreadable session list")?;
    Ok(list
        .iter()
        .filter(|s| user.is_none_or(|user| s["uid"] == user))
        .filter(|s| matches!(s["class"].as_str(), Some("user" | "user-early")))
        .filter_map(|s| s["session"].as_str().map(str::to_owned))
        .collect())
}

/// None if no session is graphical. An unreadable state is not a confirmation. Every query is
/// one client for all sessions, and their number is bounded by the growing pause.
fn confirmation(login: Login, ids: &[String], accepted: bool, deadline: Instant) -> Option<bool> {
    let mut query = vec!["show-session"];
    query.extend(ids.iter().map(String::as_str));
    query.extend(["-pType", "-pState", "-pLockedHint"]);
    let until = deadline.min(Instant::now() + CONFIRM);
    let mut pause = AGAIN;
    loop {
        let Ok(show) = loginctl(login, &query, deadline) else {
            return Some(false);
        };
        let mut graphical = show
            .split("\n\n")
            .filter(|s| matches!(property(s, "Type"), Some("x11" | "wayland" | "mir")))
            .filter(|s| property(s, "State") != Some("closing"))
            .peekable();
        graphical.peek()?;
        if graphical.all(|s| property(s, "LockedHint") == Some("yes")) {
            return Some(true);
        }
        if !accepted || Instant::now() >= until {
            return Some(false);
        }
        thread::sleep(pause.min(until.saturating_duration_since(Instant::now())));
        pause = (pause * 2).min(AGAIN_MOST);
    }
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
        ensure!(!found.is_empty(), "No session of this user can be locked");
        let mut args = vec!["lock-session"];
        args.extend(found.iter().map(String::as_str));
        loginctl(login, &args, deadline).map(drop)
    });
    let accepted = accepted.context("Lock not accepted by logind");
    let confirmed = match found {
        Err(_) => Some(false),
        Ok(ids) if ids.is_empty() => None,
        Ok(ids) => confirmation(login, &ids, accepted.is_ok(), deadline),
    };
    Lock {
        accepted,
        confirmed,
    }
}

/// What root needs to reach the prompts and agents of other accounts.
struct System {
    /// The caller's account, whose agent is flushed through its own protocol.
    own: u32,
    /// Holds one directory per logged-in account.
    run_user: PathBuf,
    proc: PathBuf,
    /// The program a Grid prompt runs.
    grid: PathBuf,
    agent: PathBuf,
}

/// A process of another account, identified before it is signalled.
#[derive(Debug, PartialEq)]
struct Target {
    pid: u32,
    uid: u32,
    started: u64,
    exe: PathBuf,
    args: Vec<OsString>,
}

impl Target {
    fn read(proc: &Path, pid: u32) -> Option<Self> {
        use std::os::unix::ffi::OsStringExt;
        let dir = proc.join(pid.to_string());
        let exe = fs::read_link(dir.join("exe")).ok()?;
        // An upgrade replaces the file under a running process.
        let exe = exe
            .to_str()
            .and_then(|p| p.strip_suffix(" (deleted)"))
            .map_or(exe.clone(), PathBuf::from);
        let status = fs::read_to_string(dir.join("status")).ok()?;
        let uid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))?
            .split_ascii_whitespace()
            .next()?
            .parse()
            .ok()?;
        let stat = fs::read(dir.join("stat")).ok()?;
        let stat = String::from_utf8_lossy(&stat);
        let started = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(19)?
            .parse()
            .ok()?;
        let args = fs::read(dir.join("cmdline"))
            .ok()?
            .split(|&b| b == 0)
            .map(|arg| OsString::from_vec(arg.to_vec()))
            .collect();
        Some(Self {
            pid,
            uid,
            started,
            exe,
            args,
        })
    }
}

/// Signal a process only if it is still the one that was identified. The descriptor pins the
/// process, so a reused PID cannot be hit. Returns once it has exited.
fn end(proc: &Path, target: &Target, first: &[Signal]) -> Result<()> {
    let pid = i32::try_from(target.pid)
        .ok()
        .and_then(process::Pid::from_raw)
        .context("Invalid PID")?;
    let fd = match process::pidfd_open(pid, PidfdFlags::empty()) {
        Err(Errno::SRCH) => return Ok(()),
        fd => fd?,
    };
    let exited = |limit: Duration| -> Result<bool> {
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        Ok(poll(&mut fds, Some(&Timespec::try_from(limit)?))? > 0)
    };
    if Target::read(proc, target.pid).as_ref() != Some(target) {
        ensure!(
            exited(Duration::ZERO)?,
            "The process changed, not signalled"
        );
        return Ok(());
    }
    for signal in first {
        match process::pidfd_send_signal(&fd, *signal) {
            Err(Errno::SRCH) => return Ok(()),
            sent => sent?,
        }
    }
    if exited(Duration::from_millis(500))? {
        return Ok(());
    }
    match process::pidfd_send_signal(&fd, Signal::KILL) {
        Err(Errno::SRCH) => return Ok(()),
        sent => sent?,
    }
    ensure!(exited(Duration::from_secs(1))?, "The process did not exit");
    Ok(())
}

#[derive(Default)]
struct Account {
    requested: u32,
    confirmed: u32,
    unconfirmed: u32,
    ended: u32,
    agents_ended: u32,
    agents_failed: u32,
}

/// Root reaches the accounts other than its own: agents are told to drop their cache and are
/// ended, and in wipe mode so is every Grid that did not confirm.
fn others(
    system: &System,
    wipe: bool,
    report: &mut Report,
    accounts: &mut BTreeMap<u32, Account>,
) -> Result<()> {
    let mut targets = Vec::new();
    for entry in fs::read_dir(&system.proc)? {
        let name = entry?.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let Some(target) = Target::read(&system.proc, pid) else {
            continue;
        };
        let agent = target.exe == system.agent && target.uid != system.own;
        let grid = wipe
            && target.exe == system.grid
            && target.args.get(1).is_some_and(|arg| arg == "grid")
            && target
                .args
                .get(2)
                .is_some_and(|arg| arg == "setup" || arg == "decrypt")
            && !report.acknowledged.contains(&pid);
        if agent || grid {
            targets.push((target, agent));
        }
    }
    let results = thread::scope(|scope| {
        let tasks: Vec<_> = targets
            .iter()
            .map(|(target, agent)| {
                // SIGHUP makes gpg-agent clear its cache. A Grid wipes on SIGTERM.
                let signals: &[Signal] = if *agent {
                    &[Signal::HUP, Signal::TERM]
                } else {
                    &[Signal::TERM]
                };
                scope.spawn(move || end(&system.proc, target, signals))
            })
            .collect();
        tasks
            .into_iter()
            .map(|task| {
                task.join()
                    .unwrap_or_else(|_| Err(anyhow!("Ending a process failed")))
            })
            .collect::<Vec<_>>()
    });
    for ((target, agent), result) in targets.iter().zip(results) {
        let account = accounts.entry(target.uid).or_default();
        if let Err(e) = &result {
            let _ = writeln!(io::stderr(), "Process {}: {e:#}", target.pid);
        }
        match (*agent, result.is_ok()) {
            (true, true) => account.agents_ended += 1,
            (true, false) => account.agents_failed += 1,
            (false, true) => {
                account.ended += 1;
                report.failed.retain(|&pid| pid != target.pid);
                report.ended.push(target.pid);
            }
            (false, false) => {
                if !report.failed.contains(&target.pid) {
                    report.failed.push(target.pid);
                }
            }
        }
    }
    Ok(())
}

// Every account's runtime directory. One that cannot be read is reported, the others still count.
fn runtimes(run_user: &Path, send: &dyn Fn(Found)) -> Result<()> {
    let own = geteuid().as_raw();
    let mut failed = Vec::new();
    for entry in fs::read_dir(run_user).context("Cannot list user runtime directories")? {
        let entry = entry?;
        let Some(uid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let dir = entry.path().join("tungral");
        // The caller's own directory is already listed.
        if uid != own && !matches!(dir.try_exists(), Ok(false)) {
            let mut pending = Vec::new();
            if let Err(e) = prompts(&dir, uid, &mut pending) {
                failed.push(format!("UID {uid}: {e:#}"));
            }
            pending
                .into_iter()
                .for_each(|peer| send(Found::Prompt(peer)));
        }
    }
    ensure!(failed.is_empty(), "{}", failed.join("; "));
    Ok(())
}

fn missing(error: &anyhow::Error) -> bool {
    error
        .root_cause()
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == ErrorKind::NotFound)
}

/// Grid prompts found through the kernel's list of listening sockets, wherever their runtime
/// directory is. A process of this program can sit in another network namespace with its own list.
fn listeners(
    proc: &Path,
    only: Option<u32>,
    pending: &mut Vec<Pending>,
    unreached: &mut Vec<String>,
    send: &dyn Fn(Found),
) -> Result<()> {
    let mut table =
        fs::read_to_string(proc.join("net/unix")).context("Cannot list listening sockets")?;
    // Each namespace is read once, however many processes share it. An ordinary user cannot see the
    // namespace of a process without core dumps, so that one is read on its own.
    let mut namespaces: BTreeSet<_> = fs::read_link(proc.join("self/ns/net"))
        .into_iter()
        .collect();
    for entry in fs::read_dir(proc)? {
        let entry = entry?;
        // Links such as `self` name a process that is listed anyway.
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.parse::<u32>().is_ok())
        {
            continue;
        }
        let dir = entry.path();
        if fs::read_to_string(dir.join("comm")).is_ok_and(|comm| comm == "tungral\n")
            && fs::read_link(dir.join("ns/net"))
                .map_or(true, |namespace| namespaces.insert(namespace))
            && let Ok(own) = fs::read_to_string(dir.join("net/unix"))
        {
            table.push_str(&own);
        }
    }
    let mut full = BTreeSet::new();
    for line in table.lines() {
        // Seven columns, then the path, which may contain spaces.
        let mut rest = line;
        let mut columns = [""; 7];
        for column in &mut columns {
            (*column, rest) = rest.trim_start().split_once(' ').unwrap_or((rest, ""));
        }
        let path = Path::new(rest);
        let Some(pid) = path
            .file_name()
            .and_then(|name| name.to_str()?.strip_prefix("grid-")?.strip_suffix(".sock"))
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        let listening = columns[3] == "00010000";
        let ours = path.is_absolute()
            && path
                .parent()
                .is_some_and(|dir| dir.file_name() == Some("tungral".as_ref()));
        if !listening || !ours {
            continue;
        }
        let Ok(status) = fs::read_to_string(proc.join(pid.to_string()).join("status")) else {
            continue;
        };
        let Some(uid) = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|ids| ids.split_ascii_whitespace().next()?.parse::<u32>().ok())
        else {
            continue;
        };
        // A file name in another account's directory can carry any PID.
        if only.is_some_and(|only| only != uid)
            || pending
                .iter()
                .any(|known| (known.pid, known.uid) == (pid, uid))
        {
            continue;
        }
        if pending.iter().filter(|known| known.uid == uid).count() >= SOCKETS {
            if full.insert(uid) {
                unreached.push(format!("Too many Grid sockets of UID {uid}"));
            }
            continue;
        }
        // The process may see another file system tree than the caller.
        let through_root = proc
            .join(pid.to_string())
            .join("root")
            .join(path.strip_prefix("/")?);
        let found = [path.to_owned(), through_root]
            .into_iter()
            .find_map(|path| Some((fs::symlink_metadata(&path).ok()?, path)));
        match found {
            // A socket that another account made under this name is not this process's prompt.
            Some((socket, path)) => {
                if socket.file_type().is_socket()
                    && path.parent().is_some_and(|dir| owned(dir, uid).is_ok())
                {
                    send(Found::Prompt(Pending::new(pid, uid, path.clone())));
                    pending.push(Pending::new(pid, uid, path));
                }
            }
            None => unreached.push(cannot_open(pid)),
        }
    }
    Ok(())
}

struct Host<'a> {
    login: Login<'a>,
    /// None for root.
    user: Option<u32>,
    flush: &'a (dyn Fn(Instant) -> Result<Agent> + Sync),
    /// Set for root only.
    system: Option<System>,
    /// The process file system in which listening Grid prompts are looked up.
    listed: Option<PathBuf>,
}

fn perform(
    mode: Mode,
    host: Host,
    directory: impl FnOnce() -> Result<PathBuf>,
    timeout: Duration,
) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    let mut report = Report::default();
    let mut accounts = BTreeMap::<u32, Account>::new();
    let mut unreached = Vec::new();
    // Evaluated once. The search repeats and can outlive this function.
    let own = (mode != Mode::LockOnly).then(directory);
    let (own, mut own_error) = match own {
        Some(Ok(path)) => (Some(path), None),
        // Without that directory no prompt is registered in it.
        Some(Err(e)) if missing(&e) && (host.system.is_some() || host.listed.is_some()) => {
            (None, None)
        }
        Some(Err(e)) => (None, Some(e)),
        None => (None, None),
    };
    let run_user = host.system.as_ref().map(|system| system.run_user.clone());
    let (listed, user) = (host.listed.clone(), host.user);
    let search: Search = Arc::new(move |send: &dyn Fn(Found)| {
        let mut pending = Vec::new();
        if let Some(dir) = &own {
            let read = prompts(dir, geteuid().as_raw(), &mut pending);
            // What was listed before a failure is still asked.
            for peer in &pending {
                send(Found::Prompt(Pending::new(
                    peer.pid,
                    peer.uid,
                    peer.path.clone(),
                )));
            }
            if let Err(e) = read
                && !(missing(&e) && (run_user.is_some() || listed.is_some()))
            {
                send(Found::Own(e));
            }
        }
        if let Some(run_user) = &run_user
            && let Err(e) = runtimes(run_user, send)
        {
            send(Found::Unreached(format!("{e:#}")));
        }
        if let Some(proc) = &listed {
            let mut unreached = Vec::new();
            if let Err(e) = listeners(proc, user, &mut pending, &mut unreached, send) {
                unreached.push(format!("{e:#}"));
            }
            unreached
                .into_iter()
                .for_each(|why| send(Found::Unreached(why)));
        }
    });
    let mut searched = None;
    // The lock, the agent and the Grid prompts share one deadline and do not wait for each other.
    let (locked, agent) = thread::scope(|scope| {
        let locked = scope.spawn(|| lock(host.login, host.user, deadline));
        let agent = (mode != Mode::LockOnly).then(|| scope.spawn(|| (host.flush)(deadline)));
        if mode != Mode::LockOnly {
            let settled = || locked.is_finished() && agent.as_ref().is_none_or(|a| a.is_finished());
            let wipe = mode == Mode::Wipe;
            let discovery = request(search, settled, deadline, wipe, &mut report);
            let found = !discovery.owners.is_empty();
            let complete =
                discovery.complete && discovery.own.is_none() && discovery.unreached.is_empty();
            searched = Some(match (complete && own_error.is_none(), found) {
                (false, _) => "incomplete",
                (true, true) => "prompts_found",
                (true, false) => "no_prompt_found",
            });
            unreached.extend(discovery.unreached);
            own_error = own_error.take().or(discovery.own);
            if let Some(system) = &host.system {
                for (pid, uid) in &discovery.owners {
                    let account = accounts.entry(*uid).or_default();
                    account.requested += u32::from(report.requested.contains(pid));
                    account.confirmed += u32::from(report.acknowledged.contains(pid));
                    account.unconfirmed += u32::from(report.failed.contains(pid));
                }
                if let Err(e) = others(system, wipe, &mut report, &mut accounts) {
                    unreached.push(format!("Cannot list processes: {e:#}"));
                }
            }
        }
        let locked = locked.join().unwrap_or_else(|_| Lock {
            accepted: Err(anyhow!("The lock request failed")),
            confirmed: Some(false),
        });
        let agent = agent.map(|task| {
            task.join()
                .unwrap_or_else(|_| Err(anyhow!("The gpg-agent reload failed")))
        });
        (locked, agent)
    });
    report.requested.sort_unstable();
    report.acknowledged.sort_unstable();
    report.failed.sort_unstable();
    report.stale.sort_unstable();
    report.ended.sort_unstable();
    let agents_left = accounts.values().any(|account| account.agents_failed > 0);
    let users: serde_json::Map<_, _> = accounts
        .iter()
        .map(|(uid, a)| {
            let counts = serde_json::json!({
                "grid_requested":a.requested, "grid_confirmed":a.confirmed,
                "grid_unconfirmed":a.unconfirmed, "grid_ended":a.ended,
                "gpg_agents_ended":a.agents_ended, "gpg_agents_failed":a.agents_failed
            });
            (uid.to_string(), counts)
        })
        .collect();
    let agent_state = agent.as_ref().map(|result| match result {
        Ok(Agent::Flushed) => "flushed",
        Ok(Agent::NotRunning) => "not_running",
        Err(_) => "failed",
    });
    serde_json::json!({
        "ok":locked.accepted.is_ok() && own_error.is_none() && report.failed.is_empty()
            && !matches!(agent, Some(Err(_))) && !agents_left && unreached.is_empty(),
        "lock_accepted":locked.accepted.is_ok(),
        "lock_confirmed":locked.confirmed,
        "lock_error":locked.accepted.err().map(|e|format!("{e:#}")),
        "gpg_agent":agent_state,
        "gpg_agent_error":agent.and_then(Result::err).map(|e|format!("{e:#}")),
        "grid_error":own_error.map(|e|format!("{e:#}")),
        "grid_search":searched,
        "mode":match mode {Mode::LockOnly=>"lock-only",Mode::Request=>"request",Mode::Wipe=>"wipe"},
        "requested":report.requested, "confirmed":report.acknowledged, "unconfirmed":report.failed, "stale":report.stale,
        "ended":report.ended, "users":users, "unreached":unreached
    })
}

pub fn report(mode: Mode) -> serde_json::Value {
    let uid = geteuid();
    let host = Host {
        login: &|| Command::new("/usr/bin/loginctl"),
        user: (!uid.is_root()).then(|| uid.as_raw()),
        flush: &flush_agent,
        listed: Some("/proc".into()),
        system: uid.is_root().then(|| System {
            own: uid.as_raw(),
            run_user: "/run/user".into(),
            proc: "/proc".into(),
            grid: std::env::current_exe().unwrap_or_else(|_| "/usr/local/bin/tungral".into()),
            agent: "/usr/bin/gpg-agent".into(),
        }),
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
    use std::sync::Mutex;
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
            system: None,
            listed: None,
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
    // Serves one prompt the way Grid does, until it is cancelled or the limit passes.
    fn prompt(endpoint: Endpoint, limit: Duration) -> thread::JoinHandle<bool> {
        use std::os::fd::OwnedFd;
        thread::spawn(move || {
            let (reader, _writer) = UnixStream::pair().unwrap();
            let tty = fs::File::from(OwnedFd::from(reader));
            let (quiet, _keep) = UnixStream::pair().unwrap();
            endpoint
                .wait_input(&tty, &quiet, Some(limit), || ())
                .is_err()
        })
    }

    #[test]
    fn a_prompt_opened_while_panic_runs_is_reached() {
        let dir = private_dir();
        let late = Mutex::new(None);
        let r = perform(
            Mode::Wipe,
            Host {
                login: &client(""),
                user: None,
                flush: &|_| {
                    thread::sleep(Duration::from_millis(300));
                    let endpoint = Endpoint::bind(dir.path())?;
                    *late.lock().unwrap() = Some(prompt(endpoint, TIMEOUT));
                    Ok(Agent::NotRunning)
                },
                system: None,
                listed: None,
            },
            || Ok(dir.path().into()),
            TIMEOUT,
        );
        let cancelled = late.into_inner().unwrap().unwrap().join().unwrap();
        assert!(cancelled, "{r}");
        assert_eq!(
            r["confirmed"],
            serde_json::json!([std::process::id()]),
            "{r}"
        );
    }

    #[test]
    fn every_queued_request_is_acknowledged() {
        let dir = private_dir();
        let endpoint = Endpoint::bind(dir.path()).unwrap();
        let mut waiting: Vec<_> = (0..10)
            .map(|_| UnixStream::connect(&endpoint.path).unwrap())
            .collect();
        assert!(prompt(endpoint, TIMEOUT).join().unwrap());
        for (number, peer) in waiting.iter_mut().enumerate() {
            let mut byte = [0];
            peer.read_exact(&mut byte)
                .unwrap_or_else(|e| panic!("request {number}: {e}"));
            assert_eq!(byte, [ACK]);
        }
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
        let script = format!(
            r#"echo "$*" >>'{}'; [ "$1" != list-sessions ] || echo '[]'"#,
            log.display()
        );
        let r = perform(
            Mode::LockOnly,
            Host {
                login: &client(&script),
                user: None,
                flush: &|_| panic!("unexpected gpg-agent request"),
                system: None,
                listed: None,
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
list-sessions) echo '[{{"session":"4","uid":1000,"class":"user"}},{{"session":"c2","uid":1000,"class":"manager"}},{{"session":"7","uid":1001,"class":"user"}},{{"session":"9","uid":1000,"class":"user"}}]' ;;
show-session) echo "show $2 $3" >>'{0}.queries'
    printf 'Type=wayland\nState=active\nLockedHint={locked}\n\nType=tty\nState=online\nLockedHint=no\n' ;;
*) echo "$*" >>'{0}' ;;
esac"#,
            log.display()
        )
    }
    fn lock_as(user: u32, script: &str) -> serde_json::Value {
        let host = Host {
            login: &client(script),
            user: Some(user),
            flush: &no_agent,
            system: None,
            listed: None,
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
    fn a_failed_state_query_does_not_withdraw_an_accepted_lock() {
        let dir = private_dir();
        let log = dir.path().join("calls");
        let script = desk(&log, "yes").replace("show-session)", "show-session) exit 1 ;;\nunused)");
        let r = lock_as(1000, &script);
        assert_eq!(r["lock_accepted"], true, "{r}");
        assert_eq!(r["lock_confirmed"], false);
        assert_eq!(fs::read_to_string(log).unwrap(), "lock-session 4 9\n");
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
                system: None,
                listed: None,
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
    // A copy of the shell stands for a program of this project, so no other process matches.
    fn blocked(dir: &Path, program: &str, args: &[&str]) -> (std::process::Child, PathBuf) {
        let exe = dir.join(program);
        fs::copy("/bin/sh", &exe).unwrap();
        // Written once: rewriting it could empty the script under a shell that just opened it.
        if !dir.join("grid").exists() {
            fs::write(dir.join("grid"), "read line\n").unwrap();
        }
        // A fork in another test can hold the copy open for writing for a moment.
        let child = loop {
            match Command::new(&exe)
                .args(args)
                .current_dir(dir)
                .stdin(Stdio::piped())
                .spawn()
            {
                Err(e) if e.raw_os_error() == Some(Errno::TXTBSY.raw_os_error()) => {
                    thread::sleep(Duration::from_millis(10));
                }
                child => break child.unwrap(),
            }
        };
        // The arguments appear in /proc shortly after spawn has returned.
        let cmdline = format!("/proc/{}/cmdline", child.id());
        while fs::read(&cmdline).unwrap().is_empty() {
            thread::sleep(Duration::from_millis(1));
        }
        (child, fs::canonicalize(exe).unwrap())
    }

    #[test]
    fn root_ends_agents_and_silent_prompts_of_other_accounts() {
        use std::os::unix::process::ExitStatusExt;
        let dir = private_dir();
        let run_user = private_dir();
        let (mut grid, grid_exe) = blocked(dir.path(), "tool", &["grid", "setup"]);
        let mut guard = Command::new(&grid_exe)
            .args(["grid", "guard"])
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut agent, agent_exe) = blocked(dir.path(), "agent", &["grid"]);
        let (mut bystander, _) = blocked(dir.path(), "other", &["grid"]);
        let host = Host {
            login: &client(""),
            user: None,
            flush: &no_agent,
            listed: None,
            system: Some(System {
                own: u32::MAX,
                run_user: run_user.path().into(),
                proc: "/proc".into(),
                grid: grid_exe,
                agent: agent_exe,
            }),
        };
        // Root without a session has no runtime directory of its own.
        let absent = dir.path().join("absent");
        let r = perform(
            Mode::Wipe,
            host,
            || private(&absent).map(|()| absent.clone()).context("runtime"),
            TIMEOUT,
        );
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["ended"], serde_json::json!([grid.id()]));
        let counts = &r["users"][geteuid().as_raw().to_string()];
        assert_eq!(counts["grid_ended"], 1, "{r}");
        assert_eq!(counts["gpg_agents_ended"], 1, "{r}");
        assert_eq!(grid.wait().unwrap().signal(), Some(15));
        assert_eq!(agent.wait().unwrap().signal(), Some(1));
        assert!(bystander.try_wait().unwrap().is_none());
        assert!(
            guard.try_wait().unwrap().is_none(),
            "the guard must survive"
        );
        guard.kill().unwrap();
        guard.wait().unwrap();
        bystander.kill().unwrap();
        bystander.wait().unwrap();
    }

    #[test]
    fn a_process_that_is_not_the_identified_one_is_not_signalled() {
        let dir = private_dir();
        let (mut child, _) = blocked(dir.path(), "tool", &["grid"]);
        let mut target = Target::read(Path::new("/proc"), child.id()).unwrap();
        target.started += 1;
        assert!(end(Path::new("/proc"), &target, &[Signal::TERM]).is_err());
        assert!(child.try_wait().unwrap().is_none());
        target.started -= 1;
        end(Path::new("/proc"), &target, &[Signal::TERM]).unwrap();
        assert!(child.wait().unwrap().code().is_none());
    }

    #[test]
    fn a_prompt_with_its_own_runtime_directory_is_found_by_its_socket() {
        use std::os::unix::fs::DirBuilderExt;
        let base = private_dir();
        let elsewhere = base.path().join("with space/tungral");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&elsewhere)
            .unwrap();
        let _endpoint = Endpoint::bind(&elsewhere).unwrap();
        let pid = std::process::id();
        let proc = private_dir();
        fs::create_dir_all(proc.path().join("net")).unwrap();
        fs::create_dir_all(proc.path().join(pid.to_string())).unwrap();
        let uid = geteuid().as_raw();
        fs::write(
            proc.path().join(pid.to_string()).join("status"),
            format!("Name:\ttest\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        let socket = elsewhere.join(format!("grid-{pid}.sock"));
        fs::write(
            proc.path().join("net/unix"),
            format!(
                "Num RefCount Protocol Flags Type St Inode Path\n\
                 0: 00000002 00000000 00010000 0001 01    42 {}\n",
                socket.display()
            ),
        )
        .unwrap();
        let own = private_dir();
        let ask = |user: u32| {
            let host = Host {
                login: &client(""),
                user: Some(user),
                flush: &no_agent,
                system: None,
                listed: Some(proc.path().into()),
            };
            perform(Mode::Request, host, || Ok(own.path().into()), TIMEOUT)
        };
        assert_eq!(ask(uid)["requested"], serde_json::json!([pid]));
        assert_eq!(ask(uid + 1)["requested"], serde_json::json!([]));
    }

    #[test]
    fn one_account_cannot_crowd_out_listed_prompts() {
        use std::os::unix::{fs::DirBuilderExt, net::UnixListener};
        let base = private_dir();
        let dir = base.path().join("tungral");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let proc = private_dir();
        fs::create_dir(proc.path().join("net")).unwrap();
        let uid = geteuid().as_raw();
        let mut table = String::from("Num RefCount Protocol Flags Type St Inode Path\n");
        let mut sockets = Vec::new();
        for pid in 1000..1000 + SOCKETS as u32 + 8 {
            let socket = dir.join(format!("grid-{pid}.sock"));
            sockets.push(UnixListener::bind(&socket).unwrap());
            fs::create_dir(proc.path().join(pid.to_string())).unwrap();
            fs::write(
                proc.path().join(pid.to_string()).join("status"),
                format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
            table.push_str(&format!(
                "0: 00000002 00000000 00010000 0001 01 42 {}\n",
                socket.display()
            ));
        }
        fs::write(proc.path().join("net/unix"), table).unwrap();
        let listed = |pending: &mut Vec<Pending>| {
            let mut unreached = Vec::new();
            listeners(proc.path(), None, pending, &mut unreached, &|_| ()).unwrap();
            unreached
        };
        let mut pending = Vec::new();
        let unreached = listed(&mut pending);
        assert_eq!(pending.len(), SOCKETS);
        assert_eq!(unreached, [format!("Too many Grid sockets of UID {uid}")]);
        // Another account that is at its limit, also with one of these PIDs as a file name,
        // takes nothing from this one.
        let mut pending: Vec<Pending> = (1000..1000 + SOCKETS as u32)
            .map(|pid| Pending {
                pid,
                uid: uid + 1,
                path: dir.join("absent"),
                socket: None,
                dispatched: false,
            })
            .collect();
        listed(&mut pending);
        assert_eq!(pending.iter().filter(|p| p.uid == uid).count(), SOCKETS);
    }

    #[test]
    fn a_foreign_runtime_directory_is_not_read() {
        let dir = private_dir();
        let _endpoint = Endpoint::bind(dir.path()).unwrap();
        let mut pending = Vec::new();
        assert!(prompts(dir.path(), geteuid().as_raw() + 1, &mut pending).is_err());
        assert!(pending.is_empty());
        prompts(dir.path(), geteuid().as_raw(), &mut pending).unwrap();
        assert_eq!(pending.len(), 1);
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
            connected(&stream, u32::MAX, geteuid().as_raw())
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        let mut pending = Pending {
            pid: std::process::id(),
            uid: geteuid().as_raw(),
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
