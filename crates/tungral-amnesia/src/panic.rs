// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, bail, ensure};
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
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const ACK: u8 = 1;
const TIMEOUT: Duration = Duration::from_secs(5);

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
    pub fn wait_input(&self, tty: &fs::File, wipe: impl FnOnce()) -> Result<()> {
        let mut fds = [
            PollFd::new(&self.listener, PollFlags::IN),
            PollFd::new(tty, PollFlags::IN),
        ];
        loop {
            match poll(&mut fds, None) {
                Err(Errno::INTR) => continue,
                result => {
                    result?;
                }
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
                return Ok(());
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
                    eprintln!("Grid {}: {e}", peer.pid);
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

fn perform(
    mode: Mode,
    mut login: Command,
    directory: impl FnOnce() -> Result<PathBuf>,
    timeout: Duration,
) -> serde_json::Value {
    let deadline = Instant::now() + timeout;
    let lock = login.arg("lock-sessions").stdout(Stdio::null()).spawn();
    let mut report = Report::default();
    let grid = if mode == Mode::LockOnly {
        Ok(())
    } else {
        directory().and_then(|path| request(&path, deadline, mode == Mode::Wipe, &mut report))
    };
    let locked = (|| -> Result<()> {
        let mut child = lock.context("Cannot contact logind")?;
        loop {
            if let Some(rc) = child.try_wait()? {
                ensure!(rc.success(), "logind rejected the lock request");
                return Ok(());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("logind lock request timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    report.requested.sort_unstable();
    report.acknowledged.sort_unstable();
    report.failed.sort_unstable();
    report.stale.sort_unstable();
    serde_json::json!({
        "ok":locked.is_ok() && grid.is_ok() && report.failed.is_empty(),
        "lock_accepted":locked.is_ok(),
        "lock_error":locked.err().map(|e|format!("{e:#}")),
        "grid_error":grid.err().map(|e|format!("{e:#}")),
        "mode":match mode {Mode::LockOnly=>"lock-only",Mode::Request=>"request",Mode::Wipe=>"wipe"},
        "requested":report.requested, "confirmed":report.acknowledged, "unconfirmed":report.failed, "stale":report.stale
    })
}

pub fn report(mode: Mode) -> serde_json::Value {
    perform(mode, Command::new("/usr/bin/loginctl"), runtime, TIMEOUT)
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
    #[test]
    fn missing_ack_is_failure() {
        let dir = private_dir();
        let _endpoint = Endpoint::bind(dir.path()).unwrap();
        let r = perform(
            Mode::Wipe,
            Command::new("/usr/bin/true"),
            || Ok(dir.path().into()),
            Duration::from_millis(80),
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
            assert!(endpoint.wait_input(&tty, || secret.fill(0)).is_err());
            assert_eq!(secret, [0; 32]);
        });
        let r = perform(
            Mode::Wipe,
            Command::new("/usr/bin/false"),
            || Ok(dir.path().into()),
            TIMEOUT,
        );
        assert_eq!(r["ok"], false);
        assert_eq!(r["lock_accepted"], false);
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
        let mut mock = Command::new("/bin/sh");
        mock.args(["-c", r#"test "$0" = lock-sessions"#]);
        let r = perform(
            Mode::LockOnly,
            mock,
            || panic!("unexpected Grid request"),
            TIMEOUT,
        );
        assert_eq!(r["ok"], true);
        assert_eq!(r["requested"], serde_json::json!([]));
    }
    #[test]
    fn request_does_not_claim_confirmation() {
        let d = private_dir();
        let _endpoint = Endpoint::bind(d.path()).unwrap();
        let r = perform(
            Mode::Request,
            Command::new("/usr/bin/true"),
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
            Command::new("/usr/bin/true"),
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
        let err = endpoint
            .wait_input(&tty, || panic!("unexpected cancellation"))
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
                Command::new("/usr/bin/true"),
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
