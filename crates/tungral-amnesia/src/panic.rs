// SPDX-License-Identifier: MPL-2.0
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt::socket_peercred},
    process::geteuid,
};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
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

// An authenticated connection requests cancellation. No secrets cross this socket.
pub struct Endpoint {
    listener: UnixListener,
    path: PathBuf,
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

    pub fn wait_input(&self, tty: &fs::File, wipe: impl FnOnce()) -> Result<()> {
        let mut fds = [
            PollFd::new(&self.listener, PollFlags::IN),
            PollFd::new(tty, PollFlags::IN),
        ];
        loop {
            poll(&mut fds, None)?;
            if fds[0].revents().contains(PollFlags::IN) {
                let (mut peer, _) = self.listener.accept()?;
                // An unauthorized connection must not cancel an active prompt.
                if !socket_peercred(&peer).is_ok_and(|cred| cred.uid == geteuid()) {
                    continue;
                }
                wipe();
                // A request without confirmation may have disconnected already.
                let _ = peer.write_all(&[ACK]);
                bail!("Grid entry cancelled and cleared");
            }
            ensure!(
                fds[1].revents().contains(PollFlags::IN),
                "Terminal disconnected"
            );
            return Ok(());
        }
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn connect(path: &Path, pid: u32) -> Result<UnixStream> {
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    let cred = socket_peercred(&fd)?;
    ensure!(
        cred.uid == geteuid() && cred.pid.as_raw_pid() as u32 == pid,
        "Grid peer mismatch"
    );
    Ok(fd.into())
}

#[derive(Default, Debug)]
struct Report {
    requested: Vec<u32>,
    acknowledged: Vec<u32>,
    failed: Vec<u32>,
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
        if !entry.file_type()?.is_socket() {
            continue;
        }
        match connect(&entry.path(), pid) {
            Ok(peer) => {
                report.requested.push(pid);
                if confirm {
                    pending.push((pid, peer));
                }
            }
            Err(e) => {
                eprintln!("Grid {pid}: {e}");
                report.failed.push(pid);
            }
        }
    }
    while !pending.is_empty() {
        pending.retain_mut(|(pid, peer)| {
            let mut byte = [0];
            match peer.read(&mut byte) {
                Ok(1) if byte[0] == ACK => report.acknowledged.push(*pid),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    return true;
                }
                _ => report.failed.push(*pid),
            }
            false
        });
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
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
    serde_json::json!({
        "ok":locked.is_ok() && grid.is_ok() && report.failed.is_empty(),
        "lock_accepted":locked.is_ok(),
        "lock_error":locked.err().map(|e|format!("{e:#}")),
        "grid_error":grid.err().map(|e|format!("{e:#}")),
        "mode":match mode {Mode::LockOnly=>"lock-only",Mode::Request=>"request",Mode::Wipe=>"wipe"},
        "requested":report.requested, "confirmed":report.acknowledged, "unconfirmed":report.failed
    })
}

pub fn run(mode: Mode) -> Result<()> {
    let report = perform(mode, Command::new("/usr/bin/loginctl"), runtime, TIMEOUT);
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
}
