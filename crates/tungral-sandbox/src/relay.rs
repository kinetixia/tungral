// SPDX-License-Identifier: MPL-2.0
//! The launcher side. Only pipes and `/dev/null` are handed to the unit. Every other
//! standard stream is copied through a pipe, and output to a terminal is escaped.

use anyhow::{Context, Result};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{FileType, OFlags, SeekFrom, fcntl_getfl, fcntl_setfl, fstat, makedev, seek},
    io::Errno,
    net::{SendFlags, send},
    process::{Pid, PidfdFlags, getpgrp, pidfd_open},
    termios::{isatty, tcgetpgrp},
};
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
    flag, low_level,
};
use std::{
    io::{self, PipeReader, PipeWriter},
    os::{fd::BorrowedFd, unix::net::UnixStream},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tungral_kernel::visible::escape;

const CHUNK: usize = 4096;
// Output still in the pipes after the unit has ended. A writer that outlives it cannot
// keep the launcher waiting.
const IDLE: Duration = Duration::from_millis(500);
const TAIL: usize = 4 << 20;

pub struct Signals {
    wake: UnixStream,
    caught: Arc<AtomicUsize>,
}
impl Signals {
    pub fn register() -> Result<Self> {
        let (wake, sender) = UnixStream::pair()?;
        let caught = Arc::new(AtomicUsize::new(0));
        for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            // Actions run in this order, so the number is stored before the wake-up.
            flag::register_usize(signal, Arc::clone(&caught), signal as usize)?;
            low_level::pipe::register(signal, sender.try_clone()?)?;
        }
        Ok(Self { wake, caught })
    }

    pub fn caught(&self) -> Option<i32> {
        let signal = self.caught.load(Ordering::SeqCst);
        i32::try_from(signal).ok().filter(|signal| *signal != 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// A pipe or `/dev/null`: nothing to truncate, reread or control.
    Direct,
    Terminal,
    File,
    Socket,
    Device,
}

pub fn classify(fd: BorrowedFd<'_>) -> Result<Stream> {
    if isatty(fd) {
        return Ok(Stream::Terminal);
    }
    let stat = fstat(fd).context("Cannot inspect a standard stream")?;
    Ok(match FileType::from_raw_mode(stat.st_mode) {
        FileType::Fifo => Stream::Direct,
        FileType::CharacterDevice if stat.st_rdev == makedev(1, 3) => Stream::Direct,
        FileType::CharacterDevice => Stream::Device,
        FileType::Socket => Stream::Socket,
        _ => Stream::File,
    })
}

/// Whether two streams lead to the same place in the same way.
pub fn same(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> Result<bool> {
    let (x, y) = (fstat(a)?, fstat(b)?);
    Ok((x.st_dev, x.st_ino) == (y.st_dev, y.st_ino) && fcntl_getfl(a)? == fcntl_getfl(b)?)
}

pub enum End {
    Exited(ExitStatus),
    Signal(i32),
    /// Nothing reads the launcher's output any more.
    ReaderGone,
}

pub struct Output<'a> {
    source: Option<PipeReader>,
    screen: BorrowedFd<'a>,
    kind: Stream,
    buffer: [u8; CHUNK],
    held: usize,
}
impl<'a> Output<'a> {
    pub fn new(source: PipeReader, screen: BorrowedFd<'a>, kind: Stream) -> Self {
        Self {
            source: Some(source),
            screen,
            kind,
            buffer: [0; CHUNK],
            held: 0,
        }
    }

    /// Copy one read to the screen. Returns the number of bytes taken from the pipe.
    fn copy(&mut self, signals: &Signals) -> Result<Option<usize>> {
        let Some(source) = &self.source else {
            return Ok(Some(0));
        };
        let read = match rustix::io::read(source, &mut self.buffer[self.held..]) {
            Ok(read) => read,
            Err(Errno::INTR | Errno::AGAIN) => return Ok(Some(0)),
            Err(e) => return Err(io::Error::from(e)).context("Cannot read sandbox output"),
        };
        let filled = self.held + read;
        if read == 0 {
            self.source = None;
        }
        if self.kind != Stream::Terminal {
            let sent = write(self.screen, &self.buffer[..filled], self.kind, signals)?;
            return Ok(sent.then_some(read));
        }
        let mut text = Vec::new();
        self.held = escape(&self.buffer[..filled], read == 0, &mut text);
        self.buffer.copy_within(filled - self.held..filled, 0);
        Ok(write(self.screen, &text, self.kind, signals)?.then_some(read))
    }
}

/// `false` if the reader is gone. A caught signal ends the wait.
fn write(screen: BorrowedFd<'_>, mut text: &[u8], kind: Stream, signals: &Signals) -> Result<bool> {
    // Small pieces keep a slow terminal or device from holding back a signal.
    let piece = if kind == Stream::File { CHUNK } else { 256 };
    while !text.is_empty() && signals.caught().is_none() {
        let mut fds = [
            PollFd::new(&signals.wake, PollFlags::IN),
            PollFd::from_borrowed_fd(screen, PollFlags::OUT),
        ];
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e)).context("Cannot wait for the terminal"),
        }
        if fds[1].revents().is_empty() {
            continue;
        }
        let written = if kind == Stream::Socket {
            send(screen, text, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)
        } else {
            rustix::io::write(screen, &text[..text.len().min(piece)])
        };
        match written {
            Ok(written) => text = &text[written..],
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(Errno::PIPE | Errno::CONNRESET) => return Ok(false),
            Err(Errno::IO) if kind == Stream::Terminal => return Ok(false),
            Err(e) => return Err(io::Error::from(e)).context("Cannot write the sandbox output"),
        }
    }
    Ok(true)
}

pub struct Input<'a> {
    origin: BorrowedFd<'a>,
    sink: Option<PipeWriter>,
    pending: Vec<u8>,
    /// For a regular file: what the program left unread is given back to it.
    unread: Option<PipeReader>,
}
impl<'a> Input<'a> {
    /// Returns the end of the pipe for the program as well.
    pub fn new(origin: BorrowedFd<'a>, kind: Stream) -> Result<(Self, PipeReader)> {
        let (source, sink) = io::pipe()?;
        fcntl_setfl(&sink, fcntl_getfl(&sink)? | OFlags::NONBLOCK)?;
        let unread = (kind == Stream::File)
            .then(|| source.try_clone())
            .transpose()?;
        let input = Self {
            origin,
            sink: Some(sink),
            pending: Vec::new(),
            unread,
        };
        Ok((input, source))
    }

    // Reading a terminal from a background job would stop the launcher.
    fn foreground(&self) -> bool {
        !matches!(tcgetpgrp(self.origin), Ok(group) if group != getpgrp())
    }

    /// End the program's input, keeping what was read and not delivered.
    fn close(&mut self) {
        self.sink = None;
    }

    fn read(&mut self) {
        let mut buffer = [0; CHUNK];
        match rustix::io::read(self.origin, &mut buffer) {
            Ok(0) => self.close(),
            Ok(read) => self.pending.extend_from_slice(&buffer[..read]),
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(_) => self.close(),
        }
    }

    fn deliver(&mut self) {
        let Some(sink) = &self.sink else { return };
        if self.pending.is_empty() {
            return;
        }
        match rustix::io::write(sink, &self.pending) {
            Ok(written) => {
                self.pending.drain(..written);
            }
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(_) => self.close(),
        }
    }
}
impl Drop for Input<'_> {
    fn drop(&mut self) {
        let Some(pipe) = &self.unread else { return };
        let left = rustix::io::ioctl_fionread(pipe).unwrap_or(0) + self.pending.len() as u64;
        if let Ok(left) = i64::try_from(left) {
            // The descriptor is shared with the caller, who reads on from here.
            let _ = seek(self.origin, SeekFrom::Current(-left));
        }
    }
}

/// Wait for the child while copying its relayed streams.
pub fn relay(
    child: &mut Child,
    mut input: Option<Input<'_>>,
    mut outputs: Vec<Output<'_>>,
    signals: &Signals,
) -> Result<End> {
    let pidfd = pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
    let mut status = None;
    let mut tail = 0;
    let mut active = Instant::now();
    loop {
        if let Some(signal) = signals.caught() {
            return Ok(End::Signal(signal));
        }
        if let Some(status) = status
            && (outputs.iter().all(|o| o.source.is_none())
                || active.elapsed() >= IDLE
                || tail >= TAIL)
        {
            return Ok(End::Exited(status));
        }
        let mut timeout = status.map(|_| IDLE);
        let mut fds = vec![PollFd::new(&signals.wake, PollFlags::IN)];
        if status.is_none() {
            fds.push(PollFd::new(&pidfd, PollFlags::IN));
        }
        let first_output = fds.len();
        for output in &outputs {
            // No requested events: a closed reader or a hung-up terminal is still reported.
            fds.push(PollFd::from_borrowed_fd(output.screen, PollFlags::empty()));
            if let Some(source) = &output.source {
                fds.push(PollFd::new(source, PollFlags::IN));
            }
        }
        let mut reading = false;
        let input_slot = fds.len();
        if let Some(input) = &input
            && let Some(sink) = &input.sink
            && status.is_none()
        {
            if !input.pending.is_empty() {
                fds.push(PollFd::new(sink, PollFlags::OUT));
            } else if input.foreground() {
                reading = true;
                fds.push(PollFd::from_borrowed_fd(input.origin, PollFlags::IN));
            } else {
                timeout = timeout.or(Some(Duration::from_millis(200)));
            }
        }
        let timeout = timeout.map(Timespec::try_from).transpose()?;
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e)).context("Cannot wait for the sandbox"),
        }
        let ready: Vec<PollFlags> = fds.iter().map(PollFd::revents).collect();
        drop(fds);

        let exited = status.is_none() && !ready[1].is_empty();
        let mut slot = first_output;
        for output in &mut outputs {
            let screen = ready[slot];
            slot += 1;
            if screen.intersects(PollFlags::ERR | PollFlags::HUP) {
                return Ok(End::ReaderGone);
            }
            if output.source.is_none() {
                continue;
            }
            let readable = !ready[slot].is_empty();
            slot += 1;
            if !readable {
                continue;
            }
            let Some(read) = output.copy(signals)? else {
                return Ok(End::ReaderGone);
            };
            active = Instant::now();
            if status.is_some() {
                tail += read;
            }
        }
        if let Some(input) = &mut input
            && ready.get(input_slot).is_some_and(|r| !r.is_empty())
        {
            if reading {
                input.read();
            }
            input.deliver();
        }
        if exited {
            status = Some(child.wait()?);
            active = Instant::now();
        }
    }
}

/// Stop the unit and wait briefly for `systemd-run` to notice.
pub fn stop(unit: &str, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // The unit may not exist yet, so ask again while its client is still running.
        let stopping = Command::new("/usr/bin/systemctl")
            .args(["--user", "stop", "--quiet", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if let Ok(mut stopping) = stopping {
            wait_until(&mut stopping, deadline);
        }
        if wait_until(
            child,
            deadline.min(Instant::now() + Duration::from_millis(200)),
        ) || Instant::now() >= deadline
        {
            break;
        }
    }
    // The supervisor in the unit ends the sandbox when the launcher is gone.
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_until(child: &mut Child, deadline: Instant) -> bool {
    loop {
        if !matches!(child.try_wait(), Ok(None)) {
            return true;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::fd::AsFd, process::Stdio};

    // Run a shell script with its output relayed into a pipe that stands for the terminal.
    fn run(script: &str, keep_reader: bool) -> (End, Vec<u8>) {
        let (wake, _sender) = UnixStream::pair().unwrap();
        let signals = Signals {
            wake,
            caught: Arc::default(),
        };
        let (source, sink) = io::pipe().unwrap();
        let (mut shown, screen) = io::pipe().unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).stdout(sink);
        let mut child = command.spawn().unwrap();
        drop(command);
        let reader = keep_reader.then(|| {
            std::thread::spawn(move || {
                let mut text = Vec::new();
                shown.read_to_end(&mut text).unwrap();
                text
            })
        });
        let outputs = vec![Output::new(source, screen.as_fd(), Stream::Terminal)];
        let end = relay(&mut child, None, outputs, &signals).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        drop(screen);
        (end, reader.map_or_else(Vec::new, |r| r.join().unwrap()))
    }

    #[test]
    fn output_is_escaped_and_the_tail_is_kept() {
        let (end, shown) = run(
            r"printf '\033]52;c;eA==\007'; head -c 300000 /dev/zero | tr '\0' a; printf end; exit 7",
            true,
        );
        assert!(matches!(end, End::Exited(status) if status.code() == Some(7)));
        assert!(shown.starts_with(b"\\x1b]52;c;eA==\\x07aaa") && shown.ends_with(b"aaaend"));
        assert_eq!(shown.len(), 300_000 + b"\\x1b]52;c;eA==\\x07end".len());
    }

    #[test]
    fn an_open_pipe_does_not_keep_the_relay() {
        let begin = Instant::now();
        let (end, shown) = run("sleep 30 & printf '%s' $!; exit 0", true);
        assert!(matches!(end, End::Exited(_)));
        assert!(begin.elapsed() < Duration::from_secs(10));
        let pid: i32 = String::from_utf8(shown).unwrap().parse().unwrap();
        rustix::process::kill_process(Pid::from_raw(pid).unwrap(), rustix::process::Signal::KILL)
            .unwrap();
    }

    #[test]
    fn pipes_and_null_are_the_only_direct_streams() {
        let (read, write) = io::pipe().unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let zero = std::fs::File::open("/dev/zero").unwrap();
        let file = tempfile::tempfile().unwrap();
        let (socket, _peer) = UnixStream::pair().unwrap();
        assert_eq!(classify(read.as_fd()).unwrap(), Stream::Direct);
        assert_eq!(classify(write.as_fd()).unwrap(), Stream::Direct);
        assert_eq!(classify(null.as_fd()).unwrap(), Stream::Direct);
        assert_eq!(classify(zero.as_fd()).unwrap(), Stream::Device);
        assert_eq!(classify(file.as_fd()).unwrap(), Stream::File);
        assert_eq!(classify(socket.as_fd()).unwrap(), Stream::Socket);
    }

    // The program reads three bytes of a file and leaves the rest to the caller.
    #[test]
    fn unread_file_input_is_given_back() {
        use std::io::{Seek, Write};
        let (wake, _sender) = UnixStream::pair().unwrap();
        let signals = Signals {
            wake,
            caught: Arc::default(),
        };
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&vec![b'x'; 1 << 20]).unwrap();
        file.rewind().unwrap();
        let (input, source) = Input::new(file.as_fd(), Stream::File).unwrap();
        let mut command = Command::new("/usr/bin/head");
        command
            .args(["-c", "3"])
            .stdin(source)
            .stdout(Stdio::null());
        let mut child = command.spawn().unwrap();
        drop(command);
        relay(&mut child, Some(input), Vec::new(), &signals).unwrap();
        assert_eq!(file.stream_position().unwrap(), 3);
    }

    #[test]
    fn a_lost_reader_ends_the_relay() {
        let begin = Instant::now();
        let (end, _) = run("exec sleep 30", false);
        assert!(matches!(end, End::ReaderGone));
        assert!(begin.elapsed() < Duration::from_secs(10));
    }
}
