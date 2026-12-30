// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
pub mod decoy;
mod guard;
mod output;

use anyhow::{Context, Result, anyhow, bail, ensure};
use guard::Guard;
pub use guard::run as guard;
use memmap2::{Advice, MmapMut};
use rand::seq::SliceRandom;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios},
};
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM},
    flag, low_level,
};
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::net::UnixStream,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tungral_amnesia::panic::{Cancellation, Endpoint, flush_agent};
use zeroize::{Zeroize, Zeroizing};

const ENTRY_CAPACITY: usize = 256;
const AGENT_LIMIT: Duration = Duration::from_secs(3);
// A terminal sends a key sequence at once. A pasted block can arrive in parts.
const SEQUENCE_GAP: Duration = Duration::from_millis(100);
const PASTE_GAP: Duration = Duration::from_secs(1);

// A dedicated, non-resizing mapping holds both entries during confirmation.
struct Secrets(MmapMut);
impl Secrets {
    fn new() -> Result<Self> {
        let page = MmapMut::map_anon(ENTRY_CAPACITY * 2)?;
        page.lock()
            .context("Cannot lock Grid memory. Check the locked memory limit")?;
        page.advise(Advice::DontDump)?;
        Ok(Self(page))
    }
    fn wipe(&mut self) {
        self.0[..].zeroize();
    }
}
impl Drop for Secrets {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Holds back terminating signals until the terminal, the buffers and the agent are clean.
struct Signals {
    wake: UnixStream,
    caught: Arc<AtomicUsize>,
}
impl Signals {
    fn register() -> Result<Self> {
        let (wake, sender) = UnixStream::pair()?;
        let caught = Arc::new(AtomicUsize::new(0));
        for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            // Actions run in this order, so the number is stored before the wake-up.
            flag::register_usize(signal, Arc::clone(&caught), signal as usize)?;
            low_level::pipe::register(signal, sender.try_clone()?)?;
        }
        Ok(Self { wake, caught })
    }

    fn caught(&self) -> Option<i32> {
        let signal = self.caught.load(Ordering::SeqCst);
        i32::try_from(signal).ok().filter(|signal| *signal != 0)
    }

    /// Terminate by the caught signal, so the exit status shows it.
    fn raise(&self) -> Result<()> {
        if let Some(signal) = self.caught() {
            low_level::emulate_default_handler(signal)?;
        }
        Ok(())
    }

    /// Wait until `fd` is ready or `timeout` passes. Fails once a signal or a request to stop
    /// at `endpoint` has arrived.
    fn wait(
        &self,
        endpoint: &Endpoint,
        fd: Option<(BorrowedFd<'_>, PollFlags)>,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let mut fds = vec![
            PollFd::new(&self.wake, PollFlags::IN),
            PollFd::from_borrowed_fd(endpoint.as_fd(), PollFlags::IN),
        ];
        if let Some((fd, events)) = fd {
            fds.push(PollFd::from_borrowed_fd(fd, events));
        }
        let timeout = timeout.map(Timespec::try_from).transpose()?;
        loop {
            match poll(&mut fds, timeout.as_ref()) {
                Err(Errno::INTR) => continue,
                result => {
                    result?;
                }
            }
            ensure!(fds[0].revents().is_empty(), "Grid interrupted by a signal");
            if !fds[1].revents().is_empty() {
                if let Some(requests) = endpoint.cancellation()? {
                    return Err(Cancelled(requests).into());
                }
                // Another account's connection. The wait goes on.
                if fds.iter().skip(2).all(|fd| fd.revents().is_empty()) {
                    continue;
                }
            }
            return Ok(());
        }
    }
}

/// A request to stop that arrived while GPG was to get or already had the passphrase. It is
/// answered only after GPG has ended and the agent cache is clear.
#[derive(Debug)]
struct Cancelled(Cancellation);
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Grid decryption cancelled. GPG was ended")
    }
}
impl std::error::Error for Cancelled {}

// Prompts use stderr. A terminal that has hung up must not turn cleanup into a panic.
fn show(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

struct Terminal<'g>(File, Termios, &'g Guard);
impl<'g> Terminal<'g> {
    fn open(guard: &'g Guard) -> Result<Self> {
        ensure!(
            io::stderr().is_terminal() && io::stdin().is_terminal(),
            "A terminal is required"
        );
        let tty = File::open("/dev/tty")?;
        let original = termios::tcgetattr(&tty)?;
        let mut settings = original.clone();
        settings
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::ECHONL);
        settings.special_codes[SpecialCodeIndex::VMIN] = 1;
        settings.special_codes[SpecialCodeIndex::VTIME] = 0;
        guard.tell("screen")?;
        termios::tcsetattr(&tty, OptionalActions::Flush, &settings)?;
        // The alternate screen keeps the layouts out of the scrollback.
        show("\x1b[?1049h");
        Ok(Self(tty, original, guard))
    }
}
impl Drop for Terminal<'_> {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(&self.0, OptionalActions::Flush, &self.1);
        // Clear first for terminals without an alternate screen. History is never erased.
        show("\x1b[2J\x1b[H\x1b[?1049l");
        let _ = self.2.tell("normal");
    }
}

fn layout() -> Vec<u8> {
    let mut cells: Vec<_> = (32u8..=126).collect();
    cells.shuffle(&mut rand::rng());
    cells
}

fn draw(cells: &[u8], repeat: bool, rejected: Option<usize>) -> io::Result<()> {
    let mut screen = io::stderr().lock();
    writeln!(screen, "\x1b[2J\x1b[H    0 1 2 3 4 5 6 7 8 9")?;
    for (i, row) in cells.chunks(10).enumerate() {
        write!(screen, "{i} |")?;
        for ch in row {
            write!(screen, " {}", if *ch == 32 { '␣' } else { *ch as char })?;
        }
        writeln!(screen)?;
    }
    if repeat {
        writeln!(screen, "Repeat entry.")?;
    }
    if let Some(len) = rejected {
        writeln!(screen, "Code not accepted. Characters entered: {len}.")?;
    }
    writeln!(screen, "Only printable ASCII characters can be entered.")?;
    write!(screen, "Row and column, - to undo, Enter to finish: ")
}

/// Everything an entry holds, so that one cancellation request clears all of it.
struct Entry<'a> {
    tty: &'a File,
    endpoint: &'a Endpoint,
    interrupt: &'a UnixStream,
    secret: &'a mut Secrets,
    cells: Zeroizing<Vec<u8>>,
    pos: Zeroizing<[u8; 2]>,
    key: Zeroizing<[u8; 1]>,
}

impl<'a> Entry<'a> {
    fn new(
        terminal: &'a Terminal<'_>,
        endpoint: &'a Endpoint,
        signals: &'a Signals,
        secret: &'a mut Secrets,
    ) -> Self {
        Self {
            tty: &terminal.0,
            endpoint,
            interrupt: &signals.wake,
            secret,
            cells: Zeroizing::new(Vec::new()),
            pos: Zeroizing::new([0; 2]),
            key: Zeroizing::new([0]),
        }
    }

    /// The next byte, or None if `timeout` passes.
    fn key(&mut self, timeout: Option<Duration>) -> Result<Option<u8>> {
        let Self {
            tty,
            endpoint,
            interrupt,
            secret,
            cells,
            pos,
            key,
        } = self;
        let ready = endpoint.wait_input(tty, interrupt, timeout, || {
            secret.wipe();
            cells.zeroize();
            pos.zeroize();
            key.zeroize();
        })?;
        if !ready {
            return Ok(None);
        }
        tty.read_exact(&mut **key)?;
        Ok(Some(key[0]))
    }
}

/// Consume what follows an ESC byte. False means that the ESC key itself was pressed.
fn skip_sequence(mut next: impl FnMut(Duration) -> Result<Option<u8>>) -> Result<bool> {
    let mut byte = next(SEQUENCE_GAP)?;
    // Alt with an arrow or function key sends a second ESC. Two bare ones still cancel.
    while byte == Some(27) {
        byte = next(SEQUENCE_GAP)?;
    }
    match byte {
        None | Some(3 | 4) => return Ok(false),
        Some(b'[') => {
            let mut byte = next(SEQUENCE_GAP)?;
            // The Linux console sends ESC [ [ A for F1.
            if byte == Some(b'[') {
                next(SEQUENCE_GAP)?;
                return Ok(true);
            }
            let (mut parameters, mut length) = ([0; 3], 0);
            while let Some(part @ 0x20..=0x3f) = byte {
                if let Some(slot) = parameters.get_mut(length) {
                    *slot = part;
                }
                length += 1;
                byte = next(SEQUENCE_GAP)?;
            }
            // A bracketed paste is dropped as a whole, its line ends included.
            if byte == Some(b'~') && length == 3 && parameters == *b"200" {
                let end = b"\x1b[201~";
                let mut matched = 0;
                while matched < end.len() {
                    let Some(byte) = next(PASTE_GAP)? else { break };
                    matched = if byte == end[matched] {
                        matched + 1
                    } else {
                        usize::from(byte == end[0])
                    };
                }
            }
        }
        Some(b'O') => {
            next(SEQUENCE_GAP)?;
        }
        Some(_) => {}
    }
    Ok(true)
}

fn read_grid(entry: &mut Entry, start: usize) -> Result<usize> {
    let mut len = 0;
    let mut rejected = false;
    loop {
        entry.cells = Zeroizing::new(layout());
        entry.pos.zeroize();
        draw(&entry.cells, start > 0, rejected.then_some(len))?;
        let mut count = 0usize;
        loop {
            match entry.key(None)?.context("No input")? {
                3 | 4 => bail!("Grid entry cancelled"),
                27 => ensure!(
                    skip_sequence(|gap| entry.key(Some(gap)))?,
                    "Grid entry cancelled"
                ),
                b'\r' | b'\n' => break,
                8 | 127 => count = count.saturating_sub(1),
                c => {
                    if count < 2 {
                        entry.pos[count] = c;
                    }
                    count = count.saturating_add(1);
                }
            }
        }
        if count == 0 && len > 0 {
            return Ok(len);
        }
        rejected = false;
        if count == 1 && entry.pos[0] == b'-' && len > 0 {
            len -= 1;
            entry.secret.0[start + len].zeroize();
        } else if count == 2
            && entry.pos.iter().all(u8::is_ascii_digit)
            && let Some(&ch) = entry.cells.get(usize::from(
                (entry.pos[0] - b'0') * 10 + entry.pos[1] - b'0',
            ))
        {
            ensure!(len < ENTRY_CAPACITY, "Maximum length is 256 characters");
            entry.secret.0[start + len] = ch;
            len += 1;
        } else {
            rejected = true;
        }
    }
}

pub fn setup() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    let signals = Signals::register()?;
    let result = confirm(&signals);
    signals.raise()?;
    result?;
    eprintln!("Entry confirmed. No data was saved.");
    Ok(())
}

fn start_guard() -> Result<Guard> {
    Guard::start(&File::options().read(true).write(true).open("/dev/tty")?)
}

fn confirm(signals: &Signals) -> Result<()> {
    let guard = start_guard()?;
    let terminal = Terminal::open(&guard)?;
    let endpoint = Endpoint::register()?;
    let mut secret = Secrets::new()?;
    let mut entry = Entry::new(&terminal, &endpoint, signals, &mut secret);
    let n = read_grid(&mut entry, 0)?;
    let m = read_grid(&mut entry, ENTRY_CAPACITY)?;
    ensure!(
        secret.0[..n] == secret.0[ENTRY_CAPACITY..ENTRY_CAPACITY + m],
        "Entries differ"
    );
    drop(terminal);
    guard.done()
}

fn clear_agent() -> Result<()> {
    flush_agent(Instant::now() + AGENT_LIMIT)?;
    Ok(())
}

/// Ask for the passphrase and hand it to the waiting GPG process.
fn hand_over(
    child: &mut Child,
    endpoint: &Endpoint,
    signals: &Signals,
    guard: &Guard,
) -> Result<()> {
    let mut pipe = child.stdin.take().context("Missing GPG input pipe")?;
    guard.tell(&format!("gpg {}", child.id()))?;
    let terminal = Terminal::open(guard)?;
    let mut secret = Secrets::new()?;
    let n = read_grid(
        &mut Entry::new(&terminal, endpoint, signals, &mut secret),
        0,
    )?;
    // GPG's messages belong on the normal screen.
    drop(terminal);
    // Another program may have unlocked the key while the entry was typed.
    clear_agent().context("Cannot clear the gpg-agent cache. Nothing was decrypted")?;
    if let Some(requests) = endpoint.cancellation()? {
        return Err(Cancelled(requests).into());
    }
    pipe.write_all(&secret.0[..n])?;
    pipe.write_all(b"\n")?;
    Ok(())
}

fn run_gpg(input: &Path, signals: &Signals, guard: &Guard) -> Result<()> {
    let mut command = Command::new("/usr/bin/gpg");
    command
        .args([
            "--batch",
            "--no-symkey-cache",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--decrypt",
            "--",
        ])
        .arg(input)
        .stdin(Stdio::piped());
    if io::stdout().is_terminal() {
        command.stdout(Stdio::piped());
    }
    // Start the reader before obtaining a secret so a fork cannot inherit it.
    let mut child = command.spawn()?;
    // Listens until GPG has ended, which holds the passphrase after the entry is over.
    let endpoint = Endpoint::register().inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    let result = hand_over(&mut child, &endpoint, signals, guard)
        .and_then(|()| output::relay(&mut child, &endpoint, signals));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    if let Err(e) = result {
        let Cancelled(requests) = e.downcast()?;
        // Unanswered if the cache stays, so that the request reports no confirmation.
        clear_agent().context("Grid decryption cancelled. The gpg-agent cache was not cleared")?;
        requests.acknowledge();
        bail!("Grid decryption cancelled. GPG was ended");
    }
    ensure!(status.success(), "GPG failed");
    Ok(())
}

/// Decrypt to stdout. No passphrase stays in gpg-agent, whatever the outcome.
pub fn decrypt(input: &Path) -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    ensure!(input.is_file(), "A GPG input file is required");
    let signals = Signals::register()?;
    // Started before any secret exists, so it cannot inherit one.
    let guard = start_guard()?;
    // A cached key would let a wrong passphrase appear to work.
    clear_agent().context("Cannot clear the gpg-agent cache. Nothing was decrypted")?;
    signals.raise()?;
    let result = run_gpg(input, &signals, &guard);
    let cleared =
        clear_agent().context("The gpg-agent cache was not cleared. Run gpgconf --kill gpg-agent");
    // Otherwise the guard tries once more when this process ends.
    if cleared.is_ok() {
        guard.done()?;
    }
    if signals.caught().is_some() {
        if let Err(e) = &cleared {
            let _ = writeln!(io::stderr(), "Error: {e:#}");
        }
        signals.raise()?;
    }
    match (result, cleared) {
        (Err(stopped), Err(uncleared)) => Err(anyhow!("{stopped:#}. {uncleared:#}")),
        (result, cleared) => result.and(cleared),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_printable() {
        let mut cells = super::layout();
        cells.sort_unstable();
        assert_eq!(cells, (32..=126).collect::<Vec<_>>());
    }
    #[test]
    fn secret_pages_are_locked_and_excluded_from_dumps() {
        let secret = super::Secrets::new().unwrap();
        let pointer = secret.0.as_ptr() as usize;
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut lines = maps.lines();
        let found=lines.any(|line|{
            let Some((lo,hi))=line.split_whitespace().next().and_then(|word|word.split_once('-')) else{return false;};
            matches!((usize::from_str_radix(lo,16),usize::from_str_radix(hi,16)),(Ok(lo),Ok(hi)) if (lo..hi).contains(&pointer))
        });
        assert!(found);
        let flags = lines.find(|line| line.starts_with("VmFlags:")).unwrap();
        for required in ["lo", "dd"] {
            assert!(
                flags.split_whitespace().any(|flag| flag == required),
                "{flags}"
            );
        }
    }
    // Returns the verdict and how many bytes of the input were consumed.
    fn skipped(input: &[u8]) -> (bool, usize) {
        let mut used = 0;
        let sequence = super::skip_sequence(|_| {
            let byte = input.get(used).copied();
            used += usize::from(byte.is_some());
            Ok(byte)
        });
        (sequence.unwrap(), used)
    }
    #[test]
    fn whole_key_sequences_are_consumed() {
        for sequence in [
            "[A",
            "[1;5C",
            "[15~",
            "OP",
            "[[A",
            "f",
            "\x1b[B",
            "[<0;12;7M",
            "[200~42\r\x03\x1b[20\x1b\x1b[201~",
        ] {
            let input = format!("{sequence}07");
            assert_eq!(
                skipped(input.as_bytes()),
                (true, sequence.len()),
                "{sequence:?}"
            );
        }
        // An unfinished sequence ends with the input.
        assert_eq!(skipped(b"[200~12"), (true, 7));
    }
    #[test]
    fn a_lone_escape_cancels() {
        for input in [b"".as_slice(), b"\x1b", b"\x03", b"\x04"] {
            assert_eq!(skipped(input), (false, input.len()), "{input:?}");
        }
    }
    #[test]
    fn clear_both_entries() {
        let mut s = super::Secrets::new().unwrap();
        s.0.fill(42);
        s.wipe();
        assert!(s.0.iter().all(|v| *v == 0));
    }
}
