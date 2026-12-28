// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
pub mod decoy;

use anyhow::{Context, Result, bail, ensure};
use memmap2::{Advice, MmapMut};
use rand::seq::SliceRandom;
use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use tungral_amnesia::panic::Endpoint;
use zeroize::{Zeroize, Zeroizing};

const ENTRY_CAPACITY: usize = 256;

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

struct Terminal(File, Termios);
impl Terminal {
    fn open() -> Result<Self> {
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
        termios::tcsetattr(&tty, OptionalActions::Flush, &settings)?;
        Ok(Self(tty, original))
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(&self.0, OptionalActions::Flush, &self.1);
        eprint!("\x1b[2J\x1b[H");
    }
}

fn layout() -> Vec<u8> {
    let mut cells: Vec<_> = (32u8..=126).collect();
    cells.shuffle(&mut rand::rng());
    cells
}

fn read_grid(
    tty: &mut Terminal,
    endpoint: &Endpoint,
    secret: &mut Secrets,
    start: usize,
) -> Result<usize> {
    let mut len = 0;
    loop {
        let mut cells = Zeroizing::new(layout());
        eprintln!("\x1b[2J\x1b[H    0 1 2 3 4 5 6 7 8 9");
        for (i, row) in cells.chunks(10).enumerate() {
            eprint!("{i} |");
            for ch in row {
                eprint!(" {}", if *ch == 32 { '␣' } else { *ch as char });
            }
            eprintln!();
        }
        if start > 0 {
            eprintln!("Repeat entry.");
        }
        eprint!("Row and column, - to undo, Enter to finish: ");
        let mut pos = Zeroizing::new([0u8; 2]);
        let mut count = 0usize;
        let mut key = Zeroizing::new([0u8]);
        loop {
            endpoint.wait_input(&tty.0, || {
                secret.wipe();
                cells.zeroize();
                pos.zeroize();
                key.zeroize();
            })?;
            tty.0.read_exact(&mut *key)?;
            match key[0] {
                3 | 4 | 27 => bail!("Grid entry cancelled"),
                b'\r' | b'\n' => break,
                8 | 127 => count = count.saturating_sub(1),
                c => {
                    if count < 2 {
                        pos[count] = c;
                    }
                    count = count.saturating_add(1);
                }
            }
        }
        if count == 0 && len > 0 {
            return Ok(len);
        }
        if count == 1 && pos[0] == b'-' && len > 0 {
            len -= 1;
            secret.0[start + len].zeroize();
        } else if count == 2 && pos.iter().all(u8::is_ascii_digit) {
            let index = usize::from((pos[0] - b'0') * 10 + pos[1] - b'0');
            if let Some(ch) = cells.get(index) {
                ensure!(len < ENTRY_CAPACITY, "Maximum length is 256 characters");
                secret.0[start + len] = *ch;
                len += 1;
            }
        }
    }
}

pub fn setup() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    let mut tty = Terminal::open()?;
    let endpoint = Endpoint::register()?;
    let mut secret = Secrets::new()?;
    let n = read_grid(&mut tty, &endpoint, &mut secret, 0)?;
    let m = read_grid(&mut tty, &endpoint, &mut secret, ENTRY_CAPACITY)?;
    ensure!(
        secret.0[..n] == secret.0[ENTRY_CAPACITY..ENTRY_CAPACITY + m],
        "Entries differ"
    );
    drop(secret);
    drop(tty);
    eprintln!("Entry confirmed. No data was saved.");
    Ok(())
}

pub fn decrypt(input: &Path) -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    ensure!(input.is_file(), "A GPG input file is required");
    // Start the reader before obtaining a secret so a fork cannot inherit it.
    let mut child = Command::new("/usr/bin/gpg")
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
        .stdin(Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<()> {
        let mut pipe = child.stdin.take().context("Missing GPG input pipe")?;
        let mut tty = Terminal::open()?;
        let endpoint = Endpoint::register()?;
        let mut secret = Secrets::new()?;
        let n = read_grid(&mut tty, &endpoint, &mut secret, 0)?;
        pipe.write_all(&secret.0[..n])?;
        pipe.write_all(b"\n")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "GPG failed");
    Ok(())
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
    #[test]
    fn clear_both_entries() {
        let mut s = super::Secrets::new().unwrap();
        s.0.fill(42);
        s.wipe();
        assert!(s.0.iter().all(|v| *v == 0));
    }
}
