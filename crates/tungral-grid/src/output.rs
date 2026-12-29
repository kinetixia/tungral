// SPDX-License-Identifier: MPL-2.0
//! Decrypted text is untrusted. A terminal gets it with control characters made visible.

use crate::Signals;
use anyhow::{Context, Result};
use rustix::{event::PollFlags, io::Errno};
use std::{
    io::{self, Read, Write},
    os::fd::{AsFd, BorrowedFd},
    process::Child,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

const CHUNK: usize = 4096;

/// Deliver the piped output, if there is a pipe, and wait until GPG exits.
pub fn relay(child: &mut Child, signals: &Signals) -> Result<()> {
    if let Some(mut source) = child.stdout.take() {
        // Unbuffered on both sides, so the plaintext stays in buffers that are cleared.
        let screen = io::stdout();
        let mut buffer = Zeroizing::new([0u8; CHUNK]);
        // Large enough for the longest escape of every byte, so it never moves.
        let mut text = Zeroizing::new(Vec::with_capacity(4 * CHUNK));
        let mut held = 0;
        loop {
            signals.wait(Some((source.as_fd(), PollFlags::IN)), None)?;
            let read = source.read(&mut buffer[held..])?;
            let filled = held + read;
            held = escape(&buffer[..filled], read == 0, &mut text);
            write(screen.as_fd(), &text, signals)?;
            text.zeroize();
            if read == 0 {
                break;
            }
            buffer.copy_within(filled - held..filled, 0);
        }
    }
    while child.try_wait()?.is_none() {
        signals.wait(None, Some(Duration::from_millis(20)))?;
    }
    Ok(())
}

// A terminal that stops reading must not keep a signal from ending the program.
fn write(screen: BorrowedFd<'_>, mut text: &[u8], signals: &Signals) -> Result<()> {
    while !text.is_empty() {
        signals.wait(Some((screen, PollFlags::OUT)), None)?;
        match rustix::io::write(screen, &text[..text.len().min(256)]) {
            Ok(written) => text = &text[written..],
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(e) => return Err(io::Error::from(e)).context("Cannot write to the terminal"),
        }
    }
    Ok(())
}

// Newline and tab act on the terminal. Controls and bidirectional formatting are spelled out.
fn hidden(c: char) -> bool {
    !matches!(c, '\n' | '\t')
        && (c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// Append a safe form of `input`. Returns the trailing bytes that need more input to judge:
/// an incomplete character, or a CR that may belong to a line end.
fn escape(input: &[u8], last: bool, out: &mut Vec<u8>) -> usize {
    let mut chunks = input.utf8_chunks().peekable();
    while let Some(chunk) = chunks.next() {
        let tail = !last && chunks.peek().is_none();
        let mut text = chunk.valid().chars().peekable();
        while let Some(c) = text.next() {
            if c == '\r' && text.peek() == Some(&'\n') {
                continue;
            }
            if c == '\r' && tail && text.peek().is_none() && chunk.invalid().is_empty() {
                return 1;
            }
            // Writing into a vector cannot fail.
            let _ = match c {
                c if !hidden(c) => out.write_all(c.encode_utf8(&mut [0; 4]).as_bytes()),
                c if c.is_ascii() => write!(out, "\\x{:02x}", u32::from(c)),
                c => write!(out, "\\u{{{:x}}}", u32::from(c)),
            };
        }
        let invalid = chunk.invalid();
        if tail && std::str::from_utf8(invalid).is_err_and(|e| e.error_len().is_none()) {
            return invalid.len();
        }
        for byte in invalid {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::escape;

    // Feed the input in two parts, as two reads from a pipe would.
    fn shown(input: &[u8], split: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let held = escape(&input[..split], false, &mut out);
        let rest = input[split - held..].to_vec();
        let held = escape(&rest, false, &mut out);
        assert_eq!(escape(&rest[rest.len() - held..], true, &mut out), 0);
        out
    }

    #[test]
    fn controls_are_visible_wherever_a_read_ends() {
        let input = [
            b"a\x1b]52;c\x07\x00\x7f\r\nb\rc\td\n".as_slice(),
            "\u{9b}\u{202e}\u{2066}\u{61c}\u{200f}".as_bytes(),
            "\u{17c}\u{6f22}\u{1f642}".as_bytes(),
            b"\x9b\xff\xc3(\xe2\x80\r",
        ]
        .concat();
        let expected = [
            b"a\\x1b]52;c\\x07\\x00\\x7f\nb\\x0dc\td\n".as_slice(),
            b"\\u{9b}\\u{202e}\\u{2066}\\u{61c}\\u{200f}",
            "\u{17c}\u{6f22}\u{1f642}".as_bytes(),
            b"\\x9b\\xff\\xc3(\\xe2\\x80\\x0d",
        ]
        .concat();
        for split in 0..=input.len() {
            assert_eq!(shown(&input, split), expected, "split at {split}");
        }
    }

    #[test]
    fn an_unfinished_character_at_the_end_is_escaped() {
        assert_eq!(shown(b"ok\xf0\x9f", 4), b"ok\\xf0\\x9f");
        assert_eq!(shown(b"\r", 1), b"\\x0d");
    }

    #[test]
    fn a_full_read_fits_the_reserved_output() {
        for byte in [0x1b, 0xff, b'\r', b'a'] {
            let mut out = Vec::with_capacity(4 * super::CHUNK);
            let start = out.as_ptr();
            escape(&[byte; super::CHUNK], true, &mut out);
            assert_eq!(out.as_ptr(), start);
        }
    }
}
