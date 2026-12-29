// SPDX-License-Identifier: MPL-2.0
//! Text from an untrusted source, shown on a terminal with control characters made visible.

use std::io::Write;

// Newline and tab act on the terminal. Controls and bidirectional formatting are spelled out.
fn hidden(c: char) -> bool {
    !matches!(c, '\n' | '\t')
        && (c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// Append a safe form of `input`. Returns the trailing bytes that need more input to judge:
/// an incomplete character, or a CR that may belong to a line end. The output is at most four
/// times as long as the input.
pub fn escape(input: &[u8], last: bool, out: &mut Vec<u8>) -> usize {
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

/// One line of untrusted text, such as a path, in its visible form.
pub fn line(input: &[u8]) -> String {
    let mut out = Vec::new();
    escape(input, true, &mut out);
    String::from_utf8_lossy(&out).replace('\n', "\\x0a")
}
