// SPDX-License-Identifier: MPL-2.0
// Shared by the fuzz target and the seed replay in crates/tungral-kernel/tests/corpus.rs.
use tungral_kernel::visible::escape;

fn shown(input: &[u8], split: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let held = escape(&input[..split], false, &mut out);
    let mut rest = input[split - held..].to_vec();
    let held = escape(&rest, false, &mut out);
    rest.drain(..rest.len() - held);
    assert_eq!(escape(&rest, true, &mut out), 0);
    out
}

/// The first byte picks where the input is split. True when something had to be rewritten.
pub fn check(data: &[u8]) -> bool {
    let Some((&first, input)) = data.split_first() else {
        return false;
    };
    let split = usize::from(first) % (input.len() + 1);
    let whole = shown(input, 0);
    assert_eq!(shown(input, split), whole);
    assert!(whole.len() <= 4 * input.len());
    let text = std::str::from_utf8(&whole).expect("the result is text");
    assert!(
        text.chars()
            .all(|c| matches!(c, '\n' | '\t') || !c.is_control()
                && !matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    );
    whole != input
}
