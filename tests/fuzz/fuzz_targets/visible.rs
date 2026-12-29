// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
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

fuzz_target!(|data: &[u8]| {
    let Some((&first, input)) = data.split_first() else {
        return;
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
});
