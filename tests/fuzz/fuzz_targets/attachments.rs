// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../checks/attachments.rs"]
mod checks;

fuzz_target!(|data: &[u8]| {
    checks::check(data);
});
