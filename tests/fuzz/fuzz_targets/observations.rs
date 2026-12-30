// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../checks/observations.rs"]
mod checks;

fuzz_target!(|data: &str| {
    checks::check(data);
});
