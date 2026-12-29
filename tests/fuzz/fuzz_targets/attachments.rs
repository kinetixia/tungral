// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::Path;
use tungral_kernel::apparmor::{attachments, matches};

// The first line is a path, the rest a policy file.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (path, policy) = text.split_once('\n').unwrap_or(("/usr/bin/x", &text));
    if let Ok(patterns) = attachments(policy, Path::new("/nonexistent")) {
        for pattern in patterns.iter().take(64) {
            matches(pattern, path);
        }
    }
});
