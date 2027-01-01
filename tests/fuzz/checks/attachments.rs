// SPDX-License-Identifier: MPL-2.0
use std::path::Path;
use tungral_kernel::apparmor::{attachments, matches};

pub fn check(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let (path, policy) = text.split_once('\n').unwrap_or(("/usr/bin/x", &text));
    let Ok(patterns) = attachments(policy, Path::new("/nonexistent")) else {
        return false;
    };
    for pattern in patterns.iter().take(64) {
        matches(pattern, path);
    }
    !patterns.is_empty()
}
