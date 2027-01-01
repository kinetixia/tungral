// SPDX-License-Identifier: MPL-2.0

pub fn check(data: &str) -> bool {
    let Ok(p) = tungral_kernel::parse(data) else {
        return false;
    };
    assert!(!p.tcp_connect.contains(&0));
    assert!(p.tasks > 0);
    let filter = tungral_sandbox::filter(!p.tcp_connect.is_empty()).unwrap();
    assert!(!filter.is_empty() && filter.len() <= 4096);
    true
}
