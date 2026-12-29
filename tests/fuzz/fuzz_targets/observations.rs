// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::time::Duration;
use tungral_net::wids::{Baseline, Detector};
fuzz_target!(|data: &str| {
    let _ = tungral_net::wids::akm_type(data);
    let example = include_str!("../../../configs/wids.json");
    let _ = tungral_net::cellular::inspect(data);
    let base = Baseline::parse(data).unwrap_or_else(|_| Baseline::parse(example).unwrap());
    let mut detector = Detector::default();
    for row in data.lines().take(128) {
        detector.observe(&base, row, Duration::ZERO, 10);
        assert!(detector.frames >= detector.alerts);
    }
});
