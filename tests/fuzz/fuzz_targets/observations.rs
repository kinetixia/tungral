// SPDX-License-Identifier: MPL-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::time::Duration;
use tungral_net::wids::{Baseline, Detector};
fuzz_target!(|data: &str| {
    let example = include_str!("../../../configs/wids.json");
    // A recognized name and its numeric form must agree with the JSON parser.
    if let Some(suite) = tungral_net::wids::akm_type(data) {
        let mut sample: serde_json::Value = serde_json::from_str(example).unwrap();
        for akm in [serde_json::json!(data), serde_json::json!(suite)] {
            sample["akm"] = akm;
            let input = sample.to_string();
            if input.len() <= 4096 {
                assert_eq!(Baseline::parse(&input).unwrap().akm, suite);
            }
        }
    }
    let _ = tungral_net::cellular::inspect(data);
    let base = Baseline::parse(data).unwrap_or_else(|_| Baseline::parse(example).unwrap());
    let mut detector = Detector::default();
    for row in data.lines().take(128) {
        detector.observe(&base, row, Duration::ZERO, 10);
        assert!(detector.frames >= detector.alerts);
    }
});
