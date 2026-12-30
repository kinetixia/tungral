// SPDX-License-Identifier: MPL-2.0
// Shared by the fuzz target and the seed replay in crates/tungral-net/tests/corpus.rs.
use std::time::Duration;
use tungral_net::wids::{Baseline, Detector};

/// True when the input is a baseline or a modem observation, or raises an alert as frame lines.
pub fn check(data: &str) -> bool {
    let example = include_str!("../../../configs/wids.json");
    // A recognized name and its numeric form must agree with the JSON parser.
    if let Some(suite) = tungral_net::wids::akm_type(data) {
        let mut sample: serde_json::Value = serde_json::from_str(example).unwrap();
        for akm in [serde_json::json!(data), serde_json::json!(suite)] {
            sample["akm"] = akm;
            let input = sample.to_string();
            if input.len() <= 4096 {
                assert_eq!(Baseline::parse(&input).unwrap().akm, [suite].into());
            }
        }
    }
    let observation = tungral_net::cellular::inspect(data).is_ok();
    let parsed = Baseline::parse(data);
    let baseline = parsed.is_ok();
    let base = parsed.unwrap_or_else(|_| Baseline::parse(example).unwrap());
    let mut detector = Detector::default();
    for row in data.lines().take(128) {
        detector.observe(&base, row, Duration::ZERO, 10);
        assert!(detector.frames >= detector.alerts);
    }
    observation || baseline || detector.alerts > 0
}
