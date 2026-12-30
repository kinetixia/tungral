// SPDX-License-Identifier: MPL-2.0
//! Answers of system services for reports that are sampled every few seconds. A process that
//! reports once always asks.
use serde_json::Value;
use std::sync::Mutex;
use tungral_kernel::probe;

/// How long an answer stands while nothing that it depends on changes.
const KEEP_MS: u64 = 30_000;
/// A change is often still under way, so the next sample asks again.
const SETTLE_MS: u64 = 2_000;

struct Entry<T> {
    key: String,
    asked_ms: u64,
    until_ms: u64,
    value: T,
    failed: Vec<Value>,
}

pub struct Cache<T>(Mutex<Option<Entry<T>>>);

impl<T: Clone> Cache<T> {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// The answer and when it was given, in milliseconds since boot. An answer that is not
    /// `settled` is not kept. Failed checks are listed again with a kept answer.
    pub fn get(
        &self,
        key: &str,
        now_ms: u64,
        settled: impl Fn(&T) -> bool,
        ask: impl FnOnce() -> T,
    ) -> (T, u64) {
        let mut slot = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = slot.as_ref()
            && e.key == key
            && now_ms < e.until_ms
        {
            replay(&e.failed);
            return (e.value.clone(), e.asked_ms);
        }
        let changed = slot.as_ref().is_some_and(|e| e.key != key);
        let (value, failed) = probe::report(ask);
        replay(&failed);
        let keep = match (settled(&value), changed) {
            (false, _) => 0,
            (true, true) => SETTLE_MS,
            (true, false) => KEEP_MS,
        };
        *slot = Some(Entry {
            key: key.to_owned(),
            asked_ms: now_ms,
            until_ms: now_ms + keep,
            value: value.clone(),
            failed,
        });
        (value, now_ms)
    }
}

fn replay(failed: &[Value]) {
    for entry in failed {
        if let (Some(check), Some(reason)) = (entry["check"].as_str(), entry["reason"].as_str()) {
            probe::failed(check, reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asked_again_after_a_change_or_thirty_seconds() {
        let cache = Cache::new();
        let mut asked = 0;
        let mut get = |key: &str, now, settled: bool| {
            cache.get(
                key,
                now,
                |_| settled,
                || {
                    asked += 1;
                    asked
                },
            )
        };
        assert_eq!(get("a", 0, true), (1, 0));
        assert_eq!(get("a", 29_999, true), (1, 0));
        assert_eq!(get("a", 30_000, true), (2, 30_000));
        assert_eq!(get("b", 31_000, true), (3, 31_000));
        assert_eq!(get("b", 34_000, true), (4, 34_000));
        assert_eq!(get("b", 37_000, true), (4, 34_000));
        assert_eq!(get("c", 40_000, false), (5, 40_000));
        assert_eq!(get("c", 40_001, false), (6, 40_001));
    }

    #[test]
    fn a_kept_answer_keeps_its_failed_check() {
        let cache = Cache::new();
        for now in [0, 1] {
            let (_, failed) =
                probe::report(|| cache.get("a", now, |_| true, || probe::failed("x", "timed_out")));
            assert_eq!(failed.len(), 1, "{now}");
        }
    }
}
