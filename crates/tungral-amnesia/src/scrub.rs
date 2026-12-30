// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroize;

/// Where `tungral-scrub-record.service` puts the record that the previous boot left.
const PREVIOUS: &str = "/run/tungral-scrub/previous";

/// What the shutdown scrub of the previous boot recorded. A completed scrub wrote the stated
/// bytes of its own allocation, which says nothing about other memory.
pub fn previous() -> Value {
    record(Path::new(PREVIOUS))
}

fn record(path: &Path) -> Value {
    let mut text = String::new();
    match File::open(path).and_then(|file| file.take(513).read_to_string(&mut text)) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return json!({"state":"no_record"}),
        Err(e) => return json!({"state":"unknown","error":e.to_string()}),
    }
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    let state = match field("state") {
        // A start without an end: the service timeout or the shutdown cut the scrub off.
        Some("started" | "interrupted") => "interrupted",
        Some(state @ ("completed" | "skipped" | "failed")) => state,
        _ => return json!({"state":"unknown","error":"Unreadable scrub record"}),
    };
    let tool = field("tool").filter(|tool| matches!(*tool, "sdmem" | "built-in" | "none"));
    let number = |name| field(name).and_then(|value| value.parse::<u64>().ok());
    json!({"state":state,"boot_id":field("boot"),"tool":tool,
        "bytes_written":number("bytes"),"allocation_limit":number("limit")})
}

/// Fill and clear up to 512 MiB of newly allocated anonymous pages.
/// This leaves pinned pages and memory owned by other processes untouched.
pub fn scrub(kib: usize) -> Result<()> {
    ensure!((1..=524288).contains(&kib), "Invalid scrub size");
    let bytes = kib * 1024;
    let mut pages = Vec::<u8>::new();
    pages.try_reserve_exact(bytes)?;
    pages.resize(bytes, 0xff);
    std::hint::black_box(&pages);
    pages.zeroize();
    eprintln!("Cleared {kib} KiB of allocated memory");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_recorded_end_counts_as_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("previous");
        assert_eq!(super::record(&path)["state"], "no_record");
        for (written, read) in [
            ("completed", "completed"),
            ("started", "interrupted"),
            ("interrupted", "interrupted"),
            ("skipped", "skipped"),
            ("failed", "failed"),
            ("done", "unknown"),
        ] {
            let text = format!("boot=b\nstate={written}\ntool=sdmem\nbytes=unknown\nlimit=4096\n");
            std::fs::write(&path, text).unwrap();
            assert_eq!(super::record(&path)["state"], read, "{written}");
        }
        std::fs::write(&path, "boot=b\n").unwrap();
        assert_eq!(super::record(&path)["state"], "unknown");
        assert_eq!(super::record(dir.path())["state"], "unknown");
    }

    #[test]
    fn bounded_allocation() {
        super::scrub(64).unwrap();
        assert!(super::scrub(usize::MAX).is_err());
    }
}
