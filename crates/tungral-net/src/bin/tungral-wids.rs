// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};
use tungral_net::wids::{Baseline, Detector};

fn main() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    let cfg = Baseline::parse(&fs::read_to_string("/etc/tungral/wids.json")?)?;
    let mut d = Detector::default();
    let start = Instant::now();
    let mut published = None;
    let mut input = io::stdin().lock();
    let mut line = String::new();
    let mut threshold = tungral_kernel::selected(None)?.deauth_per_10s;
    loop {
        line.clear();
        let n = input.by_ref().take(4097).read_line(&mut line)?;
        ensure!(n > 0 && n <= 4096, "End of WIDS stream or invalid input");
        let before = d.alerts;
        let frames = d.frames;
        d.observe(&cfg, &line, start.elapsed(), threshold);
        if d.frames == frames {
            continue;
        }
        if published.is_none_or(|t: Instant| t.elapsed() >= Duration::from_secs(2))
            || (d.alerts != before
                && (before == 0
                    || published.is_some_and(|t| t.elapsed() >= Duration::from_millis(250))))
        {
            let mut tmp = tempfile::NamedTempFile::new_in("/run/tungral-wids")?;
            writeln!(tmp, "{}", serde_json::to_string(&d)?)?;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o644))?;
            tmp.persist("/run/tungral-wids/status.json")?;
            threshold = tungral_kernel::selected(None)?.deauth_per_10s;
            published = Some(Instant::now());
        }
    }
}
