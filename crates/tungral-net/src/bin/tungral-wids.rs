// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use anyhow::{Context, Result};
use std::{fs, io};
use tungral_net::{monitor, wids::Baseline};

fn main() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    let interface = std::env::args().nth(1).context("tungral-wids INTERFACE")?;
    let cfg = Baseline::parse(&fs::read_to_string("/etc/tungral/wids.json")?)?;
    monitor::run(io::stdin(), &interface, &cfg, || {
        Ok(tungral_kernel::selected(None)?.deauth_per_10s)
    })
}
