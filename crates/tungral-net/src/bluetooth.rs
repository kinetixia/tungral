// SPDX-License-Identifier: MPL-2.0
use crate::execute;
use anyhow::{Result, ensure};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

const BLUEZ: &str = "/usr/bin/bluetoothctl";

pub fn power(on: bool) -> Result<()> {
    execute(Command::new(BLUEZ).args(["--timeout", "5", "power", if on { "on" } else { "off" }]))
}

pub fn watch(allowed: &str) -> Result<()> {
    let mut last = Instant::now();
    loop {
        let idle = tungral_kernel::selected(None)?.bluetooth_idle_s;
        let result = Command::new(BLUEZ)
            .args(["--timeout", "5", "devices", "Connected"])
            .output()?;
        ensure!(result.status.success(), "Cannot read BlueZ state");
        let text = String::from_utf8(result.stdout)?;
        for address in text
            .lines()
            .filter_map(|s| s.strip_prefix("Device ")?.split_whitespace().next())
        {
            if !allowed
                .lines()
                .any(|a| a.trim().eq_ignore_ascii_case(address))
            {
                eprintln!("BlueZ connection from an untrusted device");
            }
            last = Instant::now();
        }
        if last.elapsed() >= Duration::from_secs(idle.into()) {
            return power(false);
        }
        thread::sleep(Duration::from_secs(5));
    }
}
