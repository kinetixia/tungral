use anyhow::{Result, ensure};
use std::process::Command;

pub fn lock() -> Result<()> {
    let status = Command::new("/usr/bin/loginctl")
        .arg("lock-sessions")
        .status()?;
    ensure!(status.success(), "logind nie przyjął żądania blokady");
    Ok(())
}
