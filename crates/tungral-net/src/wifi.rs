use crate::execute;
use anyhow::{Result, ensure};
use std::process::Command;
const NM: &str = "/usr/bin/nmcli";

pub fn radio(kind: &str, on: bool) -> Result<()> {
    let target = if kind == "wlan" { "wifi" } else { "wwan" };
    execute(Command::new(NM).args([
        "--wait",
        "10",
        "radio",
        target,
        if on { "on" } else { "off" },
    ]))
}

pub fn harden(uuid: &str) -> Result<()> {
    ensure!(
        uuid.len() == 36
            && uuid
                .bytes()
                .enumerate()
                .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }),
        "Wymagany UUID"
    );
    let info = Command::new(NM)
        .args(["-g", "connection.type", "connection", "show", "uuid", uuid])
        .output()?;
    ensure!(
        info.status.success() && String::from_utf8(info.stdout)?.trim() == "802-11-wireless",
        "Brak profilu Wi-Fi"
    );
    execute(Command::new(NM).args([
        "connection",
        "modify",
        "uuid",
        uuid,
        "wifi.cloned-mac-address",
        "random",
        "wifi.powersave",
        "2",
        "wifi-sec.key-mgmt",
        "sae",
        "wifi-sec.pmf",
        "3",
        "wifi-sec.proto",
        "rsn",
        "wifi-sec.pairwise",
        "ccmp",
        "wifi-sec.group",
        "ccmp",
        "wifi-sec.wps-method",
        "1",
    ]))
}
