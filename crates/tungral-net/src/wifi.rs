// SPDX-License-Identifier: MPL-2.0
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
        "A valid connection UUID is required"
    );
    let info = Command::new(NM)
        .args(["-g", "connection.type", "connection", "show", "uuid", uuid])
        .output()?;
    ensure!(
        info.status.success() && String::from_utf8(info.stdout)?.trim() == "802-11-wireless",
        "Wi-Fi profile not found"
    );
    eprintln!(
        "This changes only Wi-Fi profile {uuid}. Other connections are unaffected. Reconnect to negotiate WPA3 and required PMF."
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
    ]))?;
    let fields = ["key-mgmt", "pmf", "proto", "pairwise", "group"]
        .map(|v| format!("802-11-wireless-security.{v}"))
        .join(",");
    let out = Command::new(NM)
        .env("LC_ALL", "C")
        .args(["-g", &fields, "connection", "show", "uuid", uuid])
        .output()?;
    ensure!(
        out.status.success() && verified(&String::from_utf8(out.stdout)?),
        "Profile modified, but SAE, required PMF and CCMP could not be verified"
    );
    println!("Verified the saved profile. The live connection was not tested.");
    Ok(())
}

fn verified(text: &str) -> bool {
    let values: Vec<_> = text.lines().map(str::trim).collect();
    matches!(
        values.as_slice(),
        [
            "sae",
            "3" | "3 (required)" | "required",
            "rsn",
            "ccmp",
            "ccmp"
        ]
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_saved_values() {
        let good = "sae\n3 (required)\nrsn\nccmp\nccmp\n";
        assert!(super::verified(good));
        for value in [
            good.replace("sae", "wpa-psk"),
            good.replace("3 (required)", "2 (optional)"),
            good.replace("ccmp", "tkip,ccmp"),
        ] {
            assert!(!super::verified(&value));
        }
    }
}
