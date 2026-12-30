// SPDX-License-Identifier: MPL-2.0
use crate::execute;
use anyhow::{Result, ensure};
use std::process::Command;
use tungral_kernel::deployment::history;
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

pub(crate) fn radio_is(kind: &str, on: bool) -> Option<bool> {
    let target = if kind == "wlan" { "wifi" } else { "wwan" };
    let out = Command::new(NM)
        .env("LC_ALL", "C")
        .args(["radio", target])
        .output()
        .ok()
        .filter(|out| out.status.success())?;
    radio_state(&String::from_utf8_lossy(&out.stdout), on)
}

fn radio_state(output: &str, on: bool) -> Option<bool> {
    match output.trim() {
        "enabled" => Some(on),
        "disabled" => Some(!on),
        _ => None,
    }
}

/// Whether the saved profile holds the required settings. None when it cannot be read.
fn saved(uuid: &str) -> Option<bool> {
    let fields = ["key-mgmt", "pmf", "proto", "pairwise", "group"]
        .map(|v| format!("802-11-wireless-security.{v}"))
        .join(",");
    let out = Command::new(NM)
        .env("LC_ALL", "C")
        .args(["-g", &fields, "connection", "show", "uuid", uuid])
        .output()
        .ok()
        .filter(|out| out.status.success())?;
    Some(verified(&String::from_utf8_lossy(&out.stdout)))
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
    // Names of the connection and its settings only, never a key or a network name.
    let keys = [
        format!("connection {uuid}"),
        "wifi.cloned-mac-address".into(),
        "wifi.powersave".into(),
        "wifi-sec.key-mgmt,pmf,proto,pairwise,group,wps-method".into(),
    ];
    history::recorded("wifi", &keys, || modify(uuid), || saved(uuid))?;
    println!("Verified the saved profile. The live connection was not tested.");
    Ok(())
}

fn modify(uuid: &str) -> Result<()> {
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
    fn a_radio_is_read_back_from_the_nmcli_answer() {
        assert_eq!(super::radio_state("enabled\n", true), Some(true));
        assert_eq!(super::radio_state("enabled\n", false), Some(false));
        assert_eq!(super::radio_state("disabled\n", false), Some(true));
        assert_eq!(super::radio_state("disabled\n", true), Some(false));
        assert_eq!(super::radio_state("", false), None);
        assert_eq!(super::radio_state("missing\n", false), None);
    }

    #[test]
    fn check_saved_values() {
        assert!(!super::verified(""));
        assert!(!super::verified("sae\n3 (required)\n"));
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
