// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

pub const NAMES: [&str; 8] = [
    "tungrald",
    "tungral-wids",
    "tungral-panel",
    "NetworkManager",
    "Xorg",
    "bluetoothd",
    "pipewire",
    "weston",
];
pub const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";

fn label(name: &str) -> String {
    if name.starts_with("tungral") {
        name.into()
    } else {
        format!("tungral-{name}")
    }
}

pub fn mode<'a>(list: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("{} (", label(name));
    list.lines()
        .find_map(|s| s.strip_prefix(&prefix)?.strip_suffix(')'))
}

/// Report the installed files and live kernel modes separately.
/// Reload only installed profiles and require confirmation of enforcement.
pub fn status(reload: bool) -> Result<Value> {
    let mut installed = Vec::new();
    for name in NAMES {
        let path = format!("/etc/apparmor.d/tungral.{name}");
        if Path::new(&path).is_file() {
            installed.push(name);
            if reload {
                ensure!(
                    Command::new("/usr/sbin/apparmor_parser")
                        .args(["-r", "-T", &path])
                        .status()?
                        .success(),
                    "Cannot reload {path}"
                );
            }
        }
    }
    let list = fs::read_to_string(PROFILES);
    if reload {
        ensure!(
            !installed.is_empty()
                && installed
                    .iter()
                    .all(|n| mode(list.as_deref().unwrap_or_default(), n) == Some("enforce")),
            "Could not verify enforcement of installed profiles"
        );
    }
    Ok(json!(NAMES.map(|name| json!({"profile":label(name),"installed":installed.contains(&name),
        "mode":match &list { Ok(text)=>mode(text,name).unwrap_or("unloaded"), Err(_)=>"unavailable" }}))))
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_label() {
        let text = "tungral-Xorg (complain)\ntungrald (enforce)\n";
        assert_eq!(super::mode(text, "Xorg"), Some("complain"));
        assert_eq!(super::mode(text, "tungrald"), Some("enforce"));
        assert_eq!(super::mode(text, "tungral-wids"), None);
    }
}
