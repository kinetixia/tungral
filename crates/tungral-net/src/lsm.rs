// SPDX-License-Identifier: MPL-2.0
use std::fs;

pub const FAILED: &str = "/run/tungral-lsm/failed";

pub const SCOPE: &str = "BPF loads and ptrace attach of nonzero real UIDs. Root restrictions require the optional root guard";

pub fn installed() -> bool {
    ["/etc", "/usr/local/lib", "/usr/lib"].iter().any(|dir| {
        fs::symlink_metadata(format!("{dir}/systemd/system/tungral-lsm.service")).is_ok()
    })
}

pub fn bpf_listed(active_lsms: Option<&str>) -> Option<bool> {
    active_lsms.map(|list| list.split(',').any(|name| name.trim() == "bpf"))
}

pub fn state(
    listed: Option<bool>,
    pins: Option<&str>,
    failing: bool,
    installed: bool,
) -> &'static str {
    match (listed, pins) {
        (Some(true), Some("enforce")) => "enforced",
        (Some(true), Some("monitor")) => "monitor",
        _ if !installed => "not_installed",
        (Some(false), _) | (_, Some("absent" | "partial" | "foreign")) => "degraded",
        (_, None) if failing => "degraded",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::state;

    #[test]
    fn every_state_from_its_evidence() {
        let yes = Some(true);
        assert_eq!(state(yes, Some("enforce"), false, true), "enforced");
        assert_eq!(state(yes, Some("enforce"), true, false), "enforced");
        assert_eq!(state(yes, Some("monitor"), false, true), "monitor");
        for pins in [None, Some("absent")] {
            assert_eq!(state(yes, pins, false, false), "not_installed");
            assert_eq!(state(Some(false), pins, false, false), "not_installed");
            assert_eq!(state(Some(false), pins, false, true), "degraded");
        }
        for pins in ["absent", "partial", "foreign"] {
            assert_eq!(state(yes, Some(pins), false, true), "degraded", "{pins}");
            assert_eq!(state(None, Some(pins), false, true), "degraded", "{pins}");
        }
        assert_eq!(state(yes, None, true, true), "degraded");
        assert_eq!(state(None, None, true, true), "degraded");
        assert_eq!(state(yes, None, false, true), "unknown");
        assert_eq!(state(None, Some("enforce"), false, true), "unknown");
        assert_eq!(state(None, Some("monitor"), false, true), "unknown");
    }
}
