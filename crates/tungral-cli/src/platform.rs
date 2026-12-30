// SPDX-License-Identifier: MPL-2.0
//! Use the same host checks before installation and during diagnostics.
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::fs;

fn field<'a>(release: &'a str, key: &str) -> Option<&'a str> {
    let mut values = release.lines().filter_map(|line| {
        let (k, v) = line.trim().split_once('=')?;
        (key == k).then_some(v)
    });
    let v = values.next()?;
    if values.next().is_some() || v.is_empty() {
        return None;
    }
    Some(
        v.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v),
    )
}

fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let (a, rest) = release.split_once('.')?;
    let b = rest.split(['.', '-', '+']).next()?;
    if !a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn evaluate(release: &str, kernel: &str) -> Value {
    let id = field(release, "ID");
    let version = field(release, "VERSION_ID");
    let state = match (id, version, kernel_version(kernel)) {
        (Some("debian"), Some("13"), Some(v)) if v >= (6, 12) => "supported",
        (None, _, _) | (_, None, _) | (_, _, None) => "unknown",
        _ => "unsupported",
    };
    json!({"state":state,"id":id,"version_id":version,"kernel":kernel})
}

pub fn host() -> Value {
    let release = fs::read_to_string("/etc/os-release")
        .or_else(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                fs::read_to_string("/usr/lib/os-release")
            } else {
                Err(e)
            }
        })
        .unwrap_or_default();
    let kernel = tungral_kernel::read("/proc/sys/kernel/osrelease").unwrap_or_default();
    evaluate(&release, &kernel)
}

pub fn require() -> Result<()> {
    let info = host();
    ensure!(
        info["state"] == "supported",
        "Tungral requires Debian 13 and Linux 6.12 or later. Observed {info}"
    );
    Ok(())
}

pub fn boot_requirements(profile: &str, tpm: &Value, secure: Option<bool>) -> Value {
    let mut missing = Vec::new();
    if !tpm["devices"]
        .as_array()
        .is_some_and(|ds| ds.iter().any(|d| d["present"] == true))
        || tpm["major_version"] != "2"
    {
        missing.push("TPM 2.0 device");
    }
    if secure != Some(true) {
        missing.push("Secure Boot");
    }
    let required = profile == "tinfoil-max";
    let level = match profile {
        "invalid" | "" => "unknown",
        _ if required && !missing.is_empty() => "degraded",
        _ => "requirements_met",
    };
    json!({"profile":profile,"state":level,"required":required,"missing_or_unverified":missing,
        "boot_assurance":if missing.is_empty(){"observed"}else{"degraded"},
        "secure_boot":secure,"tpm_version":tpm["major_version"],"tpm_devices":tpm["devices"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_release_and_numeric_kernel_floor() {
        let good = "ID=debian\nVERSION_ID=\"13\"";
        for kernel in ["6.12.0-1-amd64", "6.18.64", "7.0.0"] {
            assert_eq!(evaluate(good, kernel)["state"], "supported");
        }
        for kernel in ["6.1.12", "6.9.9", "5.19", "6.bad", "unknown"] {
            assert_ne!(evaluate(good, kernel)["state"], "supported");
        }
        for bad in [
            "ID_LIKE=debian\nVERSION_ID=13",
            "ID=debian\nVERSION_ID=12",
            "ID=other\nVERSION_ID=13",
            "ID=debian\nID=other\nVERSION_ID=13",
        ] {
            assert_ne!(evaluate(bad, "6.12")["state"], "supported");
        }
    }

    #[test]
    fn missing_hardware_only_degrades_the_strict_profile() {
        let info = json!({"major_version":"2","devices":[{"present":false}]});
        let strict = boot_requirements("tinfoil-max", &info, None);
        assert_eq!(strict["state"], "degraded");
        assert_eq!(strict["missing_or_unverified"].as_array().unwrap().len(), 2);
        let balanced = boot_requirements("balanced", &info, None);
        assert_eq!(balanced["state"], "requirements_met");
        assert_eq!(balanced["boot_assurance"], "degraded");
        let present = json!({"major_version":"2","devices":[{"present":true}]});
        assert_eq!(
            boot_requirements("tinfoil-max", &present, Some(true))["state"],
            "requirements_met"
        );
    }
}
