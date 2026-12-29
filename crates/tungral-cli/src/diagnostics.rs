// SPDX-License-Identifier: MPL-2.0
use anyhow::Result;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::FileTypeExt, path::PathBuf, process::Command};
use tungral_kernel::{apparmor, read};

pub fn command(tool: &str, args: &[&str]) -> Option<String> {
    let timeout = if tool == "/usr/sbin/veritysetup" {
        "30m"
    } else {
        "4s"
    };
    let out = Command::new("/usr/bin/timeout")
        .arg(timeout)
        .arg(tool)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn passed(state: &Value, name: &str) -> bool {
    state["checks"].as_array().is_some_and(|checks| {
        checks
            .iter()
            .any(|c| c["control"] == name && c["passed"] == true)
    })
}

/// The three sources that must agree before BPF LSM counts as enforcing.
pub fn lsm_evidence(state: &Value) -> Value {
    json!({"report":state["lsm"],"active_lsms":read("/sys/kernel/security/lsm"),
        "unit_state":command("/usr/bin/systemctl",
            &["show", "-p", "ActiveState", "--value", "--", "tungral-lsm.service"])})
}

fn bpf_listed(evidence: &Value) -> Option<bool> {
    evidence["active_lsms"]
        .as_str()
        .map(|list| list.split(',').any(|name| name.trim() == "bpf"))
}

pub fn lsm_enforcing(evidence: &Value) -> bool {
    evidence["report"]["mode"] == "enforce"
        && bpf_listed(evidence) == Some(true)
        && evidence["unit_state"] == "active"
}

fn lsm_warnings(evidence: &Value, installed: bool) -> Vec<&'static str> {
    let listed = bpf_listed(evidence);
    let mut warnings = Vec::new();
    if listed == Some(false) {
        warnings.push("HIGH: bpf is not in the active LSM list, so no BPF LSM hook runs");
    }
    if !installed {
        return warnings;
    }
    if listed.is_none() {
        warnings.push("HIGH: the active LSM list cannot be read, BPF LSM is unconfirmed");
    }
    match evidence["report"]["mode"].as_str() {
        Some("enforce") if evidence["unit_state"] != "active" => warnings
            .push("HIGH: a BPF LSM report says enforce, but tungral-lsm.service is not active"),
        Some("enforce") => {}
        Some("monitor") => {
            warnings.push("HIGH: BPF LSM is in monitor mode, no operation is denied");
        }
        _ => warnings.push("HIGH: no recent BPF LSM report, enforcement is unconfirmed"),
    }
    warnings
}

fn lsm_installed() -> bool {
    ["/etc", "/usr/local/lib", "/usr/lib"].iter().any(|dir| {
        fs::symlink_metadata(format!("{dir}/systemd/system/tungral-lsm.service")).is_ok()
    })
}

fn apparmor_warning(status: &Value) -> Option<&'static str> {
    let failing: Vec<_> = status
        .as_array()?
        .iter()
        .filter(|entry| entry["passed"] != true)
        .collect();
    let any = |state: &str| failing.iter().any(|entry| entry["state"] == state);
    if failing.is_empty() {
        None
    } else if any("unconfined") {
        Some("HIGH: a program runs unconfined or in complain mode, restart it (see apparmor)")
    } else if any("unknown") {
        Some("AppArmor confinement cannot be fully read, run doctor as root")
    } else {
        Some("HIGH: an installed program has no enforcing AppArmor profile (see apparmor)")
    }
}

fn hardware() -> Value {
    let devices = ["/dev/tpmrm0", "/dev/tpm0"].map(|p| {
        json!({
        "path":p,"present":fs::symlink_metadata(p).is_ok_and(|m|m.file_type().is_char_device())})
    });
    let simulator = fs::read_dir("/proc").ok().map(|dirs| {
        dirs.flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|c| c.is_ascii_digit())
                && read(entry.path().join("comm")).as_deref() == Some("swtpm")
        })
    });
    json!({"devices":devices,"major_version":read("/sys/class/tpm/tpm0/tpm_version_major"),
        "swtpm_process_visible":simulator})
}

fn sessions() -> Value {
    let list = command(
        "/usr/bin/loginctl",
        &["list-sessions", "--no-legend", "--no-pager"],
    );
    let graphical = list.as_ref().and_then(|rows| {
        let mut complete = true;
        for row in rows.lines().take(32) {
            let Some(id) = row.split_whitespace().next() else {
                continue;
            };
            match command(
                "/usr/bin/loginctl",
                &["show-session", "-p", "Type", "--value", "--", id],
            )
            .as_deref()
            {
                Some("x11" | "wayland" | "mir") => return Some(true),
                None => complete = false,
                _ => {}
            }
        }
        (complete && rows.lines().count() <= 32).then_some(false)
    });
    json!({"responding":list.is_some(),"graphical_session":graphical})
}

#[derive(clap::Args)]
pub struct Doctor {
    /// Unified kernel image to inspect for sections and signatures.
    #[arg(long, default_value = "/boot/efi/EFI/Linux/tungral.efi")]
    uki: PathBuf,
    /// Optional trusted certificate for sbverify.
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Detached dm-verity hash tree to check with --image.
    #[arg(long, default_value = "/boot/tungral/root.verity")]
    verity: PathBuf,
    /// Verify a detached tree against an image and the running roothash.
    #[arg(long)]
    image: Option<PathBuf>,
}

fn signature_present(list: &str) -> bool {
    list.lines().any(|line| {
        line.trim()
            .strip_prefix("signature ")
            .is_some_and(|n| n.parse::<u32>().is_ok_and(|n| n > 0))
    })
}

fn boot(state: &Value, opts: &Doctor) -> Value {
    let file = opts.uki.to_str().unwrap_or_default();
    let sections = command("/usr/bin/objdump", &["-h", "--", file]);
    let uki = sections.as_ref().map(|text| {
        [".linux", ".osrel", ".cmdline"].iter().all(|s| {
            text.lines()
                .any(|line| line.split_whitespace().nth(1) == Some(s))
        })
    });
    let signed = command("/usr/bin/sbverify", &["--list", file]).map(|s| signature_present(&s));
    let trusted = opts.cert.as_ref().map(|cert| {
        uki == Some(true)
            && signed == Some(true)
            && cert
                .to_str()
                .is_some_and(|c| command("/usr/bin/sbverify", &["--cert", c, file]).is_some())
    });
    let verified = opts.image.as_ref().and_then(|image| {
        let line = read("/proc/cmdline")?;
        let mut hashes = line
            .split_whitespace()
            .filter_map(|s| s.strip_prefix("roothash="));
        let hash = hashes.next()?;
        if hashes.next().is_some()
            || hash.len() != 64
            || !hash.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        Some(
            command(
                "/usr/sbin/veritysetup",
                &["verify", "--", image.to_str()?, opts.verity.to_str()?, hash],
            )
            .is_some(),
        )
    });
    json!({"dm_verity_root":passed(state,"dm-verity-ro"),"verity_path":opts.verity,"verity_file_present":opts.verity.is_file(),
        "tree_verified_against_cmdline":verified,"uki_path":opts.uki,"uki_sections":uki,"signature_present":signed,
        "certificate_verified":trusted,"secure_boot":passed(state,"secure-boot"),
        "lockdown_cmdline":passed(state,"lockdown=confidentiality"),"lockdown_active":passed(state,"lockdown")})
}

fn storage_warning(state: &str) -> Option<&'static str> {
    match state {
        "degraded" => Some("HIGH: requested volatile storage is not fully active"),
        "pending_reboot" => Some("Volatile storage changes take effect after a reboot"),
        "recovery" => Some("Recovery boot: volatile storage is not active"),
        _ => None,
    }
}

pub fn doctor(opts: Doctor) -> Result<()> {
    let state = tungral_net::status()?;
    let boot = boot(&state, &opts);
    let mut warnings = Vec::new();
    if boot["dm_verity_root"] != true {
        warnings.push("HIGH: read-only dm-verity root not confirmed");
    }
    if boot["secure_boot"] != true {
        warnings.push("Secure Boot not confirmed");
    }
    if boot["uki_sections"] != true
        || boot["signature_present"] != true
        || boot["certificate_verified"] == false
    {
        warnings.push("Signed UKI not confirmed");
    }
    let storage = tungral_kernel::deployment::storage::status()?;
    warnings.extend(storage["state"].as_str().and_then(storage_warning));
    let residue: Vec<String> = if storage["configured"] == true {
        let found = tungral_kernel::deployment::storage::residue_warnings(&storage);
        found.iter().map(|text| format!("HIGH: {text}")).collect()
    } else {
        Vec::new()
    };
    warnings.extend(residue.iter().map(String::as_str));
    let lsm = lsm_evidence(&state);
    warnings.extend(lsm_warnings(&lsm, lsm_installed()));
    let apparmor = apparmor::status(false)?;
    warnings.extend(apparmor_warning(&apparmor));
    let report = json!({"boot":boot,"warnings":warnings,"tpm":hardware(),"attestation":state["attestation_status"],
        "logind":sessions(),"apparmor":apparmor,"lsm":lsm["report"],"lsm_unit":lsm["unit_state"],
        "active_lsms":lsm["active_lsms"],"runtimes":tungral_sandbox::runtimes(),"storage":storage});
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn storage_states_that_need_a_warning() {
        let warn = super::storage_warning;
        assert!(warn("degraded").is_some_and(|w| w.starts_with("HIGH:")));
        assert!(warn("pending_reboot").is_some() && warn("recovery").is_some());
        assert!(warn("off").is_none() && warn("active").is_none());
    }

    #[test]
    fn lsm_needs_a_report_the_list_and_the_unit() {
        let evidence = |mode: Option<&str>, list: Option<&str>, unit: Option<&str>| {
            let report = mode.map(|mode| json!({"mode":mode}));
            json!({"report":report,"active_lsms":list,"unit_state":unit})
        };
        let list = Some("lockdown,capability,apparmor,bpf");
        let good = evidence(Some("enforce"), list, Some("active"));
        assert!(super::lsm_enforcing(&good));
        assert!(super::lsm_warnings(&good, true).is_empty());
        for bad in [
            evidence(None, list, Some("active")),
            evidence(Some("monitor"), list, Some("active")),
            evidence(Some("enforce"), Some("apparmor,bpfilter"), Some("active")),
            evidence(Some("enforce"), None, Some("active")),
            evidence(Some("enforce"), list, Some("failed")),
            evidence(Some("enforce"), list, None),
        ] {
            assert!(!super::lsm_enforcing(&bad), "{bad}");
            let warnings = super::lsm_warnings(&bad, true);
            assert!(warnings.iter().any(|w| w.starts_with("HIGH:")), "{bad}");
        }
        let monitor = evidence(Some("monitor"), list, Some("active"));
        assert!(super::lsm_warnings(&monitor, true)[0].contains("monitor mode"));
        let absent = evidence(None, Some("apparmor"), Some("inactive"));
        assert!(super::lsm_warnings(&absent, false)[0].contains("bpf is not"));
        assert_eq!(
            super::lsm_warnings(&evidence(None, list, None), false).len(),
            0
        );
    }

    #[test]
    fn apparmor_warnings_follow_the_failing_entries() {
        let warn = |state: &str, passed: bool| {
            super::apparmor_warning(&json!([{"state":state,"passed":passed}]))
        };
        assert_eq!(warn("confined", true), None);
        assert!(warn("unconfined", false).is_some_and(|w| w.contains("unconfined")));
        assert!(warn("unknown", false).is_some_and(|w| w.contains("root")));
        assert!(warn("no_process", false).is_some_and(|w| w.contains("no enforcing")));
    }

    #[test]
    fn signatures_need_a_record() {
        assert!(!super::signature_present("No signature table present"));
        assert!(super::signature_present(
            "signature 1\nimage signature issuers:"
        ));
    }
}
