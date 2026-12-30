// SPDX-License-Identifier: MPL-2.0
use anyhow::Result;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::FileTypeExt, path::PathBuf, process::Command};
use tungral_kernel::deployment::{managed::PUBLISHED_SESSION, sessions};
use tungral_kernel::{apparmor, host, read};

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

fn unit_properties(text: &str) -> Value {
    let get = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
    };
    json!({"active_state":get("ActiveState"),"sub_state":get("SubState"),"result":get("Result"),
        "restarts":get("NRestarts").and_then(|n| n.parse::<u64>().ok())})
}

/// The state of the loader's unit, null when systemd cannot be asked.
pub fn lsm_service() -> Value {
    command(
        "/usr/bin/systemctl",
        &[
            "show",
            "-p",
            "ActiveState,SubState,Result,NRestarts",
            "--",
            "tungral-lsm.service",
        ],
    )
    .map_or(Value::Null, |text| unit_properties(&text))
}

/// What the kernel holds. Needs root and is None when it cannot be read.
pub fn lsm_pins() -> Option<String> {
    command("/usr/local/libexec/tungral/tungral-monitor", &["--verify"])
}

/// What the kernel holds decides, the loader's report and unit only say whether it is current.
pub fn lsm_evidence(state: &Value) -> Value {
    let service = lsm_service();
    json!({"report":state["lsm"],"active_lsms":read("/sys/kernel/security/lsm"),
        "unit_state":service["active_state"],"service":service,
        "sample_age_seconds":state["lsm_sample_age_seconds"],"mode":state["lsm_mode"],
        "pins":lsm_pins()})
}

// Pinned links enforce without the loader. A loader that is gone is still named.
fn service_warning(service: &Value) -> Option<&'static str> {
    let restarted = service["restarts"].as_u64().is_some_and(|n| n > 0);
    let waiting = service["sub_state"]
        .as_str()
        .is_some_and(|sub| sub.starts_with("auto-restart"));
    match service["active_state"].as_str() {
        Some("active" | "reloading" | "deactivating") => None,
        Some("activating") if waiting || restarted => Some(
            "HIGH: the LSM loader keeps failing and is started again, \
             see lsm_service and journalctl -u tungral-lsm.service",
        ),
        Some("activating") => Some("The LSM loader is still starting"),
        Some("failed") => Some(
            "HIGH: tungral-lsm.service failed and is not started again, \
             see journalctl -u tungral-lsm.service",
        ),
        Some(_) => Some("HIGH: tungral-lsm.service is not running"),
        None => Some("The state of tungral-lsm.service cannot be read"),
    }
}

fn bpf_listed(evidence: &Value) -> Option<bool> {
    evidence["active_lsms"]
        .as_str()
        .map(|list| list.split(',').any(|name| name.trim() == "bpf"))
}

pub fn lsm_enforcing(evidence: &Value) -> bool {
    evidence["pins"] == "enforce" && bpf_listed(evidence) == Some(true)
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
    match evidence["pins"].as_str() {
        Some("enforce") => {
            if evidence["report"]["mode"] != "enforce" || evidence["unit_state"] != "active" {
                warnings.push(
                    "BPF LSM is enforced by the pinned links, but the loader report is not current",
                );
            }
        }
        Some("monitor") => {
            warnings.push("HIGH: BPF LSM is in monitor mode, no operation is denied")
        }
        Some("absent") => warnings.push("HIGH: no BPF LSM link is pinned, nothing is enforced"),
        Some("partial" | "foreign") => warnings.push(
            "HIGH: the pinned BPF LSM set is incomplete or not this project's, \
             enforcement is unconfirmed",
        ),
        _ => warnings.push("HIGH: the pinned BPF LSM links cannot be read, run doctor as root"),
    }
    warnings.extend(service_warning(&evidence["service"]));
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

fn helper_warning(status: &Value) -> Option<&'static str> {
    let needed = status
        .as_array()?
        .iter()
        .find_map(|entry| entry.get("local_rules_needed"))?;
    match needed.as_array() {
        Some(rules) if rules.is_empty() => None,
        Some(_) => Some(
            "The NetworkManager profile refuses an installed VPN plugin or pppd. \
             local_rules_needed under apparmor lists rules for local/tungral-NetworkManager",
        ),
        None => Some("Installed VPN plugins cannot be read, run doctor as root"),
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

fn session_warning(drop_in: Option<&str>) -> Option<&'static str> {
    (drop_in == Some(PUBLISHED_SESSION)).then_some(
        "The installed session-harden policy stops bubblewrap and with it the sandbox. `sudo tungral session-harden --commit` replaces it, then start a fresh user manager",
    )
}

fn policy_warning(state: &str) -> Option<&'static str> {
    match state {
        "degraded" => Some("HIGH: session-harden is not fully applied (see session_policy)"),
        "pending" => Some(
            "A user manager from before session-harden still runs, end all of that account's sessions (see session_policy)",
        ),
        "unknown" => Some("What session-harden covers cannot be read (see session_policy)"),
        _ => None,
    }
}

fn core_warning(core: &Value) -> Option<&'static str> {
    match core["handler"].as_str() {
        Some("discarded") => None,
        Some("file") => Some(
            "A process with a nonzero core limit writes its memory to disk when it crashes (see core_dumps)",
        ),
        Some("systemd-coredump" | "program") => Some(
            "HIGH: the kernel passes the memory of a crashed program to a handler, whatever the core limit is (see core_dumps)",
        ),
        _ => Some("What happens to the memory of a crashed program cannot be read"),
    }
}

fn storage_warning(state: &str) -> Option<&'static str> {
    match state {
        "degraded" => Some("HIGH: requested volatile storage is not fully active"),
        "pending_reboot" => Some("Volatile storage changes take effect after a reboot"),
        "recovery" => Some("Recovery boot: volatile storage is not active"),
        _ => None,
    }
}

/// A UKI is not rebuilt by a kernel package update.
fn kernels() -> Value {
    let tool = "/usr/bin/linux-version";
    let newest = command(tool, &["list"]).and_then(|list| {
        let mut args = vec!["sort", "--reverse"];
        args.extend(list.split_whitespace());
        if args.len() == 2 {
            return None;
        }
        command(tool, &args)?.lines().next().map(String::from)
    });
    json!({"running":read("/proc/sys/kernel/osrelease"),"newest_installed":newest})
}

fn kernel_warning(kernels: &Value) -> Option<&'static str> {
    match (
        kernels["running"].as_str(),
        kernels["newest_installed"].as_str(),
    ) {
        (Some(running), Some(newest)) if running == newest => None,
        (Some(_), Some(_)) => Some(
            "The running kernel is not the newest installed one, rebuild and sign the boot image (see kernel)",
        ),
        _ => Some("Whether a newer kernel is installed cannot be determined"),
    }
}

// What is installed, what the device allows and whether a launch works are separate facts.
fn runtimes() -> Value {
    let mut report = tungral_sandbox::runtimes();
    report["launch"] = tungral_sandbox::check(None);
    report
}

pub fn doctor(opts: Doctor) -> Result<()> {
    let state = tungral_net::status()?;
    let boot = boot(&state, &opts);
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok();
    let baseline = tungral_kernel::deployment::kernel_args::baseline_warning(cmdline.as_deref());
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
    warnings.extend(helper_warning(&apparmor));
    warnings.extend(tungral_net::firewall::warnings());
    let offline = tungral_net::offline_warnings();
    warnings.extend(offline.iter().map(String::as_str));
    warnings.extend(tungral_net::bluetooth::warnings());
    let kernel = kernels();
    warnings.extend(baseline.as_deref());
    let [(session, _), ..] = tungral_kernel::deployment::managed::session_files();
    warnings.extend(session_warning(
        std::fs::read_to_string(session).ok().as_deref(),
    ));
    let policy = sessions::status();
    warnings.extend(policy["state"].as_str().and_then(policy_warning));
    let core = sessions::core_dumps();
    warnings.extend(core_warning(&core));
    warnings.extend(kernel_warning(&kernel));
    let exposure = host::report();
    let unsaved = host::warnings(&exposure);
    warnings.extend(unsaved.iter().map(String::as_str));
    warnings.extend(tungral_attest::tpm::baseline_notice(
        tungral_attest::tpm::TRUST.as_ref(),
    ));
    let report = json!({"kernel":kernel,"exposure":exposure,"boot":boot,"warnings":warnings,"tpm":hardware(),"attestation":state["attestation_status"],
        "logind":sessions(),"apparmor":apparmor,"lsm":lsm["report"],"lsm_unit":lsm["unit_state"],"lsm_pins":lsm["pins"],
        "lsm_service":lsm["service"],"lsm_sample_age_seconds":lsm["sample_age_seconds"],"lsm_mode":lsm["mode"],
        "active_lsms":lsm["active_lsms"],"runtimes":runtimes(),"storage":storage,
        "session_policy":policy,"core_dumps":core});
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn only_the_published_session_policy_is_named() {
        let [(_, text), ..] = tungral_kernel::deployment::managed::session_files();
        assert!(super::session_warning(Some(super::PUBLISHED_SESSION)).is_some());
        assert!(super::session_warning(Some(text)).is_none());
        assert!(super::session_warning(None).is_none());
    }

    #[test]
    fn session_and_core_states_that_need_a_warning() {
        let warn = super::policy_warning;
        assert!(warn("degraded").is_some_and(|w| w.starts_with("HIGH:")));
        assert!(warn("pending").is_some() && warn("unknown").is_some());
        assert!(warn("off").is_none() && warn("active").is_none());
        let core = |handler: &str| super::core_warning(&json!({ "handler": handler }));
        assert!(core("discarded").is_none());
        assert!(core("program").is_some_and(|w| w.starts_with("HIGH:")));
        assert!(core("file").is_some() && core("unknown").is_some());
    }

    #[test]
    fn storage_states_that_need_a_warning() {
        let warn = super::storage_warning;
        assert!(warn("degraded").is_some_and(|w| w.starts_with("HIGH:")));
        assert!(warn("pending_reboot").is_some() && warn("recovery").is_some());
        assert!(warn("off").is_none() && warn("active").is_none());
    }

    #[test]
    fn a_loader_that_is_gone_is_named() {
        let unit = |text| super::service_warning(&super::unit_properties(text));
        assert!(unit("ActiveState=active\nSubState=running\nNRestarts=3").is_none());
        let looping =
            "Result=exit-code\nActiveState=activating\nSubState=auto-restart\nNRestarts=7";
        assert!(unit(looping).unwrap().contains("keeps failing"));
        assert_eq!(super::unit_properties(looping)["restarts"], 7);
        assert_eq!(super::unit_properties(looping)["result"], "exit-code");
        let retry = "ActiveState=activating\nSubState=start\nNRestarts=2";
        assert!(unit(retry).unwrap().starts_with("HIGH:"));
        assert!(
            unit("ActiveState=failed\nSubState=failed")
                .unwrap()
                .contains("failed")
        );
        assert!(
            unit("ActiveState=inactive\nSubState=dead")
                .unwrap()
                .starts_with("HIGH:")
        );
        assert!(
            super::service_warning(&json!(null))
                .unwrap()
                .contains("cannot be read")
        );
    }

    #[test]
    fn lsm_enforcement_is_judged_from_the_pinned_links() {
        let evidence = |pins: Option<&str>, mode: Option<&str>, list: Option<&str>, unit: &str| {
            let report = mode.map(|mode| json!({"mode":mode}));
            json!({"report":report,"active_lsms":list,"unit_state":unit,"pins":pins,
                "service":{"active_state":unit,"sub_state":"running","restarts":0}})
        };
        let list = Some("lockdown,capability,apparmor,bpf");
        let good = evidence(Some("enforce"), Some("enforce"), list, "active");
        assert!(super::lsm_enforcing(&good));
        assert!(super::lsm_warnings(&good, true).is_empty());
        // A report alone never counts, whatever it says.
        for pins in [
            None,
            Some("absent"),
            Some("partial"),
            Some("foreign"),
            Some("monitor"),
        ] {
            let bad = evidence(pins, Some("enforce"), list, "active");
            assert!(!super::lsm_enforcing(&bad), "{bad}");
            let warnings = super::lsm_warnings(&bad, true);
            assert!(warnings.iter().any(|w| w.starts_with("HIGH:")), "{bad}");
        }
        for list in [None, Some("apparmor,bpfilter")] {
            let bad = evidence(Some("enforce"), Some("enforce"), list, "active");
            assert!(!super::lsm_enforcing(&bad), "{bad}");
            assert!(!super::lsm_warnings(&bad, true).is_empty(), "{bad}");
        }
        // Pinned links enforce without the loader, and the stale report is named.
        for stale in [
            evidence(Some("enforce"), None, list, "failed"),
            evidence(Some("enforce"), Some("enforce"), list, "inactive"),
        ] {
            assert!(super::lsm_enforcing(&stale), "{stale}");
            assert!(super::lsm_warnings(&stale, true)[0].contains("report is not current"));
        }
        let monitor = evidence(Some("monitor"), Some("monitor"), list, "active");
        assert!(super::lsm_warnings(&monitor, true)[0].contains("monitor mode"));
        let absent = evidence(None, None, Some("apparmor"), "inactive");
        assert!(super::lsm_warnings(&absent, false)[0].contains("bpf is not"));
        assert_eq!(
            super::lsm_warnings(&evidence(None, None, list, ""), false).len(),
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
    fn refused_network_helpers_are_reported() {
        let warn = |row| super::helper_warning(&json!([row]));
        assert_eq!(warn(json!({})), None);
        assert_eq!(warn(json!({"local_rules_needed":[]})), None);
        assert!(
            warn(json!({"local_rules_needed":["x Ux,"]})).is_some_and(|w| w.contains("refuses"))
        );
        assert!(warn(json!({"local_rules_needed":null})).is_some_and(|w| w.contains("read")));
    }

    #[test]
    fn a_newer_or_unknown_kernel_is_reported() {
        let warn = |running: Option<&str>, newest: Option<&str>| {
            super::kernel_warning(&json!({"running":running,"newest_installed":newest}))
        };
        assert_eq!(warn(Some("6.12.1-amd64"), Some("6.12.1-amd64")), None);
        assert!(warn(Some("6.12.1-amd64"), Some("6.12.2-amd64")).is_some());
        assert!(warn(Some("6.12.1-amd64"), None).is_some_and(|w| w.contains("cannot")));
    }

    #[test]
    fn signatures_need_a_record() {
        assert!(!super::signature_present("No signature table present"));
        assert!(super::signature_present(
            "signature 1\nimage signature issuers:"
        ));
    }
}
