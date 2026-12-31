// SPDX-License-Identifier: MPL-2.0
use crate::boot;
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::FileTypeExt,
    path::{Path, PathBuf},
    process::Command,
};
use tungral_kernel::deployment::{managed::PUBLISHED_SESSION, sessions};
use tungral_kernel::{apparmor, host, probe, read};
use tungral_net::lsm;

/// Exit status of `doctor` and `status` when `errors` names a check that could not be made.
pub const INCOMPLETE: i32 = 3;

/// The output of a helper that ended well within its limit.
pub fn command(tool: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(tool);
    let out = probe::bounded(command.args(args).env("LC_ALL", "C"), probe::HELPER).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Append the failed checks of the enclosing report to those the report already lists.
pub fn add_errors(report: &mut Value, errors: Vec<Value>) -> bool {
    let mut all = report["errors"].as_array().cloned().unwrap_or_default();
    all.extend(
        errors
            .into_iter()
            .filter(|e| !report["errors"].as_array().is_some_and(|a| a.contains(e))),
    );
    let complete = all.is_empty();
    report["errors"] = Value::Array(all);
    complete
}
pub(crate) fn passed(state: &Value, name: &str) -> bool {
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
    let shown = command(
        "/usr/bin/systemctl",
        &[
            "show",
            "-p",
            "ActiveState,SubState,Result,NRestarts",
            "--",
            "tungral-lsm.service",
        ],
    );
    if shown.is_none() {
        probe::failed(
            "lsm_service",
            "systemd cannot be asked about tungral-lsm.service",
        );
    }
    shown.map_or(Value::Null, |text| unit_properties(&text))
}

/// What the kernel holds. Needs root and is None when it cannot be read.
pub fn lsm_pins() -> Option<String> {
    let pins = command("/usr/local/libexec/tungral/tungral-monitor", &["--verify"]);
    // Without root the pins are unknown by design, which the warnings say.
    if pins.is_none() && lsm::installed() && rustix::process::geteuid().is_root() {
        probe::failed("lsm_pins", "the pinned BPF LSM links cannot be verified");
    }
    pins
}

/// What the kernel holds decides, the loader's report and unit only say whether it is current.
pub fn lsm_evidence(state: &Value) -> Value {
    let service = lsm_service();
    let mut evidence = json!({"report":state["lsm"],"active_lsms":read("/sys/kernel/security/lsm"),
        "unit_state":service["active_state"],"service":service,
        "sample_age_seconds":state["lsm_sample_age_seconds"],"mode":state["lsm_mode"],
        "pins":lsm_pins(),"installed":lsm::installed()});
    evidence["state"] = json!(lsm_state(&evidence));
    evidence
}

fn loader_failing(service: &Value) -> bool {
    let restarted = service["restarts"].as_u64().is_some_and(|n| n > 0);
    let waiting = service["sub_state"]
        .as_str()
        .is_some_and(|sub| sub.starts_with("auto-restart"));
    match service["active_state"].as_str() {
        Some("activating") => waiting || restarted,
        // The unit runs a command after a failed attempt, before it waits for the next one.
        Some("deactivating") => service["result"].as_str().is_some_and(|r| r != "success"),
        state => state == Some("failed"),
    }
}

/// enforced, monitor, not_installed, degraded or unknown.
pub fn lsm_state(evidence: &Value) -> &'static str {
    // Without the pins a current report of monitor mode still shows that nothing is denied.
    let sampled = (evidence["report"]["mode"] == "monitor").then_some("monitor");
    lsm::state(
        bpf_listed(evidence),
        evidence["pins"].as_str().or(sampled),
        loader_failing(&evidence["service"]),
        evidence["installed"] == true,
    )
}

/// Include observed execution attempts even on a healthy loader.
pub fn lsm_issues(evidence: &Value) -> Vec<&'static str> {
    if evidence["state"] == "degraded" {
        lsm_warnings(evidence, true)
    } else {
        crate::execution::warning(&evidence["report"])
            .into_iter()
            .collect()
    }
}

// Pinned links enforce without the loader. A loader that is gone is still named.
fn service_warning(service: &Value) -> Option<&'static str> {
    match service["active_state"].as_str() {
        Some("active" | "reloading") => None,
        Some("activating" | "deactivating") if loader_failing(service) => Some(
            "HIGH: the LSM loader keeps failing and is started again, \
             see lsm_service and journalctl -u tungral-lsm.service",
        ),
        Some("activating") => Some("The LSM loader is still starting"),
        Some("deactivating") => None,
        Some("failed") => Some(
            "HIGH: tungral-lsm.service failed and is not started again, \
             see journalctl -u tungral-lsm.service",
        ),
        Some(_) => Some("HIGH: tungral-lsm.service is not running"),
        None => Some("The state of tungral-lsm.service cannot be read"),
    }
}

fn bpf_listed(evidence: &Value) -> Option<bool> {
    lsm::bpf_listed(evidence["active_lsms"].as_str())
}

fn lsm_warnings(evidence: &Value, installed: bool) -> Vec<&'static str> {
    let listed = bpf_listed(evidence);
    let mut warnings = Vec::new();
    warnings.extend(crate::execution::warning(&evidence["report"]));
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

/// What the kernel reports about the TPM, as information. It does not tell what backs it.
fn hardware() -> Value {
    let index = tungral_kernel::tpm_device()
        .and_then(|path| tungral_kernel::tpm_index(&path))
        .unwrap_or_default();
    let devices = [format!("/dev/tpmrm{index}"), format!("/dev/tpm{index}")].map(|p| {
        json!({
        "present":fs::symlink_metadata(&p).is_ok_and(|m|m.file_type().is_char_device()),"path":p})
    });
    let class = format!("/sys/class/tpm/tpm{index}");
    let device = Path::new(&class).join("device");
    let first = |names: &[&str]| names.iter().find_map(|name| read(device.join(name)));
    let driver = fs::read_link(device.join("driver"))
        .ok()
        .and_then(|link| Some(link.file_name()?.to_string_lossy().into_owned()));
    json!({"devices":devices,"major_version":read(format!("{class}/tpm_version_major")),
        "driver":driver,
        "firmware_id":first(&["firmware_node/hid","hid","modalias"]),
        "firmware_description":first(&["firmware_node/description","description"])})
}

/// Whether one of `ids` sessions is graphical. None when not every type was read.
fn graphical(shown: &str, ids: usize, succeeded: bool) -> Option<bool> {
    let types: Vec<_> = shown
        .lines()
        .filter_map(|line| line.strip_prefix("Type="))
        .collect();
    if types
        .iter()
        .any(|t| matches!(*t, "x11" | "wayland" | "mir"))
    {
        Some(true)
    } else {
        (succeeded && types.len() == ids).then_some(false)
    }
}

/// One call lists the sessions and one reads the types of all of them.
fn sessions() -> Value {
    let loginctl = |args: &[&str]| {
        let mut command = Command::new("/usr/bin/loginctl");
        probe::bounded(command.args(args).env("LC_ALL", "C"), probe::HELPER)
    };
    let timed_out = |e: &std::io::Error| e.kind() == std::io::ErrorKind::TimedOut;
    let listed = loginctl(&["list-sessions", "--no-legend", "--no-pager"]);
    let mut late = listed.as_ref().is_err_and(timed_out);
    let rows = listed
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
    let found = rows.as_ref().and_then(|rows| {
        let ids: Vec<_> = rows
            .lines()
            .filter_map(|row| row.split_whitespace().next())
            .collect();
        if ids.is_empty() {
            return Some(false);
        }
        let mut args = vec!["show-session", "--property=Type", "--"];
        args.extend(&ids);
        let shown = loginctl(&args);
        late |= shown.as_ref().is_err_and(timed_out);
        let out = shown.ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        graphical(&text, ids.len(), out.status.success())
    });
    if rows.is_none() {
        probe::failed("logind", "the sessions cannot be listed");
    } else if found.is_none() {
        probe::failed("logind", "not every session type can be read");
    }
    json!({"responding":rows.is_some(),"graphical_session":found,"timed_out":late})
}

#[derive(clap::Args)]
pub struct Doctor {
    /// Local account for the startup inventory. Defaults to the invoking sudo account.
    #[arg(long)]
    account: Option<String>,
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
        "unknown" => Some("The state of volatile storage cannot be read (see errors)"),
        "degraded" => Some("HIGH: requested volatile storage is not fully active"),
        "pending_reboot" => Some("Volatile storage changes take effect after a reboot"),
        "recovery" => Some("Recovery boot: volatile storage is not active"),
        _ => None,
    }
}

fn scrub_warning(storage: &Value) -> Option<&'static str> {
    match storage["previous_scrub"]["state"].as_str()? {
        "completed" => None,
        "skipped" => Some("The shutdown scrub of the previous boot was skipped for lack of memory"),
        "failed" => Some("The shutdown scrub of the previous boot failed"),
        "interrupted" => Some("The shutdown scrub of the previous boot did not finish"),
        // Without volatile storage no scrub runs.
        "no_record" if storage["configured"] != true => None,
        "no_record" => Some("No record shows that a shutdown scrub ran in the previous boot"),
        _ => Some("The outcome of the previous shutdown scrub cannot be read"),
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
    if newest.is_none() {
        probe::failed("kernel", "the installed kernel versions cannot be listed");
    }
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
    // The launch has its own limits: 75 seconds for the client, 60 for the unit.
    report["launch"] = probe::apart(|| tungral_sandbox::check(None));
    report
}

pub fn doctor(opts: Doctor) -> Result<()> {
    let (report, errors) = probe::report(|| collect(&opts));
    let mut report = report?;
    let complete = add_errors(&mut report, errors);
    if !complete && let Some(warnings) = report["warnings"].as_array_mut() {
        warnings.push(json!("The report is incomplete, see errors"));
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !complete {
        std::process::exit(INCOMPLETE);
    }
    Ok(())
}

fn protection_controls(state: &Value, report: &Value, account: Option<&str>) -> Value {
    let host = crate::platform::host();
    let secure = state["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|c| c["control"] == "secure-boot"))
        .filter(|c| c["actual"].is_string())
        .and_then(|c| c["passed"].as_bool());
    let requirements = crate::platform::boot_requirements(
        state["profile"]["name"].as_str().unwrap_or(""),
        &report["tpm"],
        secure,
    );
    let mut controls = json!({});
    let mut add = |id: &str, required: bool, evidence: Value, action: &str| {
        let state = evidence["state"].as_str().unwrap_or("unknown");
        controls[id] =
            json!({"state":state,"required":required,"evidence":evidence,"action":action});
    };
    add(
        "platform",
        true,
        host,
        "Use Debian 13 and boot Linux 6.12 or later.",
    );
    add(
        "boot_requirements",
        requirements["required"] == true,
        requirements,
        "Check the TPM version and firmware Secure Boot settings. Verify attestation separately.",
    );
    add(
        "temporary_mounts",
        false,
        crate::local::mounts(),
        "Review nested mounts before tungral mount-policy --commit.",
    );
    add(
        "autostart",
        false,
        crate::local::inventory_status(account).unwrap_or_else(|_| json!({"state":"unknown"})),
        "Run doctor as root with --account NAME. Review autostart diff before changing the baseline.",
    );
    add(
        "execution",
        true,
        json!({"state":crate::execution::EXEC.pinned(),"sample":report["lsm"],"pins":report["lsm_pins"]}),
        "Check the pinned links as root and inspect tungral exec-policy --status.",
    );
    let trial = if !rustix::process::geteuid().is_root() {
        None
    } else if fs::symlink_metadata("/var/lib/tungral/trial.json")
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        Some(json!({"state":"no_record"}))
    } else if Path::new("/usr/local/libexec/tungral/update.py").is_file() {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LC_ALL", "C.UTF-8")
            .args(["-IB", "/usr/local/libexec/tungral/update.py", "status"]);
        probe::bounded(&mut cmd, probe::HELPER)
            .ok()
            .filter(|out| out.status.success())
            .and_then(|out| serde_json::from_slice::<Value>(&out.stdout).ok())
    } else {
        None
    };
    add(
        "boot_trial",
        false,
        trial.unwrap_or_else(|| json!({"state":"unknown"})),
        "Inspect update --status as root. Verify the running UKI and root before changing the boot default.",
    );
    let mut menu = crate::launchers::menu_status();
    menu["sandbox_probe"] = report["runtimes"]["launch"]["result"].clone();
    add(
        "shortcuts",
        false,
        menu,
        "Run tungral wrappers status in the target desktop session. Check user overrides.",
    );
    let labels = crate::armor::status();
    add(
        "session_labels",
        false,
        labels,
        "Inspect process labels and start a complain trial before enforcement.",
    );
    add(
        "root_guard",
        false,
        json!({"state":report["root_guard"],"trusted_loaders_ready":report["lsm"]["trusted_loaders_ready"]}),
        "Verify the loader and review tungral root-guard --status as root.",
    );
    add(
        "egress",
        false,
        tungral_net::firewall::egress::status(),
        "Check the loopback resolver and slice. Use a timed firewall trial on a local console.",
    );
    controls
}

fn collect(opts: &Doctor) -> Result<Value> {
    let state = tungral_net::status()?;
    let boot = boot::report(
        &state,
        &boot::Inputs {
            uki: &opts.uki,
            cert: opts.cert.as_deref(),
            verity: &opts.verity,
            image: opts.image.as_deref(),
        },
    );
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok();
    let baseline = tungral_kernel::deployment::kernel_args::baseline_warning(cmdline.as_deref());
    let boot_warnings = boot::warnings(&boot);
    let mut warnings: Vec<&str> = boot_warnings.iter().map(String::as_str).collect();
    let mut storage = tungral_kernel::deployment::storage::status().unwrap_or_else(|e| {
        probe::failed("storage", &format!("{e:#}"));
        json!({"state":"unknown"})
    });
    storage["previous_scrub"] = tungral_amnesia::scrub::previous();
    warnings.extend(storage["state"].as_str().and_then(storage_warning));
    warnings.extend(scrub_warning(&storage));
    let residue: Vec<String> = if storage["configured"] == true {
        let found = tungral_kernel::deployment::storage::residue_warnings(&storage);
        found.iter().map(|text| format!("HIGH: {text}")).collect()
    } else {
        Vec::new()
    };
    warnings.extend(residue.iter().map(String::as_str));
    let lsm = lsm_evidence(&state);
    warnings.extend(lsm_warnings(&lsm, lsm["installed"] == true));
    let apparmor = apparmor::status(false).unwrap_or_else(|e| {
        probe::failed("apparmor", &format!("{e:#}"));
        Value::Null
    });
    warnings.extend(apparmor_warning(&apparmor));
    warnings.extend(helper_warning(&apparmor));
    warnings.extend(tungral_net::firewall::warnings());
    let offline = tungral_net::offline_warnings();
    warnings.extend(offline.iter().map(String::as_str));
    warnings.extend(tungral_net::bluetooth::warnings());
    let history = tungral_kernel::deployment::history::warnings();
    warnings.extend(history.iter().map(String::as_str));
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
    let runtimes = runtimes();
    let launchers = crate::launchers::report(&runtimes["launch"]);
    let mut report = json!({"kernel":kernel,"exposure":exposure,"boot":boot,"warnings":warnings,"tpm":hardware(),"attestation":state["attestation_status"],
        "logind":sessions(),"apparmor":apparmor,"lsm":lsm["report"],"lsm_unit":lsm["unit_state"],"lsm_pins":lsm["pins"],
        "lsm_service":lsm["service"],"lsm_sample_age_seconds":lsm["sample_age_seconds"],"lsm_mode":lsm["mode"],
        "active_lsms":lsm["active_lsms"],"runtimes":runtimes,"launchers":launchers,"storage":storage,
        "session_policy":policy,"core_dumps":core,"profile":state["profile"],
        "errors":state["errors"],"sample_boot_seconds":state["sample_boot_seconds"]});
    report["lsm_state"] = lsm["state"].clone();
    report["lsm_issues"] = json!(lsm_issues(&lsm));
    report["lsm_scope"] = json!(lsm::SCOPE);
    report["root_guard"] = json!(crate::execution::ROOT.pinned());
    report["protections"] = protection_controls(&state, &report, opts.account.as_deref());
    if report["protections"]["session_labels"]["state"] == "degraded" {
        warnings.push("Session AppArmor profiles and the user manager drop-in disagree. New logins may fail with 231/APPARMOR. Run tungral session-armor rollback --commit from a separate console or reboot.");
    }
    if report["protections"]["boot_requirements"]["state"] == "degraded" {
        warnings.push("The active profile lacks required or verifiable boot hardware. See protections.boot_requirements.");
    }
    if report["protections"]["platform"]["state"] != "supported" {
        warnings.push("The running OS or kernel is unsupported or could not be verified.");
    }
    report["warnings"] = json!(warnings);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn session_types_are_read_from_one_answer() {
        let read = super::graphical;
        assert_eq!(read("Type=tty\n\nType=wayland\n", 2, true), Some(true));
        assert_eq!(read("Type=tty\n\nType=unspecified\n", 2, true), Some(false));
        // A session that ended between the two calls leaves the answer open.
        assert_eq!(read("Type=tty\n", 2, true), None);
        assert_eq!(read("Type=tty\n\nType=tty\n", 2, false), None);
        assert_eq!(read("Type=x11\n", 2, false), Some(true));
    }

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
    fn only_a_completed_scrub_is_quiet() {
        let warned = |state: &str, configured| {
            let storage = json!({"configured":configured,"previous_scrub":{"state":state}});
            super::scrub_warning(&storage).is_some()
        };
        assert!(!warned("completed", true) && !warned("no_record", false));
        for state in ["skipped", "failed", "interrupted", "unknown", "no_record"] {
            assert!(warned(state, true), "{state}");
        }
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
        assert_eq!(super::lsm_state(&good), "enforced");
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
            assert_ne!(super::lsm_state(&bad), "enforced", "{bad}");
            let warnings = super::lsm_warnings(&bad, true);
            assert!(warnings.iter().any(|w| w.starts_with("HIGH:")), "{bad}");
        }
        for list in [None, Some("apparmor,bpfilter")] {
            let bad = evidence(Some("enforce"), Some("enforce"), list, "active");
            assert_ne!(super::lsm_state(&bad), "enforced", "{bad}");
            assert!(!super::lsm_warnings(&bad, true).is_empty(), "{bad}");
        }
        // Pinned links enforce without the loader, and the stale report is named.
        for stale in [
            evidence(Some("enforce"), None, list, "failed"),
            evidence(Some("enforce"), Some("enforce"), list, "inactive"),
        ] {
            assert_eq!(super::lsm_state(&stale), "enforced", "{stale}");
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
    fn lsm_state_and_reasons_follow_the_evidence() {
        let judged = |pins: Option<&str>, mode: &str, list: &str, unit: &str, sub: &str| {
            let mut evidence = json!({"report":{"mode":mode},"active_lsms":list,"pins":pins,
                "unit_state":unit,"installed":true,
                "service":{"active_state":unit,"sub_state":sub,"restarts":0}});
            evidence["state"] = json!(super::lsm_state(&evidence));
            let issues = super::lsm_issues(&evidence);
            assert_eq!(
                !issues.is_empty(),
                evidence["state"] == "degraded",
                "{issues:?}"
            );
            (evidence["state"].as_str().unwrap().to_owned(), issues)
        };
        let (list, run) = ("lockdown,apparmor,bpf", "running");
        let enforce = Some("enforce");
        assert_eq!(
            judged(enforce, "enforce", list, "active", run).0,
            "enforced"
        );
        assert_eq!(judged(None, "enforce", list, "active", run).0, "unknown");
        assert_eq!(judged(None, "monitor", list, "active", run).0, "monitor");
        let (state, issues) = judged(None, "", list, "failed", "failed");
        assert_eq!(state, "degraded");
        assert!(
            issues
                .iter()
                .any(|w| w.contains("failed and is not started"))
        );
        let (state, issues) = judged(None, "", list, "activating", "auto-restart");
        assert_eq!(state, "degraded");
        assert!(issues.iter().any(|w| w.contains("keeps failing")));
        // Between a failed attempt and the wait for the next one the state stays the same.
        for (result, state) in [("exit-code", "degraded"), ("success", "unknown")] {
            let mut evidence = json!({"active_lsms":list,"pins":null,"installed":true,
                "service":{"active_state":"deactivating","sub_state":"stop-post","result":result,"restarts":3}});
            evidence["state"] = json!(super::lsm_state(&evidence));
            assert_eq!(evidence["state"], state, "{result}");
            let named = super::lsm_issues(&evidence)
                .iter()
                .any(|w| w.contains("keeps failing"));
            assert_eq!(named, state == "degraded", "{result}");
        }
        let (state, issues) = judged(Some("absent"), "", "apparmor", "failed", "failed");
        assert_eq!(state, "degraded");
        assert!(issues[0].contains("bpf is not in the active LSM list"));
        assert_eq!(judged(None, "", list, "activating", "start").0, "unknown");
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
}
