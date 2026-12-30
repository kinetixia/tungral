// SPDX-License-Identifier: MPL-2.0
mod files;
mod ssh;

use crate::diagnostics::{command, lsm_enforcing, lsm_evidence};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs, path::Path};
use tungral_kernel::{apparmor, deployment::sessions, probe};

#[derive(clap::Args)]
pub struct Audit {
    /// Fail if any scored or selected control lacks evidence.
    #[arg(long)]
    strict: bool,
    /// Map local checks to selected CIS Debian topics.
    #[arg(long)]
    cis: bool,
    /// Include DISA hardening topics with related NIST control families.
    #[arg(long)]
    stig: bool,
    /// Print the selected CIS or STIG checks as a Markdown table instead of JSON.
    #[arg(long)]
    markdown: bool,
}

const SCOPE: &str = "Selected hardening topics only. Local control IDs. No item of a CIS benchmark or DISA STIG was checked. No certification.";

/// `Unknown` is a reading that is missing. It is neither a pass nor a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    Unknown,
    NotApplicable,
}

impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }

    fn of(passed: bool) -> Self {
        if passed { Self::Pass } else { Self::Fail }
    }
}

fn kernel_check(check: &Value) -> Verdict {
    if check["actual"].is_null() {
        Verdict::Unknown
    } else {
        Verdict::of(check["passed"] == true)
    }
}

fn core_verdict(core: &Value) -> Verdict {
    match core["handler"].as_str() {
        None | Some("unknown") => Verdict::Unknown,
        _ => Verdict::of(core["passed"] == true),
    }
}

fn session_verdict(session: &Value) -> Verdict {
    // A policy file that is missing or differs is a finding whatever else cannot be read.
    let absent = session["files"].as_array().is_some_and(|files| {
        files.iter().any(|f| {
            matches!(
                f["state"].as_str(),
                Some("missing" | "published" | "edited")
            )
        })
    });
    match session["state"].as_str() {
        None => Verdict::Unknown,
        Some("unknown") if !absent => Verdict::Unknown,
        state => Verdict::of(state == Some("active")),
    }
}

fn apparmor_verdict(profiles: &Value) -> Verdict {
    if apparmor::passed(profiles) {
        return Verdict::Pass;
    }
    let found = profiles.as_array().is_some_and(|list| {
        list.iter().any(|p| {
            p["passed"] != true
                && (p["state"] == "unconfined"
                    || (p["state"] != "unknown"
                        && p["mode"] != "unavailable"
                        && p["program_installed"].is_boolean()))
        })
    });
    if found {
        Verdict::Fail
    } else {
        Verdict::Unknown
    }
}

fn lsm_verdict(evidence: &Value) -> Verdict {
    let listed = evidence["active_lsms"]
        .as_str()
        .map(|list| list.split(',').any(|name| name.trim() == "bpf"));
    let open = matches!(
        evidence["pins"].as_str(),
        Some("absent" | "partial" | "foreign" | "monitor")
    );
    if lsm_enforcing(evidence) {
        Verdict::Pass
    } else if open || listed == Some(false) {
        Verdict::Fail
    } else {
        Verdict::Unknown
    }
}

/// The options of one mount point, an inner None when nothing is mounted there.
fn mount(mountinfo: Option<&str>, path: &str) -> Option<Option<String>> {
    Some(
        mountinfo?
            .lines()
            .rev()
            .find(|line| line.split_whitespace().nth(4) == Some(path))
            .and_then(|line| line.split_whitespace().nth(5))
            .map(String::from),
    )
}

fn mount_verdict(options: &Option<Option<String>>) -> Verdict {
    match options {
        None => Verdict::Unknown,
        Some(options) => Verdict::of(options.as_ref().is_some_and(|s| {
            ["nosuid", "nodev"]
                .iter()
                .all(|flag| s.split(',').any(|p| p == *flag))
        })),
    }
}

fn service_verdict(unit: Option<&str>) -> Verdict {
    let Some(unit) = unit else {
        return Verdict::Unknown;
    };
    Verdict::of(
        [
            "NoNewPrivileges=yes",
            "LimitCORE=0",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "ActiveState=active",
        ]
        .iter()
        .all(|k| unit.lines().any(|l| l == *k)),
    )
}

fn firewall_verdict(firewall: &Value) -> Verdict {
    match firewall["state"].as_str() {
        Some("match") => Verdict::of(
            ["input", "forward", "output"]
                .iter()
                .all(|chain| firewall[chain] == "drop"),
        ),
        Some("differs" | "absent") => Verdict::Fail,
        _ => Verdict::Unknown,
    }
}

fn attestation_verdict(state: &Value) -> Verdict {
    match state["attestation_status"].as_str() {
        Some("valid") if state["attestation"] == true => Verdict::Pass,
        Some("failed") => Verdict::Fail,
        _ => Verdict::Unknown,
    }
}

fn baseline(state: &Value, opts: &Audit) -> Vec<Value> {
    let mut rows = Vec::new();
    let mut add = |id: &str,
                   topic: &str,
                   control: &str,
                   severity: &str,
                   verdict: Verdict,
                   evidence: Value| {
        let mut mappings = Vec::new();
        if opts.cis {
            mappings.push(format!(
                "CIS topic: {topic} (not an item of the CIS Debian Linux 13 Benchmark)"
            ));
        }
        if opts.stig {
            mappings.push(format!(
                "STIG topic: {topic} (not a DISA STIG item) / NIST SP 800-53 {control}"
            ));
        }
        rows.push(
            json!({"control_id":id,"severity":severity,"status":verdict.name(),
            "evidence":evidence,"mapping":mappings}),
        );
    };
    for check in state["checks"].as_array().into_iter().flatten() {
        let key = check["control"].as_str().unwrap_or_default();
        let (topic, control) = match key {
            "secure-boot" | "dm-verity-ro" | "lockdown" => ("Boot integrity", "SI-7"),
            "apparmor" | "landlock" | "bpf" => ("Mandatory access controls", "AC-3"),
            "cpu-vulnerabilities" => ("Kernel hardening", "CM-6"),
            _ if key.starts_with("fs.") => ("Filesystem protections", "AC-6"),
            _ if key.contains('.') && !key.contains('=') => ("Kernel hardening", "CM-6"),
            _ => continue,
        };
        add(
            &format!("TG-{key}"),
            topic,
            control,
            "high",
            kernel_check(check),
            check.clone(),
        );
    }
    let core = sessions::core_dumps();
    add(
        "TG-CORE-01",
        "Core dumps",
        "CM-6",
        "high",
        core_verdict(&core),
        core,
    );
    let session = sessions::status();
    add(
        "TG-SESSION-01",
        "Session privilege restrictions",
        "AC-6",
        "medium",
        session_verdict(&session),
        session,
    );
    let profiles = apparmor::status(false).unwrap_or_default();
    add(
        "TG-AA-01",
        "Mandatory access controls",
        "AC-3",
        "high",
        apparmor_verdict(&profiles),
        profiles,
    );
    let lsm = lsm_evidence(state);
    add(
        "TG-LSM-01",
        "Kernel hardening",
        "CM-6",
        "high",
        lsm_verdict(&lsm),
        lsm,
    );
    for (path, kind) in [
        ("/etc", files::Kind::Directory),
        ("/etc/passwd", files::Kind::Public),
        ("/etc/shadow", files::Kind::Secret),
        ("/etc/group", files::Kind::Public),
        ("/etc/gshadow", files::Kind::Secret),
    ] {
        let (verdict, evidence) = files::check(Path::new(path), kind);
        add(
            &format!("TG-{path}"),
            "Account database permissions",
            "AC-6",
            "high",
            verdict,
            evidence,
        );
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok();
    for dir in ["/tmp", "/var/tmp", "/run/user"] {
        let options = mount(mountinfo.as_deref(), dir);
        add(
            &format!("TG-mount-{dir}"),
            "Temporary filesystem mount options",
            "CM-6",
            "medium",
            mount_verdict(&options),
            json!({"path":dir,"options":options.flatten()}),
        );
    }
    let unit = command(
        "/usr/bin/systemctl",
        &[
            "show",
            "tungrald.service",
            "-p",
            "NoNewPrivileges,LimitCORE,ProtectSystem,ProtectHome,PrivateTmp,ActiveState",
        ],
    );
    add(
        "TG-SERVICE-01",
        "Service least privilege",
        "AC-6",
        "medium",
        service_verdict(unit.as_deref()),
        json!(unit),
    );
    let firewall = tungral_net::firewall::evidence();
    add(
        "TG-FW-01",
        "Default deny firewall",
        "SC-7(5)",
        "high",
        firewall_verdict(&firewall),
        firewall,
    );
    add(
        "TG-TPM-01",
        "Platform integrity",
        "SI-7",
        "high",
        attestation_verdict(state),
        state["attestation_status"].clone(),
    );
    let (verdict, evidence) = ssh::check();
    add(
        "TG-SSH-01",
        "SSH direct root and empty passwords",
        "AC-17",
        "high",
        verdict,
        evidence,
    );
    rows
}

fn markdown(controls: &[Value]) -> String {
    let mut text = format!(
        "# Tungral baseline\n\n{SCOPE}\n\n| Control | Mapping | Severity | Status | Evidence |\n|---|---|---|---|---|"
    );
    let escape = |v: &Value| {
        v.to_string()
            .replace('|', "&#124;")
            .replace('<', "&lt;")
            .replace(char::from(96), "&#96;")
    };
    for c in controls {
        let field = |key: &str| c[key].as_str().unwrap_or_default();
        text.push_str(&format!(
            "\n| {} | {} | {} | {} | {} |",
            field("control_id"),
            escape(&c["mapping"]),
            field("severity"),
            field("status"),
            escape(&c["evidence"])
        ));
    }
    text
}

/// Strict mode needs every selected row to be met or without a subject.
fn met(controls: &[Value]) -> bool {
    controls
        .iter()
        .all(|c| c["status"] == "pass" || c["status"] == "not_applicable")
}

pub fn audit(opts: Audit) -> Result<()> {
    let mut state = tungral_net::status()?;
    let mut ok = state["score"] == 100;
    ensure!(
        !opts.markdown || opts.cis || opts.stig,
        "Select --cis or --stig for Markdown"
    );
    if opts.cis || opts.stig {
        let (controls, errors) = probe::report(|| baseline(&state, &opts));
        crate::diagnostics::add_errors(&mut state, errors);
        ok &= met(&controls);
        if opts.markdown {
            println!("{}", markdown(&controls));
        }
        state["controls"] = json!(controls);
        state["scope"] = json!(SCOPE);
    }
    ok &= state["errors"].as_array().is_some_and(Vec::is_empty);
    if !opts.markdown {
        println!("{}", serde_json::to_string_pretty(&state)?);
    }
    ensure!(!opts.strict || ok, "Incomplete audit compliance");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_reading_is_unknown() {
        use Verdict::{Fail, Pass, Unknown};
        let check = |actual: Value, passed| kernel_check(&json!({"actual":actual,"passed":passed}));
        assert_eq!(check(json!(null), false), Unknown);
        assert_eq!(check(json!("0"), false), Fail);
        assert_eq!(check(json!("1"), true), Pass);
        let core = |handler| core_verdict(&json!({"handler":handler,"passed":false}));
        assert_eq!((core("unknown"), core("file")), (Unknown, Fail));
        let session =
            |state, file| session_verdict(&json!({"state":state,"files":[{"state":file}]}));
        assert_eq!(session("unknown", "current"), Unknown);
        assert_eq!(session("unknown", "unreadable"), Unknown);
        assert_eq!(session("unknown", "missing"), Fail);
        assert_eq!(session("active", "current"), Pass);
        assert_eq!(session("degraded", "current"), Fail);
        assert_eq!(apparmor_verdict(&json!(null)), Unknown);
        let profile = |state, mode, present: Value| {
            apparmor_verdict(&json!([{"passed":false,"state":state,"mode":mode,
                "program_installed":present}]))
        };
        assert_eq!(profile("no_process", "unavailable", json!(true)), Unknown);
        assert_eq!(profile("unknown", "enforce", json!(true)), Unknown);
        assert_eq!(profile("no_process", "unloaded", json!(true)), Fail);
        assert_eq!(profile("unconfined", "unavailable", json!(true)), Fail);
        let lsm = |pins: Value, list: Value| lsm_verdict(&json!({"pins":pins,"active_lsms":list}));
        assert_eq!(lsm(json!("enforce"), json!("lockdown,bpf")), Pass);
        assert_eq!(lsm(json!(null), json!("lockdown,bpf")), Unknown);
        assert_eq!(lsm(json!("enforce"), json!(null)), Unknown);
        assert_eq!(lsm(json!("absent"), json!(null)), Fail);
        assert_eq!(lsm(json!(null), json!("apparmor")), Fail);
        let info = "1 2 0:3 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw";
        assert_eq!(mount_verdict(&mount(None, "/tmp")), Unknown);
        assert_eq!(mount_verdict(&mount(Some(info), "/tmp")), Pass);
        assert_eq!(mount_verdict(&mount(Some(info), "/var/tmp")), Fail);
        assert_eq!(service_verdict(None), Unknown);
        assert_eq!(service_verdict(Some("ActiveState=inactive")), Fail);
        let attest = |status, value: Value| {
            attestation_verdict(&json!({"attestation_status":status,"attestation":value}))
        };
        assert_eq!(attest("unavailable", json!(null)), Unknown);
        assert_eq!(attest("failed", json!(false)), Fail);
        assert_eq!(attest("valid", json!(true)), Pass);
    }

    #[test]
    fn only_the_compared_default_deny_passes() {
        let firewall = |state, forward: Value| {
            firewall_verdict(
                &json!({"state":state,"input":"drop","forward":forward,"output":"drop"}),
            )
        };
        assert_eq!(firewall("match", json!("drop")), Verdict::Pass);
        assert_eq!(firewall("match", json!(null)), Verdict::Fail);
        assert_eq!(firewall("match", json!("accept")), Verdict::Fail);
        assert_eq!(firewall("differs", json!("drop")), Verdict::Fail);
        assert_eq!(firewall("absent", json!(null)), Verdict::Fail);
        assert_eq!(firewall("unknown", json!(null)), Verdict::Unknown);
    }

    #[test]
    fn unknown_rows_fail_strict_and_markdown_shows_the_same() {
        let row = |id: &str, status: &str| {
            json!({"control_id":id,"severity":"high","status":status,
                "mapping":["a | b"],"evidence":{"x":"<y>"}})
        };
        let rows = [row("A", "pass"), row("B", "not_applicable")];
        assert!(met(&rows));
        for status in ["fail", "unknown"] {
            assert!(!met(&[row("A", "pass"), row("C", status)]));
        }
        let rows = [row("A", "pass"), row("B", "unknown")];
        let text = markdown(&rows);
        let table: Vec<_> = text
            .lines()
            .filter(|l| l.starts_with("| "))
            .skip(1)
            .collect();
        assert_eq!(table.len(), rows.len());
        for (line, row) in table.iter().zip(&rows) {
            let cells: Vec<_> = line.split(" | ").collect();
            assert_eq!(cells[0].trim_start_matches("| "), row["control_id"]);
            assert_eq!(cells[3], row["status"]);
            assert!(cells[1].contains("a &#124; b"));
        }
    }
}
