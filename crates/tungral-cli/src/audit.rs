// SPDX-License-Identifier: MPL-2.0
use crate::diagnostics::{command, lsm_enforcing, lsm_evidence};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::MetadataExt, path::Path};
use tungral_kernel::{apparmor, deployment::sessions, read};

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

fn protected_file(path: &str, mask: u32) -> Value {
    match fs::symlink_metadata(path) {
        Ok(m) => json!({"path":path,"uid":m.uid(),"mode":format!("{:04o}",m.mode()&0o7777),
            "safe":m.is_file() && m.uid()==0 && m.mode()&mask==0}),
        Err(e) => json!({"path":path,"error":e.to_string()}),
    }
}

fn mount(path: &str) -> Option<String> {
    read("/proc/self/mountinfo")?
        .lines()
        .rev()
        .find(|line| line.split_whitespace().nth(4) == Some(path))?
        .split_whitespace()
        .nth(5)
        .map(String::from)
}

fn firewall() -> Value {
    let output = command("/usr/sbin/nft", &["-j", "list", "table", "inet", "tungral"]);
    let rules = output.and_then(|out| serde_json::from_str::<Value>(&out).ok());
    let policy = |chain: &str| {
        rules
            .as_ref()?
            .get("nftables")?
            .as_array()?
            .iter()
            .filter_map(|v| v.get("chain"))
            .find(|c| c["hook"] == chain && c["type"] == "filter")?
            .get("policy")
            .cloned()
    };
    json!({"input":policy("input"),"forward":policy("forward"),"output":policy("output")})
}

fn default_deny(firewall: &Value) -> bool {
    ["input", "forward", "output"]
        .iter()
        .all(|chain| firewall[chain] == "drop")
}

fn baseline(state: &Value, opts: &Audit) -> Vec<Value> {
    let mut rows = Vec::new();
    let mut add = |id: &str,
                   topic: &str,
                   family: &str,
                   severity: &str,
                   ok: Option<bool>,
                   evidence: Value| {
        let mut mappings = Vec::new();
        if opts.cis {
            mappings.push(format!("CIS Debian 13 / {topic}"));
        }
        if opts.stig {
            mappings.push(format!("DISA STIG / {topic} / NIST {family}"));
        }
        let status = match ok {
            Some(true) => "pass",
            Some(false) => "fail",
            None => "not_applicable",
        };
        rows.push(json!({"control_id":id,"severity":severity,"status":status,"evidence":evidence,"mapping":mappings}));
    };
    for check in state["checks"].as_array().into_iter().flatten() {
        let key = check["control"].as_str().unwrap_or_default();
        let (topic, family) = match key {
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
            family,
            "high",
            Some(check["passed"] == true),
            check.clone(),
        );
    }
    let core = sessions::core_dumps();
    add(
        "TG-CORE-01",
        "Core dumps",
        "SC-4",
        "high",
        Some(core["passed"] == true),
        core,
    );
    let session = sessions::status();
    add(
        "TG-SESSION-01",
        "Session privilege restrictions",
        "AC-6",
        "medium",
        Some(session["state"] == "active"),
        session,
    );
    let profiles = apparmor::status(false).unwrap_or_default();
    add(
        "TG-AA-01",
        "Mandatory access controls",
        "AC-3",
        "high",
        Some(apparmor::passed(&profiles)),
        profiles,
    );
    let lsm = lsm_evidence(state);
    add(
        "TG-LSM-01",
        "Kernel hardening",
        "CM-6",
        "high",
        Some(lsm_enforcing(&lsm)),
        lsm,
    );
    for (path, mask) in [
        ("/etc/passwd", 0o022),
        ("/etc/shadow", 0o027),
        ("/etc/group", 0o022),
    ] {
        let evidence = protected_file(path, mask);
        add(
            &format!("TG-{path}"),
            "Account database permissions",
            "AC-6",
            "high",
            Some(evidence["safe"] == true),
            evidence,
        );
    }
    for dir in ["/tmp", "/var/tmp", "/run/user"] {
        let options = mount(dir);
        let ok = options.as_ref().is_some_and(|s| {
            ["nosuid", "nodev"]
                .iter()
                .all(|flag| s.split(',').any(|p| p == *flag))
        });
        add(
            &format!("TG-mount-{dir}"),
            "Temporary filesystem mount options",
            "CM-6",
            "medium",
            Some(ok),
            json!({"path":dir,"options":options}),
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
    let protected = unit.as_ref().is_some_and(|s| {
        [
            "NoNewPrivileges=yes",
            "LimitCORE=0",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "ActiveState=active",
        ]
        .iter()
        .all(|k| s.lines().any(|l| l == *k))
    });
    add(
        "TG-SERVICE-01",
        "Service least privilege",
        "AC-6",
        "medium",
        Some(protected),
        json!(unit),
    );
    let firewall = firewall();
    add(
        "TG-FW-01",
        "Default deny firewall",
        "SC-7",
        "high",
        Some(default_deny(&firewall)),
        firewall,
    );
    add(
        "TG-TPM-01",
        "Platform integrity",
        "SI-7",
        "high",
        Some(state["attestation"] == true),
        state["attestation_status"].clone(),
    );
    let ssh = Path::new("/usr/sbin/sshd");
    let evidence = command("/usr/sbin/sshd", &["-T"]).map(|text| {
        text.lines()
            .filter(|l| l.starts_with("permitrootlogin ") || l.starts_with("permitemptypasswords "))
            .map(String::from)
            .collect::<Vec<_>>()
    });
    let ok = (!matches!(ssh.try_exists(), Ok(false))).then(|| {
        evidence.as_ref().is_some_and(|values| {
            values.iter().any(|l| l == "permitrootlogin no")
                && values.iter().any(|l| l == "permitemptypasswords no")
        })
    });
    add(
        "TG-SSH-01",
        "SSH direct root and empty passwords",
        "AC-17",
        "high",
        ok,
        json!(evidence),
    );
    rows
}

pub fn audit(opts: Audit) -> Result<()> {
    let mut state = tungral_net::status()?;
    let mut ok = state["score"] == 100;
    ensure!(
        !opts.markdown || opts.cis || opts.stig,
        "Select --cis or --stig for Markdown"
    );
    if opts.cis || opts.stig {
        let controls = baseline(&state, &opts);
        ok &= !controls.iter().any(|c| c["status"] == "fail");
        if opts.markdown {
            println!(
                "# Tungral baseline\n\nSelected topics only. Local control IDs. No certification.\n\n| Control | Mapping | Severity | Status | Evidence |\n|---|---|---|---|---|"
            );
            for c in &controls {
                let field = |key: &str| c[key].as_str().unwrap_or_default();
                let escape = |v: &Value| {
                    v.to_string()
                        .replace('|', "&#124;")
                        .replace('<', "&lt;")
                        .replace(char::from(96), "&#96;")
                };
                println!(
                    "| {} | {} | {} | {} | {} |",
                    field("control_id"),
                    escape(&c["mapping"]),
                    field("severity"),
                    field("status"),
                    escape(&c["evidence"])
                );
            }
        }
        state["controls"] = json!(controls);
        state["scope"] =
            json!("Selected hardening topics only. Local control IDs. No certification.");
    }
    if !opts.markdown {
        println!("{}", serde_json::to_string_pretty(&state)?);
    }
    ensure!(!opts.strict || ok, "Incomplete audit compliance");
    Ok(())
}

#[cfg(test)]
mod firewall_tests {
    use super::default_deny;
    use serde_json::json;

    #[test]
    fn a_missing_or_open_forward_chain_fails() {
        let drop = json!({"input":"drop","forward":"drop","output":"drop"});
        assert!(default_deny(&drop));
        for forward in [json!(null), json!("accept")] {
            let mut rules = drop.clone();
            rules["forward"] = forward;
            assert!(!default_deny(&rules));
        }
    }
}
