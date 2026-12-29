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
    let report = json!({"boot":boot,"warnings":warnings,"tpm":hardware(),"attestation":state["attestation_status"],
        "logind":sessions(),"apparmor":apparmor::status(false)?,"lsm":state["lsm"],"active_lsms":read("/sys/kernel/security/lsm"),
        "runtimes":tungral_sandbox::runtimes(),"storage":storage});
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn storage_states_that_need_a_warning() {
        let warn = super::storage_warning;
        assert!(warn("degraded").is_some_and(|w| w.starts_with("HIGH:")));
        assert!(warn("pending_reboot").is_some() && warn("recovery").is_some());
        assert!(warn("off").is_none() && warn("active").is_none());
    }

    #[test]
    fn signatures_need_a_record() {
        assert!(!super::signature_present("No signature table present"));
        assert!(super::signature_present(
            "signature 1\nimage signature issuers:"
        ));
    }
}
