// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use serde_json::json;
use std::{
    io::{self, Write},
    process::Command,
};
use tungral_amnesia::panic::{Mode, report};

/// Request a reboot only after Grid and logind succeed and the shutdown scrub is armed.
/// The TPM quote is best effort. A reboot request cannot confirm completion of the scrub.
pub fn full_wipe() -> Result<()> {
    let mut result = report(Mode::Wipe);
    result["mode"] = json!("full-wipe");
    result["reboot_requested"] = json!(false);
    if result["ok"] != true {
        println!("{result}");
        anyhow::bail!("Lock or Grid cancellation incomplete. Reboot not requested");
    }
    result["tpm_quote"] = match tungral_kernel::tpm_device() {
        Some(device) => tungral_attest::tpm::quote(device)
            .unwrap_or_else(|e| json!({"state":"failed","error":format!("{e:#}")})),
        None => json!({"state":"unavailable"}),
    };
    let mut output = io::stdout().lock();
    // Log the quote before asking PID 1 to reboot. No persistent local copy.
    writeln!(output, "{}", json!({"before_reboot":result}))?;
    output.flush()?;
    arm_and_reboot(|args| {
        Ok(Command::new("/usr/bin/systemctl")
            .args(args)
            .status()?
            .success())
    })?;
    writeln!(output, "{}", json!({"reboot_requested":true}))?;
    Ok(())
}

fn arm_and_reboot(mut run: impl FnMut(&[&str]) -> Result<bool>) -> Result<()> {
    ensure!(
        run(&["start", "tungral-memory-wipe.service"])?,
        "Cannot arm shutdown scrub"
    );
    ensure!(
        run(&["is-active", "--quiet", "tungral-memory-wipe.service"])?,
        "Shutdown scrub is inactive"
    );
    ensure!(run(&["--no-block", "reboot"])?, "Reboot request rejected");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn reboot_requires_an_armed_service() {
        let mut calls = Vec::new();
        assert!(
            super::arm_and_reboot(|args| {
                calls.push(args.join(" "));
                Ok(args[0] == "start")
            })
            .is_err()
        );
        assert_eq!(calls.len(), 2);
        super::arm_and_reboot(|args| {
            calls.push(args.join(" "));
            Ok(true)
        })
        .unwrap();
        assert_eq!(calls.last().unwrap(), "--no-block reboot");
    }
}
