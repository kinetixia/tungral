// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    io::{self, IsTerminal, Read},
    path::PathBuf,
    process::Command,
};
use tungral_attest::tpm;
use tungral_kernel::{
    self as kernel,
    deployment::{self, Action as Operation},
};
use tungral_net as net;

#[derive(Parser)]
#[command(version, about = "Local Linux hardening and diagnostics")]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Print the Tungral wordmark.
    Banner,
    /// Inspect local controls and the latest measurements.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print JSON. Fail on incomplete compliance with --strict.
    Audit {
        #[arg(long)]
        strict: bool,
    },
    /// Preview or select the default profile. Kernel settings are opt-in.
    Apply {
        #[arg(long)]
        profile: String,
        /// Confirm profile selection and any requested sysctl writes.
        #[arg(long)]
        commit: bool,
        /// Include reversible, system-wide runtime settings.
        #[arg(long)]
        sysctl: bool,
        /// Include ptrace and BPF restrictions that require a reboot to undo.
        #[arg(long, requires = "sysctl")]
        sysctl_irreversible: bool,
        /// Build a signed image only. No installation or profile changes.
        #[arg(long,num_args=6,value_names=["KERNEL","INITRD","ROOT_CMDLINE","KEY","CERT","OUTPUT"],conflicts_with_all=["commit","sysctl"])]
        prepare_uki: Option<Vec<PathBuf>>,
    },
    #[command(hide = true)]
    RecoveryBoot,
    /// Restore balanced and undo the last runtime deployment where possible (admin).
    Recovery {
        #[arg(long)]
        reason: String,
    },
    /// Reset only the profile to balanced and log why (admin). Trust checks stay in force.
    Bypass {
        #[arg(long)]
        reason: String,
    },
    /// Check nftables rules or load them with --commit.
    Firewall {
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        tunnel: bool,
    },
    /// Require SAE and PMF on one saved NetworkManager profile. Reconnect separately.
    Wifi {
        #[arg(long)]
        uuid: String,
        #[arg(long, required = true)]
        commit: bool,
    },
    /// Evaluate one JSON modem observation from stdin.
    CellCheck,
    /// Change a radio through its system service.
    Radio {
        kind: String,
        #[arg(value_parser=["on","off"])]
        state: String,
    },
    /// Report unknown devices and switch off an idle controller.
    BluetoothWatch {
        #[arg(long, default_value = "/etc/tungral/bluetooth.allow")]
        allow: PathBuf,
    },
    /// Launch an isolated application.
    #[command(subcommand)]
    Sandbox(Sandbox),
    /// Request a session lock and Grid cancellation. Print a JSON report.
    Panic {
        /// Wait up to five seconds in total for Grid wipe confirmations.
        #[arg(long, conflicts_with = "lock_only")]
        wipe: bool,
        /// Request only the logind lock.
        #[arg(long)]
        lock_only: bool,
    },
    /// Enter a passphrase or control the experimental workload.
    #[command(subcommand)]
    Grid(Grid),
    /// Verify a fresh TPM quote against a signed baseline.
    Attest {
        /// Baseline directory. Defaults to /etc/tungral/trust on hardware.
        #[arg(long)]
        trust: Option<PathBuf>,
        /// Test only. Supply an absolute socket and a separate test baseline.
        #[arg(long, requires = "trust")]
        swtpm: Option<PathBuf>,
        #[arg(long,hide=true,conflicts_with_all=["trust","swtpm"])]
        record: bool,
    },
}

#[derive(Subcommand)]
enum Sandbox {
    /// Require the selected backend and resource limits.
    Run(tungral_sandbox::Run),
}
#[derive(Subcommand)]
enum Grid {
    /// Confirm two entries without saving them.
    Setup,
    /// Decrypt a GPG file to stdout.
    Decrypt { file: PathBuf },
    /// Control a visible, time-limited synthetic workload in the user service manager.
    Decoy {
        #[arg(value_parser=["on","off","status"])]
        action: String,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    Worker,
}

fn recover(op: Operation<'_>, reason: &str) -> Result<()> {
    let issues = deployment::execute(op, reason)?;
    println!(
        "Selected balanced. Use normal sign-in to unlock. Boot policy and TPM checks are unchanged."
    );
    ensure!(issues.is_empty(), "Partial recovery: {}", issues.join(", "));
    Ok(())
}

fn main() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    match Cli::parse().action {
        Action::Banner => {
            let banner = include_str!("banner.txt");
            if io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
                print!("\x1b[96m{banner}\x1b[0m");
            } else {
                print!("{banner}");
            }
        }
        Action::Status { json } => {
            let r = net::status()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!("TUNGRAL   {}   {}/100", r["profile"]["name"], r["score"]);
                for k in [
                    "radios",
                    "wg0",
                    "tpm_device",
                    "attestation_status",
                    "wids_status",
                    "wids",
                    "lsm",
                ] {
                    println!("{k:<20} {}", r[k]);
                }
            }
        }
        Action::Audit { strict } => {
            let r = net::status()?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            ensure!(!strict || r["score"] == 100, "Incomplete audit compliance");
        }
        Action::Apply {
            profile,
            commit,
            sysctl,
            sysctl_irreversible,
            prepare_uki,
        } => {
            let new = kernel::profile(&profile)?;
            if let Some(paths) = prepare_uki {
                net::execute(Command::new("/usr/local/libexec/tungral/build-uki.sh").args(paths))?;
                println!("Image prepared. Boot entries and the active profile are unchanged.");
                return Ok(());
            }
            println!("{}", serde_json::to_string_pretty(&new)?);
            if sysctl_irreversible {
                eprintln!("Warning: ptrace and BPF restrictions require a reboot to undo.");
            }
            if sysctl {
                eprintln!(
                    "System-wide sysctl changes: {}",
                    serde_json::to_string_pretty(&deployment::preview(sysctl_irreversible)?)?
                );
            }
            if commit {
                deployment::execute(
                    Operation::Apply(&profile, sysctl.then_some(sysctl_irreversible)),
                    "Explicit apply --commit",
                )?;
                eprintln!(
                    "Selected {} for new launches. Boot parameters are unchanged.",
                    new.name
                );
            } else {
                eprintln!("Preview only. Use --commit to apply the selected changes.");
            }
        }
        Action::RecoveryBoot => deployment::log_recovery_boot()?,
        Action::Recovery { reason } => recover(Operation::Recovery, &reason)?,
        Action::Bypass { reason } => recover(Operation::Reset, &reason)?,
        Action::Firewall { commit, tunnel } => net::firewall(commit, tunnel)?,
        Action::Wifi { uuid, commit } => {
            ensure!(commit, "--commit is required");
            net::wifi::harden(&uuid)?;
        }
        Action::CellCheck => {
            let mut input = String::new();
            io::stdin().take(1025).read_to_string(&mut input)?;
            println!(
                "{}",
                serde_json::to_string(&net::cellular::inspect(&input)?)?
            );
        }
        Action::Radio { kind, state } => net::radio(&kind, state == "on")?,
        Action::BluetoothWatch { allow } => {
            net::bluetooth::watch(&std::fs::read_to_string(allow)?)?
        }
        Action::Sandbox(Sandbox::Run(args)) => tungral_sandbox::run(args)?,
        Action::Panic { lock_only, wipe } => {
            use tungral_amnesia::panic::{Mode, run};
            run(if lock_only {
                Mode::LockOnly
            } else if wipe {
                Mode::Wipe
            } else {
                Mode::Request
            })?;
        }
        Action::Grid(Grid::Setup) => tungral_grid::setup()?,
        Action::Grid(Grid::Decrypt { file }) => tungral_grid::decrypt(&file)?,
        Action::Grid(Grid::Decoy { action, json }) => {
            let result = tungral_grid::decoy::control(&action)
                .context("Workload state unavailable. energy_measured=false")?;
            if json {
                println!("{result}");
            } else {
                println!(
                    "Synthetic workload {} energy_measured={} package_energy_uj={}",
                    result["state"], result["energy_measured"], result["package_energy_uj"]
                );
            }
        }
        Action::Grid(Grid::Worker) => tungral_grid::decoy::worker()?,
        Action::Attest {
            trust,
            swtpm,
            record,
        } => {
            if let Some(socket) = swtpm {
                tpm::simulated(&socket, &trust.context("Missing test baseline")?)
                    .context("simulated: quote verification failed")?;
                println!("simulated: test quote verified. No hardware status was recorded.");
            } else {
                let device = kernel::tpm_device().context("unavailable: no hardware TPM device")?;
                tpm::hardware(device, &trust.unwrap_or_else(|| tpm::TRUST.into()), record)
                    .context("failed: hardware quote verification failed")?;
                println!("valid: hardware quote, nonce and PCR baseline verified.");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advertised_commands_parse() {
        for command in [
            "panic",
            "panic --wipe",
            "panic --lock-only",
            "bypass --reason repair",
            "recovery --reason repair",
            "grid decoy on",
            "grid decoy off",
            "grid decoy status",
            "apply --profile balanced --commit --sysctl",
            "apply --profile developer --commit --sysctl --sysctl-irreversible",
            "apply --profile balanced --prepare-uki kernel initrd cmdline key cert output",
            "attest",
            "attest --trust /test --swtpm /tmp/test.sock",
            "audit --strict",
        ] {
            Cli::try_parse_from(std::iter::once("tungral").chain(command.split_whitespace()))
                .unwrap();
        }
    }
    #[test]
    fn explicit_options() {
        Cli::try_parse_from(["tungral", "panic", "--wipe"]).unwrap();
        for args in [
            vec!["panic", "--wipe", "--lock-only"],
            vec!["apply", "--profile", "balanced", "--sysctl-irreversible"],
            vec!["bypass"],
            vec!["recovery"],
            vec!["attest", "--swtpm", "/tmp/test.sock"],
            vec!["attest", "--record", "--trust", "/tmp/test"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("tungral").chain(args)).is_err());
        }
    }
}
