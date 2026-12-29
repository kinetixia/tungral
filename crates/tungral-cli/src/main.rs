// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
mod audit;
mod diagnostics;
mod emergency;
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
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Show or reload the installed AppArmor profiles, or list other profiles for their programs.
    Apparmor {
        #[arg(value_parser=["status","reload","conflicts"])]
        action: String,
        /// Installation tree that `conflicts` reads.
        #[arg(long, default_value = "/")]
        root: PathBuf,
    },
    /// Preview or manage the user manager and PAM limit policy. Changes take effect on a fresh login.
    SessionHarden {
        #[arg(long)]
        commit: bool,
        #[arg(long, conflicts_with = "commit")]
        rollback: bool,
    },
    /// Configure volatile storage for the next boot. Existing files are hidden, never erased.
    Amnesia {
        #[arg(value_parser=["on","off","status"])]
        action: String,
        /// Hide the invoking user's home under a temporary filesystem on the next boot.
        #[arg(long)]
        home_tmpfs: bool,
    },
    #[command(hide = true)]
    RamWipe { kib: usize },
    /// Print the Tungral wordmark.
    Banner,
    /// Inspect local controls and the latest measurements.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Print JSON. Fail on incomplete compliance with --strict.
    Audit(audit::Audit),
    /// Inspect live boot, TPM, LSM, runtime and session evidence without changing policy.
    Doctor(diagnostics::Doctor),
    /// Preview or select the default profile. Kernel settings are opt-in.
    Apply {
        /// Select balanced, developer, tinfoil-max or amnesia.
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
        /// Use the WireGuard policy for wg0.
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
    /// Request a session lock, Grid cancellation and a gpg-agent flush. Print a JSON report.
    Panic {
        /// Lock, wipe what can be reached, arm a bounded scrub and REBOOT. Unsaved work is lost.
        #[arg(long, conflicts_with_all=["lock_only","wipe"])]
        full_wipe: bool,
        /// With --full-wipe, power off instead of rebooting.
        #[arg(long, requires = "full_wipe")]
        power_off: bool,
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
    /// Detect available runtimes, versions and KVM access.
    Runtimes,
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
        Action::Apparmor { action, root } if action == "conflicts" => {
            let (lines, notes) = kernel::apparmor::conflicts(&root)?;
            for note in notes {
                eprintln!("{note}");
            }
            println!("{}", lines.join("\n"));
        }
        Action::Apparmor { action, root } => {
            ensure!(root.as_os_str() == "/", "--root applies to conflicts only");
            println!(
                "{}",
                serde_json::to_string_pretty(&kernel::apparmor::status(action == "reload")?)?
            );
        }
        Action::SessionHarden { commit, rollback } => {
            if commit || rollback {
                deployment::managed::session(!rollback)?;
                println!(
                    "Manager policy updated. Sign out of all sessions and start a fresh user manager."
                );
            } else {
                println!(
                    "Preview. Use --commit to install both files or --rollback to remove them."
                );
                for (path, contents) in deployment::managed::session_files() {
                    print!("\n==> {path} <==\n{contents}");
                }
            }
        }
        Action::Amnesia { action, home_tmpfs } => {
            ensure!(
                !home_tmpfs || action == "on",
                "--home-tmpfs requires amnesia on"
            );
            let changed = action != "status";
            if changed {
                deployment::storage::amnesia(action == "on", home_tmpfs)?;
                eprintln!("Storage policy saved for the next boot. Save work before rebooting.");
            }
            match deployment::storage::status() {
                Ok(report) => {
                    if action == "on" {
                        for warning in deployment::storage::residue_warnings(&report) {
                            eprintln!("Warning: {warning}");
                        }
                    }
                    println!("{report}");
                    ensure!(
                        changed || report["state"] != "degraded",
                        "Volatile storage is degraded"
                    );
                }
                // The change is on disk, so a failed report must not read as a failed change.
                Err(e) if changed => eprintln!("Storage status is unavailable: {e:#}"),
                Err(e) => return Err(e),
            }
        }
        Action::RamWipe { kib } => tungral_amnesia::scrub::scrub(kib)?,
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
        Action::Audit(opts) => audit::audit(opts)?,
        Action::Doctor(opts) => diagnostics::doctor(opts)?,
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
        Action::Sandbox(Sandbox::Runtimes) => println!("{}", tungral_sandbox::runtimes()),
        Action::Sandbox(Sandbox::Run(args)) => tungral_sandbox::run(args)?,
        Action::Panic {
            full_wipe: true,
            power_off,
            ..
        } => emergency::full_wipe(power_off)?,
        Action::Panic {
            lock_only, wipe, ..
        } => {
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
    fn published_profile_limits_match_the_templates() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
        for entry in std::fs::read_dir(root.join("profiles")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "toml") {
                continue;
            }
            let source = std::fs::read_to_string(path).unwrap();
            let profile: toml::Table = toml::from_str(&source).unwrap();
            let name = profile["name"].as_str().unwrap();
            let row = readme
                .lines()
                .find(|line| line.starts_with(&format!("| `{name}`")))
                .unwrap();
            let limits = format!(
                "| {} MiB / {} | {} s | {} |",
                profile["memory_mib"],
                profile["tasks"],
                profile["bluetooth_idle_s"],
                profile["deauth_per_10s"]
            );
            assert!(row.ends_with(&limits), "Update the README entry for {name}");
        }
    }

    #[test]
    fn advertised_commands_parse() {
        for command in [
            "panic",
            "panic --wipe",
            "panic --full-wipe",
            "panic --full-wipe --power-off",
            "apparmor reload",
            "apparmor conflicts --root /tmp/stage",
            "sandbox run --vm auto -- /usr/bin/true",
            "sandbox run --profile tinfoil-max --vm gvisor -- /usr/bin/true",
            "session-harden --commit",
            "session-harden --rollback",
            "amnesia on --home-tmpfs",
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
            "audit --cis --stig --markdown",
            "doctor",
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
            vec!["panic", "--full-wipe", "--wipe"],
            vec!["panic", "--power-off"],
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
