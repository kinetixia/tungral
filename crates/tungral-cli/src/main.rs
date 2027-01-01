// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
mod armor;
mod audit;
mod boot;
mod diagnostics;
mod emergency;
mod execution;
mod launchers;
mod local;
mod measured;
mod platform;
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

const WITHOUT_COMMIT: [&str; 5] = ["no_persist", "portal", "offline", "online", "trial_restore"];

#[derive(Subcommand)]
enum Action {
    #[command(about = "Check the Debian release and the running kernel before installation")]
    PlatformCheck,
    #[command(about = "Prepare a separate signed systemd-boot trial on a provisioned Debian host")]
    Update(local::Switch),
    #[command(about = "Trial or enforce separate AppArmor labels for new managers and desktops")]
    SessionArmor(armor::Args),
    #[command(about = "Manage separate offline menu entries. No host files or URLs are forwarded")]
    Wrappers(launchers::Desktop),
    #[command(about = "Opt in to blocking executions detected by the LSM for this boot")]
    ExecPolicy(local::Switch),
    #[command(about = "Limit root BPF loads and ptrace attach until rollback or reboot")]
    RootGuard(local::Switch),
    #[command(about = "Restrict execution in /tmp, /var/tmp and /dev/shm for this boot")]
    MountPolicy(local::Switch),
    #[command(about = "Record or compare a local account's login entry points")]
    Autostart(local::Startup),
    #[command(
        about = "Show, reload or activate the installed AppArmor profiles, or list other profiles for their programs. `activate` restarts services that run unconfined. `helpers` lists the local rules that installed VPN plugins and pppd need"
    )]
    Apparmor {
        #[arg(value_parser=["status","reload","activate","conflicts","helpers"])]
        action: String,
        #[arg(help = "Installation tree that `conflicts` and `helpers` read")]
        #[arg(long, default_value = "/")]
        root: PathBuf,
    },
    #[command(about = "Preview the kernel command line baseline for GRUB, write it or remove it")]
    KernelArgs {
        #[arg(long)]
        commit: bool,
        #[arg(long, conflicts_with = "commit")]
        rollback: bool,
        #[arg(help = "Leave a group out: memory, lockdown, iommu, cpu or failure")]
        #[arg(long, value_delimiter = ',', conflicts_with = "rollback")]
        without: Vec<tungral_kernel::deployment::kernel_args::Group>,
    },
    #[command(
        about = "Preview, check or manage the user manager, PAM limit and core dump policy. Limits take effect on a fresh login"
    )]
    SessionHarden {
        #[arg(long)]
        commit: bool,
        #[arg(long, conflicts_with = "commit")]
        rollback: bool,
        #[arg(help = "Report which running processes have the policy. Changes nothing")]
        #[arg(long, conflicts_with_all = ["commit", "rollback"])]
        status: bool,
    },
    #[command(
        about = "Preview or manage the modprobe.d rules that stop rarely used kernel modules from loading"
    )]
    ModuleHarden {
        #[arg(long)]
        commit: bool,
        #[arg(long, conflicts_with = "commit")]
        rollback: bool,
        #[arg(help = "Also block esp4 and esp6. IPsec stops working")]
        #[arg(long, conflicts_with = "rollback")]
        block_ipsec: bool,
    },
    #[command(about = "Preview or manage the sysctl policy saved in /etc/sysctl.d for later boots")]
    SysctlPersist {
        #[arg(long)]
        commit: bool,
        #[arg(long, conflicts_with = "commit")]
        rollback: bool,
        #[arg(help = "Also save the settings that require a reboot to undo")]
        #[arg(long, conflicts_with = "rollback")]
        irreversible: bool,
    },
    #[command(
        about = "Configure volatile storage for the next boot. Existing files are hidden, never erased"
    )]
    Amnesia {
        #[arg(value_parser=["on","off","status"])]
        action: String,
        #[arg(
            help = "Hide the invoking user's home under a temporary filesystem on the next boot"
        )]
        #[arg(long)]
        home_tmpfs: bool,
        #[arg(help = "With off, also rename a saved request that Tungral did not write")]
        #[arg(long, conflicts_with = "home_tmpfs")]
        set_aside: bool,
    },
    #[command(about = "Run by tungral-volatile-home.service before anyone can log in")]
    #[command(hide = true)]
    VolatileHomeCheck,
    #[command(hide = true)]
    RamWipe { kib: usize },
    #[command(about = "Print the Tungral wordmark")]
    Banner,
    #[command(about = "Inspect local controls and the latest measurements")]
    Status {
        #[arg(long)]
        json: bool,
    },
    #[command(about = "Print JSON. Fail on incomplete compliance with --strict")]
    Audit(audit::Audit),
    #[command(
        about = "Inspect live boot, TPM, LSM, runtime and session evidence without changing policy"
    )]
    Doctor(diagnostics::Doctor),
    #[command(about = "Preview or select the default profile. Kernel settings are opt-in")]
    Apply {
        #[arg(help = "Select balanced, developer, strict or amnesia")]
        #[arg(long)]
        profile: String,
        #[arg(help = "Confirm profile selection and any requested sysctl writes")]
        #[arg(long)]
        commit: bool,
        #[arg(help = "Include reversible, system-wide runtime settings")]
        #[arg(long)]
        sysctl: bool,
        #[arg(help = "Include ptrace and BPF restrictions that require a reboot to undo")]
        #[arg(long, requires = "sysctl", conflicts_with = "prepare_uki")]
        sysctl_irreversible: bool,
        #[arg(help = "Build a signed image only. No installation or profile changes")]
        #[arg(long,num_args=6,value_names=["KERNEL","INITRD","ROOT_CMDLINE","KEY","CERT","OUTPUT"],conflicts_with_all=["commit","sysctl"])]
        prepare_uki: Option<Vec<PathBuf>>,
        #[arg(
            help = "With --prepare-uki, also sign this boot argument. Review it first. Repeat per argument"
        )]
        #[arg(long, requires = "prepare_uki", value_name = "ARG", conflicts_with_all = ["commit", "sysctl"])]
        unlisted_argument: Vec<String>,
    },
    #[command(about = "Show recorded administrative operations as JSON, newest first (admin)")]
    History {
        #[arg(help = "Settle an interrupted operation after checking its result")]
        #[arg(long, value_name = "ID")]
        acknowledge: Option<String>,
    },
    #[command(hide = true)]
    RecoveryBoot,
    #[command(
        about = "Restore balanced and undo the last runtime deployment where possible (admin)"
    )]
    Recovery {
        #[arg(long)]
        reason: String,
    },
    #[command(
        about = "Reset only the profile to balanced and log why (admin). Trust checks stay in force"
    )]
    Bypass {
        #[arg(long)]
        reason: String,
    },
    #[command(
        about = "Review or remove account egress rules, refresh a slice or start a fixed browser service"
    )]
    Egress {
        #[arg(value_parser=["status","rollback","refresh","firefox","chromium"])]
        action: String,
        #[arg(long)]
        commit: bool,
    },
    #[command(about = "Check nftables rules or load them with --commit")]
    Firewall {
        #[arg(
            help = "Preview a single account restriction. Activation requires --commit and --trial"
        )]
        #[arg(long,conflicts_with_all=["persist","allow_remote","allow_blocked_sources","tunnel","portal","offline","online","no_persist","trial_restore"])]
        egress: Option<u32>,
        #[arg(long)]
        commit: bool,
        #[arg(help = "Use the WireGuard policy for wg0")]
        #[arg(long)]
        tunnel: bool,
        #[arg(help = "Load the committed policy and its sets again at every boot")]
        #[arg(long, requires = "commit", conflicts_with_all = WITHOUT_COMMIT)]
        persist: bool,
        #[arg(help = "Commit although an enabled apt source cannot be reached")]
        #[arg(long, requires = "commit", conflicts_with_all = WITHOUT_COMMIT)]
        allow_blocked_sources: bool,
        #[arg(help = "Commit although this login came over the network and the rules cut it off")]
        #[arg(long, requires = "commit", conflicts_with_all = WITHOUT_COMMIT)]
        allow_remote: bool,
        #[arg(
            help = "Load the rules for this long, then put the previous ones back unless the printed code is typed"
        )]
        #[arg(long, value_name = "MINUTES", requires = "commit", conflicts_with = "persist",
            conflicts_with_all = WITHOUT_COMMIT, value_parser = clap::value_parser!(u8).range(1..=60))]
        trial: Option<u8>,
        #[arg(long, hide = true, conflicts_with_all = ["commit", "tunnel", "portal", "no_persist", "offline", "online"])]
        trial_restore: bool,
        #[arg(help = "Remove the saved policy and disable its unit")]
        #[arg(long, conflicts_with_all = ["commit", "tunnel", "portal"])]
        no_persist: bool,
        #[arg(help = "Open DNS, HTTP and HTTPS on one interface for a limited time")]
        #[arg(long, value_name = "IFACE", conflicts_with_all = ["commit", "tunnel"])]
        portal: Option<String>,
        #[arg(help = "How long --portal stays open, 10 by default")]
        #[arg(long, requires = "portal", value_parser = clap::value_parser!(u8).range(1..=30),
            conflicts_with_all = ["commit", "tunnel", "no_persist", "offline", "online", "trial_restore"])]
        minutes: Option<u8>,
        #[arg(
            help = "Take one account off the network, including the local services that would act for it"
        )]
        #[arg(long, value_name = "USER", conflicts_with_all = ["commit", "tunnel", "portal", "no_persist", "online"])]
        offline: Option<String>,
        #[arg(help = "Undo --offline")]
        #[arg(long, value_name = "USER", conflicts_with_all = ["commit", "tunnel", "portal", "no_persist"])]
        online: Option<String>,
    },
    #[command(
        about = "Require PMF on one saved NetworkManager profile, and SAE on a personal one. Without --commit or --undo, show what would change. Reconnect separately"
    )]
    Wifi {
        #[arg(long)]
        uuid: String,
        #[arg(long)]
        commit: bool,
        #[arg(
            help = "Put back the values from before the last commits, except for settings changed since"
        )]
        #[arg(long, conflicts_with = "commit")]
        undo: bool,
        #[arg(help = "Check what the live connection of this profile negotiated")]
        #[arg(long, conflicts_with_all = ["commit", "undo"])]
        verify: bool,
        #[arg(
            help = "With --verify, activate the profile again first. This interrupts the network"
        )]
        #[arg(long, requires = "verify", conflicts_with_all = ["commit", "undo"])]
        reconnect: bool,
    },
    #[command(about = "Evaluate one JSON modem observation from stdin")]
    CellCheck,
    #[command(about = "Change a radio through its system service")]
    Radio {
        kind: String,
        #[arg(value_parser=["on","off"])]
        state: String,
    },
    #[command(about = "Report unknown devices and switch off an idle controller")]
    BluetoothWatch {
        #[arg(long, default_value = "/etc/tungral/bluetooth.allow")]
        allow: PathBuf,
    },
    #[command(about = "Launch an isolated application")]
    #[command(subcommand)]
    Sandbox(Sandbox),
    #[command(
        about = "Request a session lock, Grid cancellation and a gpg-agent flush. Print a JSON report"
    )]
    Panic {
        #[arg(
            help = "Lock, wipe what can be reached, arm a bounded scrub and POWER OFF. Unsaved work is lost"
        )]
        #[arg(long, conflicts_with_all=["lock_only","wipe"])]
        full_wipe: bool,
        #[arg(
            help = "With --full-wipe, reboot instead. The memory can keep its power and its contents"
        )]
        #[arg(long, requires = "full_wipe", conflicts_with_all = ["power_off", "wipe", "lock_only"])]
        reboot: bool,
        #[arg(help = "With --full-wipe, power off. This is the default")]
        #[arg(long, requires = "full_wipe", conflicts_with_all = ["wipe", "lock_only"])]
        power_off: bool,
        #[arg(help = "Wait up to five seconds in total for Grid wipe confirmations")]
        #[arg(long, conflicts_with = "lock_only")]
        wipe: bool,
        #[arg(help = "Request only the logind lock")]
        #[arg(long)]
        lock_only: bool,
    },
    #[command(about = "Enter a passphrase or control the experimental workload")]
    #[command(subcommand)]
    Grid(Grid),
    #[command(about = "Verify a fresh TPM quote against a signed baseline")]
    Attest {
        #[arg(help = "Baseline directory. Defaults to /etc/tungral/trust on hardware")]
        #[arg(long)]
        trust: Option<PathBuf>,
        #[arg(help = "Test only. Supply an absolute socket and a separate test baseline")]
        #[arg(long)]
        swtpm: Option<PathBuf>,
        #[arg(long,hide=true,conflicts_with_all=["trust","swtpm"])]
        record: bool,
        #[arg(
            help = "Collect an unsigned baseline in this directory. Run it, reboot the same image, run it again"
        )]
        #[arg(long, value_name = "DIR", conflicts_with_all = ["trust", "record"])]
        baseline: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Sandbox {
    #[command(about = "Detect available runtimes, versions and KVM access")]
    Runtimes,
    #[command(
        about = "Start /usr/bin/true under gVisor with the limits of the profile. Exits nonzero unless ok"
    )]
    Check {
        #[arg(long)]
        profile: Option<String>,
    },
    #[command(about = "Require the selected backend and resource limits")]
    Run(tungral_sandbox::Run),
}
#[derive(Subcommand)]
enum Grid {
    #[command(about = "Confirm two entries without saving them")]
    Setup,
    #[command(about = "Decrypt a GPG file to stdout")]
    Decrypt { file: PathBuf },
    #[command(
        about = "Control a visible, time-limited synthetic workload in the user service manager"
    )]
    Decoy {
        #[arg(value_parser=["on","off","status"])]
        action: String,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    Worker,
    #[command(hide = true)]
    Guard,
}

fn update(action: local::Switch) -> Result<()> {
    local::admin()?;
    let run = |operation: &str| -> Result<()> {
        let status = Command::new("/usr/bin/python3")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LC_ALL", "C.UTF-8")
            .args(["-IB", "/usr/local/libexec/tungral/update.py", operation])
            .status()
            .context("Start the installed update helper")?;
        ensure!(status.success(), "Boot update {operation} failed");
        Ok(())
    };
    if action.status {
        return run("status");
    }
    if action.rollback {
        return deployment::history::recorded(
            "update",
            &["trial=cancel".into()],
            || run("rollback"),
            || Some(run("check-cancel").is_ok()),
        );
    }
    platform::require()?;
    if !action.commit {
        return run("preview");
    }
    deployment::history::recorded(
        "update",
        &["trial=stage".into()],
        || run("stage"),
        || Some(run("check-stage").is_ok()),
    )
}

fn recover(op: Operation<'_>, reason: &str) -> Result<()> {
    let issues = deployment::execute(op, reason)?;
    println!(
        "Selected balanced. Use normal sign-in to unlock. Boot policy and TPM checks are unchanged."
    );
    ensure!(issues.is_empty(), "Partial recovery: {}", issues.join(", "));
    Ok(())
}

fn effective(what: &str, defeated: Option<Vec<String>>) -> Result<()> {
    let defeated =
        defeated.with_context(|| format!("Written, but whether the {what} apply is unknown"))?;
    ensure!(
        defeated.is_empty(),
        "Written, but another file defeats some of the {what}: {}",
        defeated.join(", ")
    );
    Ok(())
}

fn main() -> Result<()> {
    tungral_kernel::disable_core_dumps()?;
    tungral_sandbox::keep_child_status()?;
    match Cli::parse().action {
        Action::PlatformCheck => platform::require()?,
        Action::Update(action) => update(action)?,
        Action::SessionArmor(args) => armor::run(args)?,
        Action::Wrappers(action) => launchers::desktop(action)?,
        Action::ExecPolicy(s) => execution::EXEC.run(s)?,
        Action::RootGuard(s) => execution::ROOT.run(s)?,
        Action::MountPolicy(s) => local::mount_policy(s)?,
        Action::Autostart(args) => local::startup(args)?,
        Action::Apparmor { action, root } if action == "conflicts" => {
            let (lines, notes) = kernel::apparmor::conflicts(&root)?;
            for note in notes {
                eprintln!("{note}");
            }
            println!("{}", lines.join("\n"));
        }
        Action::Apparmor { action, root } if action == "helpers" => {
            for rule in kernel::apparmor::missing_rules(&root)? {
                println!("{rule}");
            }
        }
        Action::Apparmor { action, root } if action == "activate" => {
            ensure!(
                root.as_os_str() == "/",
                "--root applies to conflicts and helpers only"
            );
            let report = kernel::apparmor::activate()?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            ensure!(
                report["ok"] == true,
                "Not every service is confined. See the JSON report."
            );
        }
        Action::Apparmor { action, root } => {
            ensure!(
                root.as_os_str() == "/",
                "--root applies to conflicts and helpers only"
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&kernel::apparmor::status(action == "reload")?)?
            );
        }
        Action::KernelArgs {
            commit,
            rollback,
            without,
        } => println!(
            "{}",
            tungral_kernel::deployment::kernel_args::run(commit, rollback, &without)?
        ),
        Action::SessionHarden {
            commit,
            rollback,
            status,
        } => {
            if status {
                let report = deployment::sessions::status();
                println!("{}", serde_json::to_string_pretty(&report)?);
                ensure!(
                    report["state"] != "degraded" && report["state"] != "unknown",
                    "The session policy is not confirmed. See the JSON report."
                );
            } else if commit || rollback {
                deployment::managed::session(!rollback)?;
                println!(
                    "Manager policy updated. Sign out of all sessions and start a fresh user manager."
                );
            } else {
                println!(
                    "Preview. Use --commit to install the files or --rollback to remove them."
                );
                for (path, contents) in deployment::managed::session_files() {
                    print!("\n==> {path} <==\n{contents}");
                }
            }
        }
        Action::ModuleHarden {
            commit,
            rollback,
            block_ipsec,
        } => {
            use deployment::managed;
            if commit || rollback {
                managed::modules(!rollback, block_ipsec)?;
                println!("Module rules updated.");
                if commit {
                    effective("module rules", kernel::host::module_overrides())?;
                }
            } else {
                let (path, contents) = managed::module_file(block_ipsec);
                println!("Preview. Use --commit to install the file or --rollback to remove it.");
                print!("\n==> {path} <==\n{contents}");
            }
            if !rollback {
                match managed::loaded_modules(block_ipsec) {
                    Some(names) if names.is_empty() => {}
                    Some(names) => println!(
                        "Loaded now and unaffected until a reboot: {}",
                        names.join(", ")
                    ),
                    None => println!("Which listed modules are loaded cannot be read."),
                }
            }
        }
        Action::SysctlPersist {
            commit,
            rollback,
            irreversible,
        } => {
            if commit || rollback {
                deployment::managed::sysctl_persist(!rollback, irreversible)?;
                println!("Saved sysctl policy updated. Live values are unchanged.");
                if commit {
                    effective("saved sysctls", kernel::host::sysctl_overrides())?;
                }
            } else {
                let (path, contents) = deployment::managed::persisted_file(irreversible)?;
                println!("Preview. Use --commit to save the file or --rollback to remove it.");
                print!("\n==> {path} <==\n{contents}");
            }
        }
        Action::VolatileHomeCheck => deployment::storage::check_home()?,
        Action::Amnesia {
            action,
            home_tmpfs,
            set_aside,
        } => {
            ensure!(
                !home_tmpfs || action == "on",
                "--home-tmpfs requires amnesia on"
            );
            ensure!(
                !set_aside || action == "off",
                "--set-aside requires amnesia off"
            );
            let changed = action != "status";
            if changed {
                let kept = deployment::storage::amnesia(action == "on", home_tmpfs, set_aside)?;
                if let Some(kept) = kept {
                    eprintln!(
                        "The saved request was not written by Tungral. Kept as {}",
                        kept.display()
                    );
                }
                eprintln!("Storage policy saved for the next boot. Save work before rebooting.");
            }
            match deployment::storage::status() {
                Ok(mut report) => {
                    report["previous_scrub"] = tungral_amnesia::scrub::previous();
                    if action == "on" {
                        for warning in deployment::storage::residue_warnings(&report) {
                            eprintln!("Warning: {warning}");
                        }
                        if let Some(warning) = deployment::storage::console_warning()
                            && !report["home"].is_null()
                        {
                            eprintln!("Warning: {warning}");
                        }
                    }
                    println!("{report}");
                    ensure!(
                        changed || report["state"] != "degraded",
                        "Volatile storage is degraded"
                    );
                }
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
            let (report, errors) = kernel::probe::report(|| {
                let mut r = net::status()?;
                let lsm = diagnostics::lsm_evidence(&r);
                r["lsm_service"] = lsm["service"].clone();
                r["lsm_pins"] = lsm["pins"].clone();
                r["lsm_state"] = lsm["state"].clone();
                r["lsm_issues"] = serde_json::json!(diagnostics::lsm_issues(&lsm));
                r["lsm_scope"] = serde_json::json!(net::lsm::SCOPE);
                r["root_guard"] = serde_json::json!(execution::ROOT.pinned());
                anyhow::Ok(r)
            });
            let mut r = report?;
            let complete = diagnostics::add_errors(&mut r, errors);
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!("TUNGRAL   {}   {}/100", r["profile"]["name"], r["score"]);
                let state = r["lsm_state"].as_str().unwrap_or("unknown");
                let hint = match state {
                    "enforced" => " (see root_guard for root coverage)",
                    "unknown" if !rustix::process::geteuid().is_root() => {
                        " (root is needed to read the pinned links)"
                    }
                    _ => "",
                };
                println!("{:<20} {state}{hint}", "lsm_state");
                for issue in r["lsm_issues"].as_array().into_iter().flatten() {
                    println!("  {}", issue.as_str().unwrap_or_default());
                }
                for e in r["errors"].as_array().into_iter().flatten() {
                    let text = |key: &str| e[key].as_str().unwrap_or("unknown");
                    println!("incomplete           {}: {}", text("check"), text("reason"));
                }
                for k in [
                    "radios",
                    "wg0",
                    "tpm_device",
                    "attestation_status",
                    "wids_status",
                    "wids",
                    "lsm",
                    "lsm_mode",
                    "root_guard",
                    "lsm_sample_age_seconds",
                    "lsm_service",
                    "lsm_pins",
                ] {
                    println!("{k:<20} {}", r[k]);
                }
            }
            if !complete {
                std::process::exit(diagnostics::INCOMPLETE);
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
            unlisted_argument,
        } => {
            let new = kernel::profile(&profile)?;
            if let Some(paths) = prepare_uki {
                let mut build = Command::new("/usr/local/libexec/tungral/build-uki.sh");
                for argument in &unlisted_argument {
                    build.args(["--unlisted-argument", argument]);
                }
                net::execute(build.args(paths))?;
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
                let absent = deployment::absent()?;
                if !absent.is_empty() {
                    eprintln!(
                        "Not present in this kernel, left out: {}",
                        absent.join(", ")
                    );
                }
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
        Action::History { acknowledge } => match acknowledge {
            Some(id) => deployment::history::acknowledge(&id)?,
            None => println!(
                "{}",
                serde_json::to_string_pretty(&deployment::history::history()?)?
            ),
        },
        Action::RecoveryBoot => deployment::log_recovery_boot()?,
        Action::Recovery { reason } => recover(Operation::Recovery, &reason)?,
        Action::Bypass { reason } => recover(Operation::Reset, &reason)?,
        Action::Egress { action, commit } => net::firewall::egress::manage(&action, commit)?,
        Action::Firewall {
            egress: Some(uid),
            trial,
            commit,
            ..
        } => {
            if commit {
                net::firewall::egress::start(
                    uid,
                    trial.context("Egress activation requires --trial MINUTES")?,
                )?;
            } else {
                net::firewall::egress::preview(uid)?;
            }
        }
        Action::Firewall {
            egress: None,
            commit,
            tunnel,
            persist,
            allow_blocked_sources,
            allow_remote,
            trial,
            trial_restore,
            no_persist,
            portal,
            minutes,
            offline,
            online,
        } => net::firewall::run(match &portal {
            Some(interface) => net::firewall::Request::Portal {
                interface,
                minutes: minutes.unwrap_or(10),
            },
            None if offline.is_some() || online.is_some() => net::firewall::Request::Offline {
                account: offline.as_deref().or(online.as_deref()).unwrap_or_default(),
                offline: offline.is_some(),
            },
            None if no_persist => net::firewall::Request::NoPersist,
            None if trial_restore => net::firewall::Request::TrialRestore,
            None if commit => net::firewall::Request::Commit {
                tunnel,
                persist,
                allow_blocked_sources,
                allow_remote,
                trial,
            },
            None => net::firewall::Request::Check { tunnel },
        })?,
        Action::Wifi {
            uuid,
            commit,
            undo,
            verify,
            reconnect,
        } => {
            if verify {
                net::wifi::verify(&uuid, reconnect)?;
            } else if undo {
                net::wifi::undo(&uuid)?;
            } else if commit {
                net::wifi::harden(&uuid)?;
            } else {
                net::wifi::preview(&uuid)?;
            }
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
        Action::Sandbox(Sandbox::Check { profile }) => {
            let launch = tungral_sandbox::check(profile.as_deref());
            println!("{launch}");
            if launch["result"] != "ok" {
                std::process::exit(1);
            }
        }
        Action::Sandbox(Sandbox::Run(args)) => tungral_sandbox::run(args)?,
        Action::Panic {
            full_wipe: true,
            reboot,
            ..
        } => emergency::full_wipe(emergency::Shutdown::new(reboot))?,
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
        Action::Grid(Grid::Guard) => tungral_grid::guard()?,
        Action::Attest {
            trust,
            swtpm,
            record,
            baseline,
        } => {
            if let Some(dir) = baseline {
                let tcti = tpm::tcti(kernel::tpm_device().as_deref(), swtpm.as_deref())?;
                if tpm::collect(&tcti, &dir)? {
                    println!(
                        "Baseline ready. Check it, sign {}/manifest and add trusted.gpg.",
                        dir.display()
                    );
                } else {
                    println!("First reading saved. Reboot the same image and run this again.");
                }
            } else if let Some(socket) = swtpm {
                tpm::simulated(&socket, &trust.context("--swtpm needs --trust")?)
                    .context("simulated: quote verification failed")?;
                println!("simulated: test quote verified. No hardware status was recorded.");
            } else {
                let device = kernel::tpm_device().context("unavailable: no hardware TPM device")?;
                tpm::hardware(&device, &trust.unwrap_or_else(|| tpm::TRUST.into()), record)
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
            "panic --full-wipe --reboot",
            "apparmor reload",
            "apparmor conflicts --root /tmp/stage",
            "sandbox run --vm auto -- /usr/bin/true",
            "sandbox run --profile strict --vm gvisor -- /usr/bin/true",
            "session-harden --commit",
            "session-harden --rollback",
            "session-harden --status",
            "sysctl-persist --commit --irreversible",
            "sysctl-persist --rollback",
            "module-harden --commit --block-ipsec",
            "module-harden --rollback",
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
            "apply --profile balanced --prepare-uki k i c key cert out --unlisted-argument console=ttyS0",
            "attest",
            "attest --trust /test --swtpm /tmp/test.sock",
            "audit --strict",
            "audit --cis --stig --markdown",
            "doctor",
            "history",
            "history --acknowledge 1-2",
            "firewall --commit --allow-remote",
            "firewall --commit --tunnel --trial 5",
            "wifi --uuid 0",
            "wifi --uuid 0 --commit",
            "wifi --uuid 0 --undo",
            "wifi --uuid 0 --verify --reconnect",
        ] {
            Cli::try_parse_from(std::iter::once("tungral").chain(command.split_whitespace()))
                .unwrap();
        }
    }
    #[test]
    fn only_a_full_wipe_goes_down_and_it_powers_off_by_default() {
        use emergency::Shutdown;
        for (options, expected) in [
            ("", None),
            ("--wipe", None),
            ("--lock-only", None),
            ("--full-wipe", Some(Shutdown::PowerOff)),
            ("--full-wipe --power-off", Some(Shutdown::PowerOff)),
            ("--full-wipe --reboot", Some(Shutdown::Reboot)),
        ] {
            let words = ["tungral", "panic"]
                .into_iter()
                .chain(options.split_whitespace());
            let Action::Panic {
                full_wipe, reboot, ..
            } = Cli::try_parse_from(words).unwrap().action
            else {
                panic!("not parsed as panic");
            };
            let shutdown = full_wipe.then(|| Shutdown::new(reboot));
            assert_eq!(shutdown, expected, "{options}");
        }
    }
    #[test]
    fn explicit_options() {
        Cli::try_parse_from(["tungral", "panic", "--wipe"]).unwrap();
        for args in [
            vec!["panic", "--wipe", "--lock-only"],
            vec!["panic", "--full-wipe", "--wipe"],
            vec!["panic", "--power-off"],
            vec!["panic", "--reboot"],
            vec!["panic", "--wipe", "--reboot"],
            vec!["panic", "--wipe", "--power-off"],
            vec!["panic", "--lock-only", "--reboot"],
            vec!["panic", "--lock-only", "--power-off"],
            vec!["panic", "--full-wipe", "--reboot", "--power-off"],
            vec![
                "apply",
                "--profile",
                "balanced",
                "--unlisted-argument",
                "quiet",
            ],
            vec!["apply", "--profile", "balanced", "--sysctl-irreversible"],
            "apply --profile a --prepare-uki k i r key cert out --sysctl-irreversible"
                .split(' ')
                .collect(),
            "apply --profile a --commit --unlisted-argument quiet"
                .split(' ')
                .collect(),
            "amnesia on --home-tmpfs --set-aside".split(' ').collect(),
            vec!["bypass"],
            vec!["firewall", "--commit", "--persist", "--trial", "5"],
            vec!["firewall", "--trial", "5"],
            vec!["firewall", "--commit", "--trial", "0"],
            vec!["wifi", "--uuid", "0", "--commit", "--undo"],
            vec!["wifi", "--uuid", "0", "--reconnect"],
            vec!["wifi", "--uuid", "0", "--commit", "--reconnect"],
            vec!["wifi", "--uuid", "0", "--undo", "--reconnect"],
            vec!["firewall", "--commit", "--minutes", "5"],
            vec!["firewall", "--tunnel", "--minutes", "5"],
            vec!["firewall", "--offline", "a", "--minutes", "5"],
            vec!["firewall", "--no-persist", "--persist"],
            vec!["firewall", "--portal", "wlan0", "--trial", "5"],
            vec!["firewall", "--online", "a", "--allow-remote"],
            vec!["firewall", "--offline", "a", "--allow-blocked-sources"],
            vec!["recovery"],
            vec!["attest", "--baseline", "/tmp/b", "--trust", "/tmp/t"],
            vec!["attest", "--record", "--trust", "/tmp/test"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("tungral").chain(args)).is_err());
        }
    }
}
