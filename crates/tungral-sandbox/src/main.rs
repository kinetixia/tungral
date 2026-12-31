// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use std::{fs, io::Write};
use tungral_sandbox::{Run, Supervise, confine, keep_child_status, run, supervise};
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Run one command offline using the selected profile.
    Run(Run),
    #[command(hide = true)]
    Supervise(Supervise),
    #[command(hide = true)]
    Confine {
        profile: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}
fn main() -> anyhow::Result<()> {
    tungral_kernel::disable_core_dumps()?;
    keep_child_status()?;
    if std::env::args_os()
        .nth(1)
        .is_some_and(|s| s == "enter-namespace")
    {
        return tungral_sandbox::enter_namespace();
    }
    match Cli::parse().action {
        Action::Run(args) => run(args),
        Action::Supervise(args) => std::process::exit(supervise(args)?),
        Action::Confine { profile, cmd } => {
            // Only present in a sandbox. Closed by the exec, so the program never holds it.
            let report = fs::OpenOptions::new().write(true).open("/report").ok();
            let result =
                tungral_kernel::profile(&profile).and_then(|profile| confine(&profile, &cmd));
            if let (Err(e), Some(mut report)) = (&result, report) {
                write!(report, "cannot confine or execute the program: {e:#}")?;
            }
            result
        }
    }
}
