// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use tungral_sandbox::{Run, confine, run};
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
    Gvisor {
        profile: String,
        runsc: std::path::PathBuf,
        #[arg(last = true, required = true)]
        args: Vec<std::ffi::OsString>,
    },
    #[command(hide = true)]
    Confine {
        profile: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}
fn main() -> anyhow::Result<()> {
    tungral_kernel::disable_core_dumps()?;
    match Cli::parse().action {
        Action::Run(args) => run(args),
        Action::Gvisor {
            profile,
            runsc,
            args,
        } => tungral_sandbox::launch_gvisor(&tungral_kernel::profile(&profile)?, &runsc, &args),
        Action::Confine { profile, cmd } => confine(&tungral_kernel::profile(&profile)?, &cmd),
    }
}
