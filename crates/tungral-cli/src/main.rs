#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tungral_kernel as kernel;
use tungral_net as net;

#[derive(Parser)]
#[command(version, about = "Lokalna ochrona i diagnostyka Linuksa")]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Stan warstw i ostatnie pomiary.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Raport JSON. --strict zwraca błąd przy niepełnej zgodności.
    Audit {
        #[arg(long)]
        strict: bool,
    },
    /// Pokaż profil. --commit ustawia domyślną politykę kolejnych uruchomień.
    Apply {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        commit: bool,
    },
    /// Sprawdź reguły nftables. --commit aktywuje tabelę.
    Firewall {
        #[arg(long)]
        commit: bool,
        #[arg(long)]
        tunnel: bool,
    },
    /// Zmień wskazany profil NetworkManager na WPA3 Personal.
    Wifi {
        #[arg(long)]
        uuid: String,
        #[arg(long, required = true)]
        commit: bool,
    },
    /// Oceń pojedynczą obserwację modemu JSON ze stdin.
    CellCheck,
    /// Zmień stan radia przez systemową usługę.
    Radio {
        kind: String,
        #[arg(value_parser=["on","off"])]
        state: String,
    },
    /// Ostrzegaj o nieznanych połączeniach i wyłącz bezczynny kontroler.
    BluetoothWatch {
        #[arg(long, default_value = "/etc/tungral/bluetooth.allow")]
        allow: PathBuf,
    },
    #[command(subcommand)]
    Sandbox(Sandbox),
    /// Zleć logind blokadę sesji.
    Panic,
    #[command(subcommand)]
    Grid(Grid),
    /// Sprawdź świeży cytat TPM względem podpisanych pomiarów.
    Attest {
        #[arg(long, default_value = "/etc/tungral/trust")]
        trust: PathBuf,
    },
}

#[derive(Subcommand)]
enum Sandbox {
    Run(tungral_sandbox::Run),
}
#[derive(Subcommand)]
enum Grid {
    /// Sprawdź dwukrotny wpis bez zapisu.
    Setup,
    /// Odszyfruj plik do stdout.
    Decrypt { file: PathBuf },
}

fn main() -> Result<()> {
    match Cli::parse().action {
        Action::Status { json } => {
            let r = net::status()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!("TUNGRAL   {}   {}/100", r["profile"]["name"], r["score"]);
                for k in ["radios", "wg0", "tpm_device", "attestation", "wids", "lsm"] {
                    println!("{k:<14} {}", r[k]);
                }
            }
        }
        Action::Audit { strict } => {
            let r = net::status()?;
            println!("{}", serde_json::to_string_pretty(&r)?);
            ensure!(!strict || r["score"] == 100, "Niepełna zgodność w audycie");
        }
        Action::Apply { profile, commit } => {
            let new = kernel::profile(&profile)?;
            println!("{}", serde_json::to_string_pretty(&new)?);
            if commit {
                let old = kernel::selected(None)?;
                kernel::activate(&profile)?;
                eprintln!(
                    "{} → {}. Zmiana dotyczy nowych procesów i progów monitorowania.",
                    old.name, new.name
                );
            } else {
                eprintln!("Podgląd. Użyj --commit, aby ustawić domyślny profil.");
            }
        }
        Action::Firewall { commit, tunnel } => net::firewall(commit, tunnel)?,
        Action::Wifi { uuid, commit } => {
            ensure!(commit, "Wymagane --commit");
            net::wifi::harden(&uuid)?;
        }
        Action::CellCheck => {
            use std::io::Read;
            let mut input = String::new();
            std::io::stdin().take(1025).read_to_string(&mut input)?;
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
        Action::Panic => tungral_amnesia::panic::lock()?,
        Action::Grid(Grid::Setup) => tungral_grid::setup()?,
        Action::Grid(Grid::Decrypt { file }) => tungral_grid::decrypt(&file)?,
        Action::Attest { trust } => {
            tungral_attest::tpm::verify(&trust)?;
            println!("TPM OK. Podpis, wyzwanie i pomiary PCR są zgodne z manifestem.");
        }
    }
    Ok(())
}
