#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use rand::seq::SliceRandom;
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

fn layout() -> Vec<u8> {
    let mut cells: Vec<_> = (32u8..=126).collect();
    cells.shuffle(&mut rand::rng());
    cells
}

fn read_grid() -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        io::stderr().is_terminal() && io::stdin().is_terminal(),
        "Wymagany terminal"
    );
    let mut secret = Zeroizing::new(Vec::with_capacity(256));
    loop {
        let cells = layout();
        eprintln!("\x1b[2J\x1b[H    0 1 2 3 4 5 6 7 8 9");
        for (i, row) in cells.chunks(10).enumerate() {
            eprint!("{i} |");
            for ch in row {
                eprint!(" {}", if *ch == 32 { '␣' } else { *ch as char });
            }
            eprintln!();
        }
        let pos = Zeroizing::new(rpassword::prompt_password(
            "Wiersz i kolumna, - cofa, Enter kończy: ",
        )?);
        if pos.is_empty() && !secret.is_empty() {
            break;
        }
        if pos.as_str() == "-" {
            if let Some(last) = secret.last_mut() {
                *last = 0;
            }
            secret.pop();
            continue;
        }
        if pos.len() == 2
            && pos.bytes().all(|c| c.is_ascii_digit())
            && let Some(ch) = cells.get(pos.parse::<usize>()?)
        {
            ensure!(secret.len() < 256, "Limit 256 znaków");
            secret.push(*ch);
        }
    }
    eprint!("\x1b[2J\x1b[H");
    Ok(secret)
}

pub fn setup() -> Result<()> {
    let first = read_grid()?;
    eprintln!("Powtórz wpis.");
    let second = read_grid()?;
    ensure!(first == second, "Wpisy różnią się");
    eprintln!("Próba zakończona. Dane nie zostały zapisane.");
    Ok(())
}

pub fn decrypt(input: &Path) -> Result<()> {
    ensure!(input.is_file(), "Wymagany plik GPG");
    let mut child = Command::new("/usr/bin/gpg")
        .args([
            "--batch",
            "--no-symkey-cache",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--decrypt",
            "--",
        ])
        .arg(input)
        .stdin(Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<()> {
        let mut pipe = child.stdin.take().context("Brak potoku")?;
        let secret = read_grid()?;
        pipe.write_all(&secret)?;
        pipe.write_all(b"\n")?;
        Ok(())
    })();
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "Błąd GPG");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_printable() {
        let mut cells = super::layout();
        cells.sort_unstable();
        assert_eq!(cells, (32..=126).collect::<Vec<_>>());
    }
}
