use anyhow::{Context, Result, ensure};
use rand::TryRngCore;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

const PCRS: &str = "sha256:0,2,4,7,11,12";
fn check(c: &mut Command) -> Result<()> {
    let program = c.get_program().to_string_lossy().into_owned();
    let status = c
        .stdout(Stdio::null())
        .status()
        .with_context(|| program.clone())?;
    ensure!(status.success(), "{program} ({status})");
    Ok(())
}

// Katalog zaufania musi pochodzić od administratora, niezależnie od TPM.
pub fn verify(trust: &Path) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for file in [
        "trusted.gpg",
        "manifest",
        "manifest.sig",
        "ak.pem",
        "pcr.bin",
    ] {
        fs::copy(trust.join(file), dir.join(file)).with_context(|| format!("Brak {file}"))?;
    }
    check(Command::new("gpgv").current_dir(dir).args([
        "--keyring",
        "./trusted.gpg",
        "manifest.sig",
        "manifest",
    ]))?;
    let ak = fs::read(dir.join("ak.pem"))?;
    let pcr = fs::read(dir.join("pcr.bin"))?;
    ensure!(pcr.len() == 6 * 32, "Błędna długość pomiarów");
    let expected = format!(
        "{:x}  ak.pem\n{:x}  pcr.bin\n",
        Sha256::digest(ak),
        Sha256::digest(pcr)
    );
    ensure!(
        fs::read_to_string(dir.join("manifest"))? == expected,
        "Niezgodny manifest"
    );
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut nonce)?;
    fs::write(dir.join("nonce"), nonce)?;
    check(Command::new("tpm2_quote").current_dir(dir).args([
        "-c",
        "0x81010002",
        "-g",
        "sha256",
        "-l",
        PCRS,
        "-q",
        "nonce",
        "-m",
        "quote",
        "-s",
        "sig",
    ]))?;
    check(Command::new("tpm2_checkquote").current_dir(dir).args([
        "-u", "ak.pem", "-g", "sha256", "-m", "quote", "-s", "sig", "-q", "nonce", "-f", "pcr.bin",
        "-l", PCRS,
    ]))
}
