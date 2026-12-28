use anyhow::{Context, Result, ensure};
use rand::TryRngCore;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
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

// Hardware and simulation have distinct transports and trust roots.
pub const TRUST: &str = "/etc/tungral/trust";

pub fn hardware(device: &str, trust: &Path) -> Result<()> {
    ensure!(
        matches!(device, "/dev/tpmrm0" | "/dev/tpm0"),
        "Invalid hardware device"
    );
    verify(trust, &format!("device:{device}"))
}

pub fn simulated(socket: &Path, trust: &Path) -> Result<()> {
    ensure!(
        socket.is_absolute() && fs::symlink_metadata(socket)?.file_type().is_socket(),
        "Expected an absolute swtpm socket path"
    );
    let path = socket.to_str().context("Socket path must be UTF-8")?;
    ensure!(!path.contains([',', '\n', '\r']), "Invalid socket path");
    let trust = trust.canonicalize()?;
    ensure!(
        !trust.starts_with(TRUST)
            && !fs::canonicalize(TRUST).is_ok_and(|root| trust.starts_with(root)),
        "Use a separate test baseline"
    );
    verify(&trust, &format!("swtpm:path={path}"))
}

pub fn record(device: &str, verified: bool) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in("/run/tungral-attest")?;
    let data = serde_json::json!({"device":device,"state":if verified{"valid"}else{"failed"}});
    serde_json::to_writer(&mut tmp, &data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    tmp.persist("/run/tungral-attest/status.json")?;
    Ok(())
}

fn verify(trust: &Path, tcti: &str) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for file in [
        "trusted.gpg",
        "manifest",
        "manifest.sig",
        "ak.pem",
        "pcr.bin",
    ] {
        fs::copy(trust.join(file), dir.join(file))
            .with_context(|| format!("Missing trust file {file}"))?;
    }
    check(Command::new("gpgv").current_dir(dir).args([
        "--keyring",
        "./trusted.gpg",
        "manifest.sig",
        "manifest",
    ]))?;
    let ak = fs::read(dir.join("ak.pem"))?;
    let pcr = fs::read(dir.join("pcr.bin"))?;
    ensure!(pcr.len() == 6 * 32, "Invalid PCR data length");
    let expected = format!(
        "{:x}  ak.pem\n{:x}  pcr.bin\n",
        Sha256::digest(ak),
        Sha256::digest(pcr)
    );
    ensure!(
        fs::read_to_string(dir.join("manifest"))? == expected,
        "Manifest mismatch"
    );
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut nonce)?;
    fs::write(dir.join("nonce"), nonce)?;
    check(
        Command::new("tpm2_quote")
            .env("TPM2TOOLS_TCTI", tcti)
            .current_dir(dir)
            .args([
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
            ]),
    )?;
    check(
        Command::new("tpm2_checkquote")
            .env_remove("TPM2TOOLS_TCTI")
            .current_dir(dir)
            .args([
                "-u", "ak.pem", "-g", "sha256", "-m", "quote", "-s", "sig", "-q", "nonce", "-f",
                "pcr.bin", "-l", PCRS,
            ]),
    )
}
