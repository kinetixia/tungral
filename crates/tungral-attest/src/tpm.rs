// SPDX-License-Identifier: MPL-2.0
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

enum Source<'a> {
    Hardware(&'a str),
    Simulator(&'a Path),
}

impl Source<'_> {
    fn report(&self, verified: bool) -> serde_json::Value {
        match self {
            Self::Hardware(device) => {
                serde_json::json!({"state":if verified {"valid"} else {"failed"},"device":device})
            }
            Self::Simulator(socket) => {
                serde_json::json!({"state":"simulated","verified":verified,"socket":socket})
            }
        }
    }
}

/// Verify a device quote. Only the installed trust directory may update the shared result.
pub fn hardware(device: &str, trust: &Path, cache: bool) -> Result<()> {
    ensure!(
        matches!(device, "/dev/tpmrm0" | "/dev/tpm0")
            && fs::symlink_metadata(device)?.file_type().is_char_device(),
        "Invalid hardware device"
    );
    ensure!(
        !cache || trust == Path::new(TRUST),
        "Only the installed baseline may update hardware status"
    );
    let result = verify(trust, &format!("device:{device}")).map(|_| ());
    if cache {
        record(Source::Hardware(device), result.is_ok())?;
    }
    result
}

/// Save simulator evidence beside the socket, outside the hardware status directory.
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
    let result = verify(&trust, &format!("swtpm:path={path}")).map(|_| ());
    record(Source::Simulator(socket), result.is_ok())?;
    result
}

fn record(source: Source<'_>, verified: bool) -> Result<()> {
    record_in(source, verified, Path::new("/run/tungral-attest"))
}

fn record_in(source: Source<'_>, verified: bool, hardware_dir: &Path) -> Result<()> {
    let (path, mode) = match source {
        Source::Hardware(_) => {
            fs::create_dir_all(hardware_dir).context("Cannot create hardware status directory")?;
            (hardware_dir.join("status.json"), 0o644)
        }
        Source::Simulator(socket) => {
            let mut name = socket.as_os_str().to_owned();
            name.push(".tungral.json");
            (name.into(), 0o600)
        }
    };
    let mut tmp =
        tempfile::NamedTempFile::new_in(path.parent().context("Missing status directory")?)?;
    serde_json::to_writer(&mut tmp, &source.report(verified))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(path)?;
    Ok(())
}

pub fn quote(device: &str) -> Result<serde_json::Value> {
    ensure!(
        matches!(device, "/dev/tpmrm0" | "/dev/tpm0")
            && fs::symlink_metadata(device)?.file_type().is_char_device(),
        "Invalid TPM"
    );
    verify(Path::new(TRUST), &format!("device:{device}"))
}

fn verify(trust: &Path, tcti: &str) -> Result<serde_json::Value> {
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
    )?;
    Ok(
        serde_json::json!({"nonce":nonce,"quote":fs::read(dir.join("quote"))?,
        "signature":fs::read(dir.join("sig"))?,"pcr_selection":PCRS}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hardware_status_creates_its_runtime_directory() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("run/tungral-attest");
        let socket = root.path().join("test.sock");
        record_in(Source::Simulator(&socket), true, &dir).unwrap();
        assert!(!dir.exists());
        for (verified, expected) in [(true, "valid"), (false, "failed")] {
            record_in(Source::Hardware("/dev/tpmrm0"), verified, &dir).unwrap();
            let status = dir.join("status.json");
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
            assert_eq!(
                value,
                serde_json::json!({"state":expected,"device":"/dev/tpmrm0"})
            );
            assert_eq!(
                fs::metadata(status).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
    }

    #[test]
    fn hardware_status_reports_a_blocked_runtime_path() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("tungral-attest");
        fs::write(&path, "occupied").unwrap();
        let err = record_in(Source::Hardware("/dev/tpm0"), true, &path).unwrap_err();
        assert!(err.to_string().contains("hardware status directory"));
        assert_eq!(fs::read_to_string(path).unwrap(), "occupied");
    }

    #[test]
    fn simulation_cannot_mint_hardware_status() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("test.sock");
        for verified in [true, false] {
            record(Source::Simulator(&socket), verified).unwrap();
            let report: serde_json::Value =
                serde_json::from_slice(&fs::read(d.path().join("test.sock.tungral.json")).unwrap())
                    .unwrap();
            assert_eq!(report["state"], "simulated");
            assert_eq!(report["verified"], verified);
            assert!(report.get("device").is_none());
        }
        assert!(hardware("/dev/null", Path::new(TRUST), false).is_err());
    }
}
