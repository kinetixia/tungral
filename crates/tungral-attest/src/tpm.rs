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
use tungral_kernel::evidence::{self, Observation};

/// The selection of a baseline without `pcr.list`.
const BASE: [u8; 6] = [0, 2, 4, 7, 11, 12];
/// System extensions and volume keys. A baseline covers them when two boots gave equal values.
const EXTRA: [u8; 2] = [13, 15];
const AK: &str = "0x81010002";

fn selection(registers: &[u8]) -> String {
    let list: Vec<String> = registers.iter().map(u8::to_string).collect();
    format!("sha256:{}", list.join(","))
}

/// Only the base registers, optionally followed by 13, 15 or both, are accepted.
fn registers(list: &str) -> Result<Vec<u8>> {
    [&[][..], &EXTRA[..1], &EXTRA[1..], &EXTRA[..]]
        .iter()
        .map(|extra| [&BASE[..], extra].concat())
        .find(|set| list == format!("{}\n", selection(set)))
        .context("Unknown PCR selection in pcr.list")
}

/// The end of a signed TPMS_ATTEST for a SHA-256 quote: one TPML_PCR_SELECTION with a three
/// byte bitmap, then the digest over the selected values as a TPM2B_DIGEST.
fn quoted(set: &[u8], values: &[u8]) -> Vec<u8> {
    let mut bitmap = [0u8; 3];
    for register in set {
        bitmap[usize::from(register / 8)] |= 1 << (register % 8);
    }
    let digest = Sha256::digest(values);
    [&[0, 0, 0, 1, 0, 0x0b, 3], &bitmap[..], &[0, 32], &digest].concat()
}

/// The selection that the baseline asks for, and the manifest that has to be signed for it.
/// The manifest names `pcr.list` whenever that file exists, so neither can change alone.
fn manifest(dir: &Path) -> Result<(Vec<u8>, String)> {
    let line = |name: &str| -> Result<String> {
        let data =
            fs::read(dir.join(name)).with_context(|| format!("Missing trust file {name}"))?;
        Ok(format!("{:x}  {name}\n", Sha256::digest(data)))
    };
    let mut expected = line("ak.pem")? + &line("pcr.bin")?;
    let set = match fs::read_to_string(dir.join("pcr.list")) {
        Ok(list) => {
            expected += &line("pcr.list")?;
            registers(&list)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BASE.to_vec(),
        Err(e) => return Err(e).context("Cannot read pcr.list"),
    };
    Ok((set, expected))
}

/// Advice for `doctor` about the installed baseline.
pub fn baseline_notice(trust: &Path) -> Option<&'static str> {
    let present = |name| trust.join(name).try_exists();
    match (present("manifest"), present("pcr.list")) {
        (Ok(true), Ok(false)) => Some(
            "The attestation baseline does not cover PCR 13 and 15, provision a new one with tungral attest --baseline",
        ),
        (Err(_), _) | (_, Err(_)) => Some("The attestation baseline cannot be inspected"),
        _ => None,
    }
}

fn tool(tcti: &str, dir: &Path, program: &str, args: &[&str]) -> Result<()> {
    check(
        Command::new(program)
            .env("TPM2TOOLS_TCTI", tcti)
            .current_dir(dir)
            .args(args),
    )
}

/// Counts TPM resets, so two equal values mean that no reboot lies between two readings.
fn reset_count(tcti: &str) -> Result<String> {
    let out = Command::new("tpm2_readclock")
        .env("TPM2TOOLS_TCTI", tcti)
        .output()
        .context("tpm2_readclock")?;
    ensure!(out.status.success(), "tpm2_readclock ({})", out.status);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("reset_count:"))
        .map(|v| v.trim().to_owned())
        .context("tpm2_readclock gave no reset count")
}

/// The registers to store after two boots, with their values from `second`.
fn reproducible(first: &[u8], second: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let all = [&BASE[..], &EXTRA[..]].concat();
    ensure!(
        first.len() == all.len() * 32 && second.len() == first.len(),
        "Invalid PCR data length"
    );
    let (mut set, mut values) = (Vec::new(), Vec::new());
    for ((register, a), b) in all.iter().zip(first.chunks(32)).zip(second.chunks(32)) {
        if a == b {
            set.push(*register);
            values.extend_from_slice(b);
        } else {
            ensure!(
                EXTRA.contains(register),
                "PCR {register} differs between the two boots. Boot the same image twice"
            );
        }
    }
    Ok((set, values))
}

/// Collect an unsigned baseline in two steps with a reboot in between. Returns true once the
/// manifest is ready to be signed.
pub fn collect(tcti: &str, dir: &Path) -> Result<bool> {
    fs::create_dir_all(dir)?;
    let dir = &dir.canonicalize()?;
    ensure!(
        !dir.join("manifest").try_exists()?,
        "{} already holds a baseline",
        dir.display()
    );
    let count = reset_count(tcti)?;
    let all = selection(&[&BASE[..], &EXTRA[..]].concat());
    tool(tcti, dir, "tpm2_pcrread", &["-o", "current.bin", &all])?;
    let first = dir.join("first-boot.bin");
    if !first.try_exists()? {
        fs::write(dir.join("first-boot.count"), &count)?;
        fs::rename(dir.join("current.bin"), first)?;
        return Ok(false);
    }
    ensure!(
        fs::read_to_string(dir.join("first-boot.count"))? != count,
        "Reboot into the same image before the second step"
    );
    let (set, values) = reproducible(&fs::read(&first)?, &fs::read(dir.join("current.bin"))?)?;
    tool(
        tcti,
        dir,
        "tpm2_readpublic",
        &["-c", AK, "-f", "pem", "-o", "ak.pem"],
    )?;
    fs::write(dir.join("pcr.bin"), values)?;
    fs::write(dir.join("pcr.list"), selection(&set) + "\n")?;
    fs::write(dir.join("manifest"), manifest(dir)?.1)?;
    // tpm2_readpublic creates its output with mode 0660 and a strict umask narrows the others.
    // The attestation service has to read these files, and none of them is secret.
    for name in ["ak.pem", "pcr.bin", "pcr.list", "manifest"] {
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o644))?;
    }
    for name in ["current.bin", "first-boot.bin", "first-boot.count"] {
        fs::remove_file(dir.join(name))?;
    }
    Ok(true)
}

/// The TCTI of a hardware device or of an emulator socket, for `collect`.
pub fn tcti(device: Option<&str>, swtpm: Option<&Path>) -> Result<String> {
    match (swtpm, device) {
        (Some(socket), _) => Ok(format!(
            "swtpm:path={}",
            socket.to_str().context("Socket path must be UTF-8")?
        )),
        (None, Some(device)) => Ok(format!("device:{device}")),
        (None, None) => anyhow::bail!("unavailable: no hardware TPM device"),
    }
}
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
    fn report(&self, verified: bool, seen: Option<&Observation>) -> serde_json::Value {
        match self {
            Self::Hardware(device) => serde_json::json!({
                "state":if verified {"valid"} else {"failed"},"device":device,"observed":seen
            }),
            Self::Simulator(socket) => {
                serde_json::json!({"state":"simulated","verified":verified,"socket":socket})
            }
        }
    }
}

/// Verify a device quote. Only the installed trust directory may update the shared result.
pub fn hardware(device: &str, trust: &Path, cache: bool) -> Result<()> {
    ensure!(
        tungral_kernel::tpm_index(device).is_some()
            && fs::symlink_metadata(device)?.file_type().is_char_device(),
        "Invalid hardware device"
    );
    ensure!(
        !cache || trust == Path::new(TRUST),
        "Only the installed baseline may update hardware status"
    );
    // Taken before the quote, so that a device replaced or a suspend during it voids the result.
    let seen = evidence::observe(device);
    let result = verify(trust, &format!("device:{device}")).map(|_| ());
    if cache {
        let seen = seen.context("Cannot identify the TPM device, no result was recorded")?;
        record(Source::Hardware(device), result.is_ok(), Some(&seen))?;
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
    record(Source::Simulator(socket), result.is_ok(), None)?;
    result
}

fn record(source: Source<'_>, verified: bool, seen: Option<&Observation>) -> Result<()> {
    record_in(source, verified, seen, Path::new("/run/tungral-attest"))
}

fn record_in(
    source: Source<'_>,
    verified: bool,
    seen: Option<&Observation>,
    hardware_dir: &Path,
) -> Result<()> {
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
    serde_json::to_writer(&mut tmp, &source.report(verified, seen))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(path)?;
    Ok(())
}

pub fn quote(device: &str) -> Result<serde_json::Value> {
    ensure!(
        tungral_kernel::tpm_index(device).is_some()
            && fs::symlink_metadata(device)?.file_type().is_char_device(),
        "Invalid TPM"
    );
    verify(Path::new(TRUST), &format!("device:{device}"))
}

fn verify(trust: &Path, tcti: &str) -> Result<serde_json::Value> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    if trust.join("pcr.list").try_exists()? {
        fs::copy(trust.join("pcr.list"), dir.join("pcr.list")).context("Cannot read pcr.list")?;
    }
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
    let (set, expected) = manifest(dir)?;
    ensure!(
        fs::read(dir.join("pcr.bin"))?.len() == set.len() * 32,
        "Invalid PCR data length"
    );
    ensure!(
        fs::read_to_string(dir.join("manifest"))? == expected,
        "Manifest mismatch"
    );
    let pcrs = selection(&set);
    let mut nonce = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut nonce)?;
    fs::write(dir.join("nonce"), nonce)?;
    check(
        Command::new("tpm2_quote")
            .env("TPM2TOOLS_TCTI", tcti)
            .current_dir(dir)
            .args([
                "-c", AK, "-g", "sha256", "-l", &pcrs, "-q", "nonce", "-m", "quote", "-s", "sig",
            ]),
    )?;
    check(
        Command::new("tpm2_checkquote")
            .env_remove("TPM2TOOLS_TCTI")
            .current_dir(dir)
            .args([
                "-u", "ak.pem", "-g", "sha256", "-m", "quote", "-s", "sig", "-q", "nonce",
            ]),
    )?;
    // The signature and nonce are verified above. The registers are compared here, because
    // tpm2_checkquote fails on a values file that holds eight of them.
    ensure!(
        fs::read(dir.join("quote"))?.ends_with(&quoted(&set, &fs::read(dir.join("pcr.bin"))?)),
        "PCR values differ from the baseline"
    );
    Ok(
        serde_json::json!({"nonce":nonce,"quote":fs::read(dir.join("quote"))?,
        "signature":fs::read(dir.join("sig"))?,"pcr_selection":pcrs}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_selection_is_bound_to_the_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
        put("ak.pem", "key");
        put("pcr.bin", "values");
        let (set, old) = manifest(dir.path()).unwrap();
        assert_eq!(selection(&set), "sha256:0,2,4,7,11,12");
        assert!(baseline_notice(dir.path()).is_none());
        put("manifest", &old);
        assert!(baseline_notice(dir.path()).unwrap().contains("13 and 15"));
        put("pcr.list", "sha256:0,2,4,7,11,12,13\n");
        let (set, new) = manifest(dir.path()).unwrap();
        assert_eq!(set.len(), 7);
        assert_ne!(old, new);
        assert!(baseline_notice(dir.path()).is_none());
        for bad in [
            "sha256:0,2\n",
            "sha256:0,2,4,7,11,12,15,13\n",
            "sha1:0\n",
            "",
        ] {
            put("pcr.list", bad);
            assert!(manifest(dir.path()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_quote_names_selection_and_digest() {
        let tail = quoted(&[0, 2, 4, 7, 11, 12, 13, 15], b"values");
        assert_eq!(tail[..12], [0, 0, 0, 1, 0, 0x0b, 3, 0x95, 0xb8, 0, 0, 32]);
        assert_eq!(tail[12..], Sha256::digest(b"values")[..]);
    }

    #[test]
    fn only_equal_registers_are_stored() {
        let first = vec![1u8; 8 * 32];
        let mut second = first.clone();
        second[6 * 32] = 2;
        let (set, values) = reproducible(&first, &second).unwrap();
        assert_eq!(set, [0, 2, 4, 7, 11, 12, 15]);
        assert_eq!(values.len(), 7 * 32);
        second[0] = 2;
        assert!(reproducible(&first, &second).is_err());
    }

    #[test]
    fn hardware_status_creates_its_runtime_directory() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("run/tungral-attest");
        let socket = root.path().join("test.sock");
        record_in(Source::Simulator(&socket), true, None, &dir).unwrap();
        assert!(!dir.exists());
        let seen = Observation {
            boot_id: "a".into(),
            device_number: 1,
            node_inode: 2,
            sysfs_inode: 3,
            boot_ms: 4,
            suspended_ms: 0,
            suspends: None,
        };
        for (verified, expected) in [(true, "valid"), (false, "failed")] {
            record_in(Source::Hardware("/dev/tpmrm0"), verified, Some(&seen), &dir).unwrap();
            let status = dir.join("status.json");
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(&status).unwrap()).unwrap();
            assert_eq!(
                value,
                serde_json::json!({"state":expected,"device":"/dev/tpmrm0","observed":seen})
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
        let err = record_in(Source::Hardware("/dev/tpm0"), true, None, &path).unwrap_err();
        assert!(err.to_string().contains("hardware status directory"));
        assert_eq!(fs::read_to_string(path).unwrap(), "occupied");
    }

    #[test]
    fn simulation_cannot_mint_hardware_status() {
        let d = tempfile::tempdir().unwrap();
        let socket = d.path().join("test.sock");
        for verified in [true, false] {
            record(Source::Simulator(&socket), verified, None).unwrap();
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
