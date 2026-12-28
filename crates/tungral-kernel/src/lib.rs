#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

const ACTIVE: &str = "/etc/tungral/active";
pub const SYSCTL: &str = include_str!("../../../configs/sysctl/99-tungral.conf");
pub const CMDLINE: &str = include_str!("../../../configs/kernel/cmdline-tungral.txt");

#[derive(Deserialize, Serialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Native,
    Gvisor,
}

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub backend: Backend,
    pub memory_mib: u32,
    pub tasks: u32,
    pub tcp_connect: Vec<u16>,
    pub bluetooth_idle_s: u32,
    pub deauth_per_10s: usize,
}

pub fn parse(input: &str) -> Result<Profile> {
    ensure!(input.len() <= 4096, "Za duży profil");
    let p: Profile = toml::from_str(input)?;
    ensure!(
        matches!(p.name.as_str(), "balanced" | "developer" | "tinfoil-max"),
        "Nieznana nazwa"
    );
    ensure!(
        (128..=8192).contains(&p.memory_mib) && (1..=512).contains(&p.tasks),
        "Błędny limit cgroup"
    );
    ensure!(
        (5..=600).contains(&p.bluetooth_idle_s) && (2..=100).contains(&p.deauth_per_10s),
        "Błędny próg"
    );
    ensure!(
        p.tcp_connect.len() <= 16 && !p.tcp_connect.contains(&0),
        "Błędna lista portów"
    );
    Ok(p)
}

pub fn profile(name: &str) -> Result<Profile> {
    let source = match name {
        "balanced" => include_str!("../../../profiles/balanced.toml"),
        "developer" => include_str!("../../../profiles/developer.toml"),
        "tinfoil-max" => include_str!("../../../profiles/tinfoil-max.toml"),
        _ => bail!("Nieznany profil"),
    };
    let p = parse(source)?;
    ensure!(p.name == name, "Niezgodna nazwa profilu");
    Ok(p)
}

pub fn selected(name: Option<&str>) -> Result<Profile> {
    if let Some(name) = name {
        return profile(name);
    }
    match fs::read_to_string(ACTIVE) {
        Ok(s) => profile(s.trim()),
        Err(e) if e.kind() == ErrorKind::NotFound => profile("balanced"),
        Err(e) => Err(e.into()),
    }
}

pub fn activate(name: &str) -> Result<()> {
    let next = profile(name)?;
    let dir = Path::new(ACTIVE).parent().unwrap();
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(tmp, "{}", next.name)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    tmp.as_file().sync_all()?;
    tmp.persist(ACTIVE)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn read(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn boot_matches(cmd: &str, flag: &str) -> bool {
    let key = flag.split('=').next();
    cmd.split_ascii_whitespace()
        .filter(|s| s.split('=').next() == key)
        .eq([flag])
}

fn root_verity() -> Option<bool> {
    let mounts = read("/proc/self/mountinfo")?;
    let fields: Vec<_> = mounts
        .lines()
        .find(|line| line.split_ascii_whitespace().nth(4) == Some("/"))?
        .split_ascii_whitespace()
        .collect();
    let dev = fields.get(2)?;
    let ro = fields.get(5)?.split(',').any(|opt| opt == "ro");
    let uuid = read(format!("/sys/dev/block/{dev}/dm/uuid"))?;
    Some(ro && uuid.starts_with("CRYPT-VERITY-"))
}

#[derive(Serialize, Debug)]
pub struct Check {
    pub control: String,
    pub expected: String,
    pub actual: Option<String>,
    pub passed: bool,
}
fn check(control: &str, expected: &str, actual: Option<String>) -> Check {
    Check {
        control: control.into(),
        expected: expected.into(),
        passed: actual.as_deref() == Some(expected),
        actual,
    }
}

pub fn score(checks: &[Check]) -> usize {
    (100 * checks.iter().filter(|c| c.passed).count())
        .checked_div(checks.len())
        .unwrap_or_default()
}

pub fn audit() -> Result<Value> {
    let mut checks = vec![];
    for line in SYSCTL.lines() {
        let (key, value) = line.split_once('=').context("Błędny sysctl")?;
        let key = key.trim();
        let actual = read(format!("/proc/sys/{}", key.replace('.', "/")));
        checks.push(check(key, value.trim(), actual));
    }
    let boot = read("/proc/cmdline");
    for flag in CMDLINE.split_ascii_whitespace() {
        let actual = boot.as_deref().map(|s| boot_matches(s, flag).to_string());
        checks.push(check(flag, "true", actual));
    }
    let lockdown = read("/sys/kernel/security/lockdown").and_then(|s| {
        s.split_whitespace()
            .find_map(|v| v.strip_prefix('[')?.strip_suffix(']').map(String::from))
    });
    checks.push(check("lockdown", "confidentiality", lockdown));
    checks.push(check(
        "dm-verity-ro",
        "true",
        root_verity().map(|b| b.to_string()),
    ));
    let lsm = read("/sys/kernel/security/lsm");
    for name in ["landlock", "bpf", "apparmor"] {
        checks.push(check(
            name,
            "true",
            lsm.as_deref()
                .map(|s| s.split(',').any(|v| v == name).to_string()),
        ));
    }
    let groups = fs::read_dir("/sys/kernel/iommu_groups")
        .ok()
        .map(|mut d| matches!(d.next(), Some(Ok(_))).to_string());
    checks.push(check("iommu-groups", "true", groups));
    let secure =
        fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .ok()
            .and_then(|v| v.get(4).map(u8::to_string));
    checks.push(check("secure-boot", "1", secure));
    Ok(
        json!({"schema":1,"profile": selected(None)?, "checks":checks,"score":score(&checks),
    "tpm_device": Path::new("/dev/tpmrm0").try_exists().ok()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builtin_profiles() {
        for n in ["balanced", "tinfoil-max", "developer"] {
            assert_eq!(profile(n).unwrap().name, n);
        }
        assert!(profile("../../etc/passwd").is_err());
    }
    #[test]
    fn invalid_policy() {
        let p = include_str!("../../../profiles/balanced.toml");
        for bad in [
            format!("{p}\nunknown = 1"),
            p.replace("443", "0"),
            p.replace("128", "1024"),
            p.replace("native", "none"),
            p.replace("60", "2"),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
    #[test]
    fn exact_boot_values() {
        assert!(!boot_matches("xpti=on pti=onion", "pti=on"));
        assert!(!boot_matches("pti=on pti=off", "pti=on"));
        assert!(boot_matches("pti=on random", "pti=on"));
    }
    #[test]
    fn unknowns_get_no_credit() {
        assert_eq!(score(&[]), 0);
        assert_eq!(
            score(&[check("a", "1", None), check("b", "1", Some("1".into()))]),
            50
        );
    }
}
