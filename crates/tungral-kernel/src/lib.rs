// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, io::ErrorKind, path::Path};
pub mod apparmor;
pub mod cgroup;
pub mod deployment;
pub mod evidence;
pub mod host;
pub mod probe;
pub mod visible;

const ACTIVE: &str = "/etc/tungral/active";
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SECURE_BOOT: &str = "SecureBoot=1 SetupMode=0 PlatformKey=no-test-subject";
const VULNERABILITIES: &str = "/sys/devices/system/cpu/vulnerabilities";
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
    ensure!(input.len() <= 4096, "Profile too large");
    let p: Profile = toml::from_str(input)?;
    ensure!(
        matches!(
            p.name.as_str(),
            "balanced" | "developer" | "tinfoil-max" | "amnesia"
        ),
        "Unknown profile name"
    );
    ensure!(
        (128..=8192).contains(&p.memory_mib) && (1..=512).contains(&p.tasks),
        "Invalid cgroup limit"
    );
    ensure!(
        (5..=600).contains(&p.bluetooth_idle_s) && (2..=100).contains(&p.deauth_per_10s),
        "Invalid threshold"
    );
    ensure!(
        p.tcp_connect.len() <= 16 && !p.tcp_connect.contains(&0),
        "Invalid port list"
    );
    Ok(p)
}

pub fn profile(name: &str) -> Result<Profile> {
    let source = match name {
        "amnesia" => include_str!("../../../profiles/amnesia.toml"),
        "balanced" => include_str!("../../../profiles/balanced.toml"),
        "developer" => include_str!("../../../profiles/developer.toml"),
        "tinfoil-max" => include_str!("../../../profiles/tinfoil-max.toml"),
        _ => bail!("Unknown profile"),
    };
    let p = parse(source)?;
    ensure!(p.name == name, "Profile name mismatch");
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

pub fn read(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

/// The words that the kernel reads as its own parameters. Everything after `--` goes to init.
pub(crate) fn kernel_words(cmd: &str) -> impl Iterator<Item = &str> {
    cmd.split_ascii_whitespace()
        .take_while(|&word| word != "--")
}

/// The kernel treats `-` and `_` in a parameter name as the same character.
pub(crate) fn parameter(word: &str) -> String {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    name.replace('-', "_")
}

/// Linux 6.12 applies the last value it knows of `mitigations=`.
fn mitigations_off(cmd: &str) -> bool {
    kernel_words(cmd).fold(false, |off, word| match word {
        "mitigations=off" => true,
        "mitigations=auto" | "mitigations=auto,nosmt" => false,
        _ => off,
    })
}

/// True when Linux 6.12 discards the requested mitigation because of another parameter.
fn overridden(cmd: &str, key: &str) -> bool {
    // The x86 option search used for these two does not stop at `--`.
    let present = |word| cmd.split_ascii_whitespace().any(|w| w == word);
    match key {
        "pti" => {
            mitigations_off(cmd)
                || kernel_words(cmd)
                    .map(parameter)
                    .filter(|name| name == "pti" || name == "nopti")
                    .last()
                    .is_some_and(|name| name == "nopti")
        }
        "spectre_v2" => mitigations_off(cmd) || present("nospectre_v2"),
        "spec_store_bypass_disable" => {
            mitigations_off(cmd) || present("nospec_store_bypass_disable")
        }
        "l1tf" | "mds" => mitigations_off(cmd),
        _ => false,
    }
}

pub(crate) fn boot_matches(cmd: &str, flag: &str) -> bool {
    let key = parameter(flag);
    cmd.split_ascii_whitespace()
        .filter(|word| parameter(word) == key)
        .eq([flag])
        && kernel_words(cmd).any(|word| word == flag)
        && !overridden(cmd, &key)
}

/// The data of a UEFI global variable, without its four attribute bytes.
fn efi_variable(dir: &Path, name: &str) -> Option<Vec<u8>> {
    let mut value = fs::read(dir.join(format!("{name}-{EFI_GLOBAL}"))).ok()?;
    (value.len() > 4).then(|| value.split_off(4))
}

/// Subjects of published test keys, as ASCII or UTF-16 certificate strings.
fn test_subject(key: &[u8]) -> bool {
    ["DO NOT TRUST", "DO NOT SHIP"].iter().any(|subject| {
        let ascii = subject.as_bytes().to_vec();
        let big: Vec<u8> = subject.bytes().flat_map(|c| [0, c]).collect();
        let little: Vec<u8> = subject.bytes().flat_map(|c| [c, 0]).collect();
        [ascii, big, little].iter().any(|needle| {
            key.windows(needle.len())
                .any(|w| w.eq_ignore_ascii_case(needle))
        })
    })
}

/// None while a part cannot be read and no other part has already failed.
fn secure_boot(dir: &Path) -> Option<String> {
    let flag = |name| match efi_variable(dir, name)?.as_slice() {
        [value] => Some(*value),
        _ => None,
    };
    let enabled = flag("SecureBoot");
    let setup = flag("SetupMode");
    // An EFI_SIGNATURE_LIST header alone is 28 bytes.
    let test_key = efi_variable(dir, "PK")
        .filter(|key| key.len() > 28)
        .map(|key| test_subject(&key));
    let failed =
        enabled.is_some_and(|v| v != 1) || setup.is_some_and(|v| v != 0) || test_key == Some(true);
    if !failed && (enabled.is_none() || setup.is_none() || test_key.is_none()) {
        return None;
    }
    let show = |value: Option<u8>| value.map_or_else(|| "unknown".into(), |v| v.to_string());
    let key = match test_key {
        Some(true) => "test-subject",
        Some(false) => "no-test-subject",
        None => "unknown",
    };
    Some(format!(
        "SecureBoot={} SetupMode={} PlatformKey={key}",
        show(enabled),
        show(setup)
    ))
}

/// "none", or the files in which the kernel does not report the CPU as safe.
/// None when the reports cannot be read.
fn cpu_vulnerabilities(dir: &Path) -> Option<String> {
    let (mut vulnerable, mut unknown) = (Vec::new(), Vec::new());
    let (mut count, mut unread) = (0, false);
    for entry in fs::read_dir(dir).ok()? {
        let Ok(entry) = entry else {
            unread = true;
            continue;
        };
        count += 1;
        let report = read(entry.path()).unwrap_or_default();
        let state = report.strip_prefix("KVM: ").unwrap_or(&report);
        let name = entry.file_name().to_string_lossy().into_owned();
        if state.starts_with("Vulnerable") || state == "Processor vulnerable" {
            vulnerable.push(name);
        } else if state.is_empty() {
            unread = true;
        } else if state != "Not affected" && !state.starts_with("Mitigation:") {
            unknown.push(name);
        }
    }
    let mut found = Vec::new();
    for (label, mut names) in [("vulnerable", vulnerable), ("unknown", unknown)] {
        if !names.is_empty() {
            names.sort();
            found.push(format!("{label}: {}", names.join(", ")));
        }
    }
    match found.is_empty() {
        true if unread || count == 0 => None,
        true => Some("none".into()),
        false => Some(found.join("; ")),
    }
}

fn root_verity() -> Option<bool> {
    root_verity_in(&read("/proc/self/mountinfo")?, Path::new("/sys/dev/block"))
}

fn root_verity_in(mounts: &str, blocks: &Path) -> Option<bool> {
    let fields: Vec<_> = mounts
        .lines()
        .find(|line| line.split_ascii_whitespace().nth(4) == Some("/"))?
        .split_ascii_whitespace()
        .collect();
    let ro = fields.get(5)?.split(',').any(|opt| opt == "ro");
    if !ro {
        return Some(false);
    }
    let block = blocks.join(fields.get(2)?);
    match fs::read_to_string(block.join("dm/uuid")) {
        Ok(uuid) => Some(verity_mapping(ro, uuid.trim())),
        // A block device without a dm directory is no device-mapper mapping.
        Err(e) if e.kind() == ErrorKind::NotFound && block.is_dir() => Some(false),
        Err(_) => None,
    }
}

fn verity_mapping(read_only: bool, uuid: &str) -> bool {
    read_only && uuid.starts_with("CRYPT-VERITY-") && uuid.len() > "CRYPT-VERITY-".len()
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

/// True when `actual` is at least as strict as the baseline value of `key`.
pub(crate) fn meets(key: &str, actual: u64, target: u64) -> bool {
    match key {
        "vm.mmap_min_addr" => actual >= target,
        // 1 enables every SysRq function. Other values are a mask of the enabled ones.
        "kernel.sysrq" => actual != 1 && actual & !target == 0,
        _ => actual == target,
    }
}

/// Return the percentage of passing kernel and boot checks, rounded down.
/// Missing observations count toward the total. An empty set scores zero.
pub fn score(checks: &[Check]) -> usize {
    (100 * checks.iter().filter(|c| c.passed).count())
        .checked_div(checks.len())
        .unwrap_or_default()
}

/// The number of a path of the form `/dev/tpmrmN` or `/dev/tpmN`.
pub fn tpm_index(path: &str) -> Option<u8> {
    let name = path.strip_prefix("/dev/tpm")?;
    let number = name.strip_prefix("rm").unwrap_or(name);
    number
        .bytes()
        .all(|c| c.is_ascii_digit())
        .then(|| number.parse().ok())?
}

/// The kernel gives a TPM that was added again the next free number, because a holder of the
/// removed one such as IMA keeps the old number. The lowest number with a node is used.
fn first_tpm(present: impl Fn(&str) -> bool) -> Option<String> {
    (0..16)
        .flat_map(|n| [format!("/dev/tpmrm{n}"), format!("/dev/tpm{n}")])
        .find(|path| present(path))
}

pub fn tpm_device() -> Option<String> {
    use std::os::unix::fs::FileTypeExt;
    first_tpm(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_char_device()))
}

pub fn audit() -> Result<Value> {
    let mut checks = vec![];
    for line in SYSCTL.lines() {
        let (key, value) = line.split_once('=').context("Invalid sysctl")?;
        let key = key.trim();
        let actual = read(format!("/proc/sys/{}", key.replace('.', "/")));
        let target = value.trim().parse().context("Invalid sysctl value")?;
        let passed = actual
            .as_deref()
            .and_then(|v| v.parse().ok())
            .is_some_and(|v| meets(key, v, target));
        checks.push(Check {
            passed,
            ..check(key, value.trim(), actual)
        });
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
    checks.push(check(
        "secure-boot",
        SECURE_BOOT,
        secure_boot(Path::new(EFIVARS)),
    ));
    checks.push(check(
        "cpu-vulnerabilities",
        "none",
        cpu_vulnerabilities(Path::new(VULNERABILITIES)),
    ));
    // A measurement does not depend on the profile. Launches refuse an invalid one.
    let profile = selected(None).map_or_else(
        |e| {
            let reason = format!("{e:#}");
            probe::failed("profile", &reason);
            json!({"name":"invalid","error":reason})
        },
        |p| json!(p),
    );
    Ok(
        json!({"schema":1,"profile": profile, "checks":checks,"score":score(&checks),
    "tpm_device": tpm_device().is_some()}),
    )
}

/// Suppress conventional core files in the process and its descendants.
pub fn disable_core_dumps() -> Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_plain_root_is_a_reading_and_not_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let mounts = |options| format!("1 0 254:1 / / {options} - ext4 /dev/vda1 rw\n");
        let read = |options| root_verity_in(&mounts(options), dir.path());
        assert_eq!(read("rw"), Some(false));
        assert_eq!(read("ro"), None);
        fs::create_dir(dir.path().join("254:1")).unwrap();
        assert_eq!(read("ro"), Some(false));
        fs::create_dir(dir.path().join("254:1/dm")).unwrap();
        fs::write(dir.path().join("254:1/dm/uuid"), "CRYPT-VERITY-ab\n").unwrap();
        assert_eq!(read("ro"), Some(true));
    }

    #[test]
    fn verity_requires_read_only_mapping() {
        assert!(verity_mapping(true, "CRYPT-VERITY-123456-root"));
        assert!(!verity_mapping(false, "CRYPT-VERITY-123456-root"));
        assert!(!verity_mapping(true, "CRYPT-LUKS2-123456-root"));
        assert!(!verity_mapping(true, "CRYPT-VERITY-"));
    }
    #[test]
    fn builtin_profiles() {
        for n in ["balanced", "tinfoil-max", "developer", "amnesia"] {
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
    fn overridden_mitigations_do_not_pass() {
        let on = |cmd: &str| {
            [
                "pti=on",
                "spectre_v2=on",
                "spec_store_bypass_disable=on",
                "l1tf=full,force",
                "mds=full,nosmt",
            ]
            .map(|flag| boot_matches(&format!("{CMDLINE} {cmd}"), flag))
        };
        assert_eq!(on(""), [true; 5]);
        assert_eq!(on("mitigations=off"), [false; 5]);
        assert_eq!(on("mitigations=off mitigations=auto"), [true; 5]);
        assert_eq!(on("mitigations=auto mitigations=off"), [false; 5]);
        assert_eq!(on("mitigations=off mitigations=on"), [false; 5]);
        assert_eq!(on("-- mitigations=off"), [true; 5]);
        assert_eq!(on("nopti"), [false, true, true, true, true]);
        assert_eq!(on("nospectre_v2"), [true, false, true, true, true]);
        assert_eq!(on("-- nospectre_v2"), [true, false, true, true, true]);
        assert_eq!(
            on("nospec_store_bypass_disable"),
            [true, true, false, true, true]
        );
        assert!(boot_matches("nopti pti=on", "pti=on"));
        assert!(!boot_matches("quiet -- pti=on", "pti=on"));
        assert!(!boot_matches(
            "init_on_free=1 init-on-free=0",
            "init_on_free=1"
        ));
    }

    fn variable(dir: &Path, name: &str, data: &[u8]) {
        let mut value = vec![7, 0, 0, 0];
        value.extend_from_slice(data);
        fs::write(dir.join(format!("{name}-{EFI_GLOBAL}")), value).unwrap();
    }

    fn platform_key(subject: &str) -> Vec<u8> {
        [&[0; 44][..], subject.as_bytes()].concat()
    }

    #[test]
    fn secure_boot_needs_user_mode_and_a_production_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert_eq!(secure_boot(path), None);
        variable(path, "SecureBoot", &[1]);
        variable(path, "SetupMode", &[0]);
        assert_eq!(secure_boot(path), None);
        variable(path, "PK", &platform_key("CN=Platform Key"));
        assert_eq!(secure_boot(path).as_deref(), Some(SECURE_BOOT));
        variable(path, "PK", &platform_key("CN=DO NOT TRUST - Test PK"));
        assert!(
            secure_boot(path)
                .unwrap()
                .ends_with("PlatformKey=test-subject")
        );
        variable(path, "SetupMode", &[1]);
        fs::remove_file(path.join(format!("PK-{EFI_GLOBAL}"))).unwrap();
        assert_eq!(
            secure_boot(path).as_deref(),
            Some("SecureBoot=1 SetupMode=1 PlatformKey=unknown")
        );
    }

    #[test]
    fn cpu_reports_must_all_be_readable_and_safe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        assert_eq!(cpu_vulnerabilities(path), None);
        assert_eq!(cpu_vulnerabilities(&path.join("absent")), None);
        fs::write(path.join("meltdown"), "Mitigation: PTI\n").unwrap();
        assert_eq!(cpu_vulnerabilities(path).as_deref(), Some("none"));
        fs::create_dir(path.join("mds")).unwrap();
        assert_eq!(cpu_vulnerabilities(path), None);
        // A known failure is reported even when another file cannot be read.
        fs::write(path.join("spectre_v1"), "Vulnerable: barriers only\n").unwrap();
        fs::write(
            path.join("srbds"),
            "Unknown: Dependent on hypervisor status\n",
        )
        .unwrap();
        assert_eq!(
            cpu_vulnerabilities(path).as_deref(),
            Some("vulnerable: spectre_v1; unknown: srbds")
        );
    }

    #[test]
    fn a_tpm_that_returned_under_another_number_is_found() {
        let only = |nodes: &'static [&str]| first_tpm(|path| nodes.contains(&path));
        let found = only(&["/dev/tpm1", "/dev/tpmrm1"]);
        assert_eq!(found.as_deref(), Some("/dev/tpmrm1"));
        assert_eq!(
            only(&["/dev/tpm0", "/dev/tpmrm1"]).as_deref(),
            Some("/dev/tpm0")
        );
        assert_eq!(only(&[]), None);
        assert_eq!(tpm_index("/dev/tpmrm1"), Some(1));
        assert_eq!(tpm_index("/dev/tpm12"), Some(12));
        for other in ["/dev/tpm", "/dev/tpm+1", "/dev/tpmx", "/dev/null", "swtpm"] {
            assert_eq!(tpm_index(other), None, "{other}");
        }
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
