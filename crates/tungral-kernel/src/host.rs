// SPDX-License-Identifier: MPL-2.0
//! Read-only observations for `doctor`. They carry no points.
use super::{SYSCTL, meets, probe, read};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path, process::Command};

const PERSISTED: &str = "/etc/sysctl.d/99-tungral.conf";
const MODULE_RULES: &str = "/etc/modprobe.d/60-tungral.conf";

/// Each key with the value that applies at boot and the file that gives it.
type Saved = BTreeMap<String, (String, String)>;

/// Parse `systemd-analyze cat-config`, which lists the files in the order in which they apply.
/// Glob keys are left out: an explicit assignment always wins over them.
fn parse(listing: &str) -> Saved {
    let mut values = BTreeMap::new();
    let mut file = "";
    for line in listing.lines().map(str::trim) {
        if let Some(path) = line.strip_prefix("# /").filter(|p| p.ends_with(".conf")) {
            file = path;
        } else if !line.starts_with(['#', ';'])
            && let Some((key, value)) = line.trim_start_matches('-').split_once('=')
        {
            let value = (value.trim().to_owned(), format!("/{file}"));
            values.insert(key.trim().replace('/', "."), value);
        }
    }
    values
}

fn configured() -> Option<Saved> {
    let out = probe::output(
        Command::new("/usr/bin/systemd-analyze")
            .args(["cat-config", "sysctl.d"])
            .env("LC_ALL", "C"),
    );
    let saved = out
        .ok()
        .filter(|out| out.status.success() && out.stderr.is_empty())
        .map(|out| parse(&String::from_utf8_lossy(&out.stdout)));
    if saved.is_none() {
        probe::failed(
            "systemd-analyze cat-config",
            "the saved sysctls cannot be listed",
        );
    }
    saved
}

/// The value of one key that applies at boot, if a saved file names it.
pub(crate) fn configured_value(key: &str) -> Option<String> {
    configured()?.remove(key).map(|(value, _)| value)
}

/// Saved values that another file replaces with a weaker one.
fn replaced(written: &str, saved: &Saved) -> Vec<String> {
    written
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (key, ours) = line.split_once('=')?;
            let (key, ours) = (key.trim(), ours.trim().parse::<u64>().ok()?);
            let Some((value, file)) = saved.get(key) else {
                return Some(format!("{key}: not in the effective configuration"));
            };
            let holds = value.parse().is_ok_and(|v| meets(key, v, ours));
            (!holds).then(|| format!("{key} = {value} from {file}"))
        })
        .collect()
}

/// Saved sysctls that do not apply at boot. None when that cannot be determined. An absent
/// saved file gives an empty list.
pub fn sysctl_overrides() -> Option<Vec<String>> {
    match fs::read_to_string(PERSISTED) {
        Ok(text) => Some(replaced(&text, &configured()?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

/// What `modprobe` would do for one module, as the last line of its answer says it.
fn blocked(answer: &str) -> Result<(), String> {
    match answer.lines().last().map(str::trim) {
        Some("install /bin/false") => Ok(()),
        other => Err(other.unwrap_or_default().to_owned()),
    }
}

/// Modules of the installed rules that `modprobe` would still load. None when it cannot say.
pub fn module_overrides() -> Option<Vec<String>> {
    let text = match fs::read_to_string(MODULE_RULES) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut found = Vec::new();
    for line in text.lines() {
        let Some((name, _)) = line
            .strip_prefix("install ")
            .and_then(|l| l.split_once(' '))
        else {
            continue;
        };
        let out = probe::output(
            Command::new("/usr/sbin/modprobe")
                .args(["--dry-run", "--show-depends", "--", name])
                .env("LC_ALL", "C"),
        );
        let Some(out) = out.ok().filter(|out| out.status.success()) else {
            probe::failed("modprobe", "what a module rule does cannot be asked");
            return None;
        };
        if let Err(action) = blocked(&String::from_utf8_lossy(&out.stdout)) {
            found.push(format!("{name}: {action}"));
        }
    }
    Some(found)
}

/// Keys whose live value meets the baseline although no sysctl.d file sets such a value.
fn unsaved(sys: &Path, saved: &Saved) -> Vec<String> {
    let number = |text: &str| text.parse::<u64>().ok();
    SYSCTL
        .lines()
        .filter_map(|line| {
            let (key, target) = line.split_once('=')?;
            let (key, target) = (key.trim(), number(target.trim())?);
            let meets = |text: &str| number(text).is_some_and(|v| meets(key, v, target));
            let live = read(sys.join(key.replace('.', "/")))?;
            (meets(&live) && !saved.get(key).is_some_and(|(v, _)| meets(v))).then(|| key.to_owned())
        })
        .collect()
}

/// `null` stands for a value that cannot be read.
fn exposure(sys: &Path) -> Value {
    let number = |name: &str| read(sys.join(name))?.parse::<u64>().ok();
    let clone = number("kernel/unprivileged_userns_clone");
    let userns = number("user/max_user_namespaces").map(|max| max > 0 && clone != Some(0));
    let io_uring = number("kernel/io_uring_disabled").map(|v| v != 2);
    json!({
        "unprivileged_user_namespaces":{"open":userns,
            "note":"No global switch: the native sandbox and browser sandboxes create user namespaces."},
        "io_uring":{"open":io_uring,"restricted_to_group":number("kernel/io_uring_disabled").map(|v| v == 1),
            "note":"No global switch: kernel.io_uring_disabled affects every program on the workstation, including ones that rely on io_uring."},
    })
}

/// A `null` list stands for a configuration that cannot be read.
pub fn report() -> Value {
    let saved = configured();
    let sys = Path::new("/proc/sys");
    let mut report = exposure(sys);
    report["unsaved_sysctls"] = json!(saved.map(|saved| unsaved(sys, &saved)));
    report["overridden_sysctls"] = json!(sysctl_overrides());
    report["overridden_module_rules"] = json!(module_overrides());
    report
}

pub fn warnings(report: &Value) -> Vec<String> {
    [
        ("unsaved_sysctls", "Live values meet the baseline, but no sysctl.d file sets them, so a later boot may differ"),
        ("overridden_sysctls", "HIGH: another sysctl.d file replaces saved values at boot"),
        ("overridden_module_rules", "HIGH: modprobe would still load blocked modules"),
    ]
    .iter()
    .filter_map(|&(field, text)| match report[field].as_array() {
        None => Some(format!("Cannot be determined, {}", field.replace('_', " "))),
        Some(items) if items.is_empty() => None,
        Some(items) => {
            let names: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            Some(format!("{text}: {}", names.join(", ")))
        }
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn the_effective_configuration_is_compared() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path();
        put(&sys.join("kernel/kptr_restrict"), "2\n");
        put(&sys.join("kernel/dmesg_restrict"), "1\n");
        put(&sys.join("kernel/sysrq"), "0\n");
        let saved = parse(
            "# /usr/lib/sysctl.d/50-a.conf\nkernel.kptr_restrict = 2\n-kernel/sysrq=176\n\
             # /etc/sysctl.d/99-z.conf\n# kernel.dmesg_restrict = 1\nkernel.sysrq = 1\n",
        );
        assert_eq!(
            unsaved(sys, &saved),
            ["kernel.dmesg_restrict", "kernel.sysrq"]
        );
        let written = "# mine\nkernel.kptr_restrict = 2\nkernel.sysrq = 176\nfs.a = 1\n";
        assert_eq!(
            replaced(written, &saved),
            [
                "kernel.sysrq = 1 from /etc/sysctl.d/99-z.conf",
                "fs.a: not in the effective configuration"
            ]
        );
    }

    #[test]
    fn only_the_false_command_blocks_a_module() {
        assert!(blocked("insmod /lib/a.ko\ninstall /bin/false \n").is_ok());
        assert_eq!(
            blocked("insmod /lib/b.ko\n").unwrap_err(),
            "insmod /lib/b.ko"
        );
        assert!(blocked("install /bin/true\n").is_err());
        assert!(blocked("").is_err());
        let report = json!({"unsaved_sysctls":[],"overridden_sysctls":null,
            "overridden_module_rules":["x: insmod"]});
        let text = warnings(&report);
        assert!(text[0].starts_with("Cannot be determined") && text[1].ends_with(": x: insmod"));
    }

    #[test]
    fn unreadable_exposure_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let sys = dir.path();
        assert!(exposure(sys)["io_uring"]["open"].is_null());
        put(&sys.join("user/max_user_namespaces"), "100\n");
        put(&sys.join("kernel/io_uring_disabled"), "0\n");
        assert_eq!(exposure(sys)["unprivileged_user_namespaces"]["open"], true);
        assert_eq!(exposure(sys)["io_uring"]["open"], true);
        put(&sys.join("kernel/unprivileged_userns_clone"), "0\n");
        assert_eq!(exposure(sys)["unprivileged_user_namespaces"]["open"], false);
    }
}
