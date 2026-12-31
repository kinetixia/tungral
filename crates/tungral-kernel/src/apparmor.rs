// SPDX-License-Identifier: MPL-2.0
mod activate;
mod attach;
pub use attach::{attachments, matches};

pub use activate::activate;

use crate::deployment::history;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Profile file suffix and the program that the profile attaches to.
pub const PROGRAMS: [(&str, &str); 8] = [
    ("tungrald", "/usr/local/bin/tungrald"),
    ("tungral-wids", "/usr/local/bin/tungral-wids"),
    ("tungral-panel", "/usr/local/bin/tungral-panel"),
    ("NetworkManager", "/usr/sbin/NetworkManager"),
    ("Xorg", "/usr/lib/xorg/Xorg"),
    ("bluetoothd", "/usr/libexec/bluetooth/bluetoothd"),
    ("pipewire", "/usr/bin/pipewire"),
    ("weston", "/usr/bin/weston"),
];
pub const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
/// Saves, loads and compares the binary policy that the kernel holds.
const PROFILE_SET: &str = "/usr/local/libexec/tungral/profile-set.sh";
const SAVED_POLICY: &str = "/var/lib/tungral/loaded-policy";

/// A new directory for the loaded policy of one operation.
fn saved_policy() -> Result<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    prune_policies(Path::new(SAVED_POLICY), &boot);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(format!("{SAVED_POLICY}/{}", now.as_nanos()))
}

/// A saved policy can only be loaded in the boot that wrote it. Only directories with the
/// names and the boot file that this program creates are removed.
fn prune_policies(saved: &Path, boot: &str) {
    let Ok(entries) = fs::read_dir(saved) else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.is_empty() && name.bytes().all(|c| c.is_ascii_digit()));
        let earlier =
            ours && fs::read_to_string(entry.path().join("boot")).is_ok_and(|text| text != boot);
        if earlier && let Err(e) = fs::remove_dir_all(entry.path()) {
            eprintln!("Warning: cannot remove {}: {e}", entry.path().display());
        }
    }
}

fn profile_set(action: &str, dir: &str, labels: &[String]) -> Result<String> {
    let out = Command::new(PROFILE_SET)
        .args([action, dir])
        .args(labels)
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(out.status.success(), "profile-set.sh {action} failed");
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn label(name: &str) -> String {
    if name.starts_with("tungral") {
        name.into()
    } else {
        format!("tungral-{name}")
    }
}

pub fn mode<'a>(list: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("{} (", label(name));
    list.lines()
        .find_map(|s| s.strip_prefix(&prefix)?.strip_suffix(')'))
}

fn enforcing(mode: &str) -> bool {
    matches!(mode, "enforce" | "kill")
}

fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

fn gone(error: &io::Error) -> bool {
    // ESRCH: the task exited while the entry was read.
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(3)
}

/// Resolve symlinks inside `root`. A path that cannot be resolved is returned unchanged.
fn resolved(root: &Path, path: &str) -> String {
    let root = root.canonicalize().unwrap_or_else(|_| root.into());
    under(&root, path)
        .canonicalize()
        .ok()
        .and_then(|p| {
            let inside = p.strip_prefix(&root).ok()?.to_str()?;
            Some(format!("/{}", inside.trim_start_matches('/')))
        })
        .unwrap_or_else(|| path.into())
}

/// The interpreter name of a script. AppArmor attaches to the script path,
/// while /proc/PID/exe shows the interpreter.
fn interpreter(path: &Path) -> io::Result<Option<String>> {
    use std::io::{BufRead, Read};
    let mut line = Vec::new();
    io::BufReader::new(fs::File::open(path)?.take(256)).read_until(b'\n', &mut line)?;
    let Some(rest) = line.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(rest);
    let mut words = text.split_whitespace();
    let base = |w: &str| w.rsplit('/').next().unwrap_or(w).to_owned();
    let first = words.next().map(base);
    Ok(match first.as_deref() {
        Some("env") => words.find(|w| !w.starts_with('-')).map(base),
        _ => first,
    })
}

/// The script argument of a Python command line.
fn script_argument(args: &[&[u8]]) -> Option<String> {
    let mut args = args.iter().skip(1);
    while let Some(&arg) = args.next() {
        match arg {
            b"--" => return args.next().map(|a| String::from_utf8_lossy(a).into()),
            b"-W" | b"-X" => {
                args.next();
            }
            b"-" => return None,
            [b'-', b'-', ..] => {}
            [b'-', flags @ ..] => {
                if flags.iter().any(|&c| c == b'c' || c == b'm') {
                    return None;
                }
            }
            _ => return Some(String::from_utf8_lossy(arg).into()),
        }
    }
    None
}

struct Processes {
    /// PID and executable path.
    list: Vec<(u32, String)>,
    /// False when some process could not be inspected.
    complete: bool,
}

fn processes(root: &Path) -> Processes {
    let mut found = Processes {
        list: Vec::new(),
        // A /proc that hides PID 1 from the caller can hide any other process.
        complete: fs::read_link(under(root, "/proc/1/exe")).is_ok(),
    };
    let Ok(entries) = fs::read_dir(under(root, "/proc")) else {
        found.complete = false;
        return found;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            found.complete = false;
            continue;
        };
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        match fs::read_link(entry.path().join("exe")) {
            Ok(exe) => {
                let exe = exe.to_string_lossy();
                let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe);
                found.list.push((pid, exe.into()));
            }
            // Kernel threads and exited tasks have no executable.
            Err(e) if gone(&e) => {}
            Err(_) => found.complete = false,
        }
    }
    found.list.sort_unstable();
    found
}

/// Whether this interpreter process runs `target`. `None` when that cannot be read.
fn runs_script(root: &Path, proc: &Path, target: &str) -> Option<bool> {
    let line = match fs::read(proc.join("cmdline")) {
        Ok(line) => line,
        Err(e) => return gone(&e).then_some(false),
    };
    let args: Vec<_> = line.split(|&b| b == 0).filter(|a| !a.is_empty()).collect();
    let Some(argument) = script_argument(&args) else {
        return Some(false);
    };
    if argument.starts_with('/') {
        return Some(resolved(root, &argument) == target);
    }
    match fs::read_link(proc.join("cwd")) {
        Ok(dir) => Some(resolved(root, &dir.join(argument).to_string_lossy()) == target),
        Err(e) => gone(&e).then_some(false),
    }
}

/// Processes that run `program`, with their AppArmor labels, and whether the list is complete.
fn running(
    root: &Path,
    program: &str,
    script: bool,
    processes: &Processes,
) -> (Vec<(u32, String)>, bool) {
    let mut complete = processes.complete;
    let target = resolved(root, program);
    let interpreter = match interpreter(&under(root, program)) {
        Ok(name) => name,
        // A removed script can no longer be read.
        Err(e) if e.kind() == io::ErrorKind::NotFound => script.then(|| "python3".into()),
        Err(_) => {
            complete = false;
            None
        }
    };
    let mut result = Vec::new();
    for (pid, exe) in &processes.list {
        let proc = under(root, &format!("/proc/{pid}"));
        let mut runs = *exe == target;
        if !runs
            && let Some(name) = &interpreter
            && exe
                .rsplit('/')
                .next()
                .is_some_and(|file| file.starts_with(name.as_str()))
        {
            let found = runs_script(root, &proc, &target);
            complete &= found.is_some();
            runs = found == Some(true);
        }
        if !runs {
            continue;
        }
        match fs::read_to_string(proc.join("attr/apparmor/current"))
            .or_else(|_| fs::read_to_string(proc.join("attr/current")))
        {
            Ok(text) => result.push((*pid, text.trim_end_matches(['\n', '\0']).to_owned())),
            Err(e) => complete &= gone(&e),
        }
    }
    (result, complete)
}

fn confined(current: &str, expected: &str, loaded_mode: &str) -> bool {
    let Some((names, mode)) = current.strip_suffix(')').and_then(|s| s.rsplit_once(" (")) else {
        return false;
    };
    // A complain-mode manager and enforcing service produce a mixed label.
    // Require evidence for the service component itself.
    enforcing(mode)
        || (mode == "mixed"
            && enforcing(loaded_mode)
            && names.contains("//&")
            && names.split("//&").any(|part| part == expected))
}

/// A profile other than ours that attaches to a program.
struct Attached {
    name: String,
    source: String,
    mode: Option<String>,
    literal: bool,
}

struct Policy {
    declared: Vec<attach::Declared>,
    loaded: Vec<attach::Loaded>,
}

impl Policy {
    fn read(root: &Path) -> Result<Self> {
        Ok(Self {
            declared: attach::declared(root)?,
            loaded: attach::loaded(root)?,
        })
    }

    fn attached(&self, label: &str, path: &str) -> Vec<Attached> {
        let hit = |patterns: &[String]| {
            let found: Vec<_> = patterns
                .iter()
                .filter(|p| attach::matches(p, path))
                .collect();
            (!found.is_empty()).then(|| found.iter().any(|p| attach::literal(p)))
        };
        let mut result: Vec<Attached> = Vec::new();
        for profile in &self.declared {
            if !profile.disabled
                && profile.name != label
                && let Some(literal) = hit(&profile.patterns)
            {
                result.push(Attached {
                    name: profile.name.clone(),
                    source: profile.file.clone(),
                    mode: None,
                    literal,
                });
            }
        }
        for profile in self.loaded.iter().filter(|p| p.name != label) {
            // Fall back to the source file when the kernel hides the attachment.
            let patterns = profile.patterns.clone().unwrap_or_else(|| {
                self.declared
                    .iter()
                    .filter(|d| d.name == profile.name)
                    .flat_map(|d| d.patterns.clone())
                    .collect()
            });
            if let Some(literal) = hit(&patterns) {
                match result.iter_mut().find(|a| a.name == profile.name) {
                    Some(found) => found.mode = Some(profile.mode.clone()),
                    None => result.push(Attached {
                        name: profile.name.clone(),
                        source: format!("loaded profile {}", profile.name),
                        mode: Some(profile.mode.clone()),
                        literal,
                    }),
                }
            }
        }
        result
    }

    /// Loaded profiles with a hidden attachment and no source file.
    fn unreadable(&self) -> Vec<&str> {
        self.loaded
            .iter()
            .filter(|p| p.patterns.is_none() && !self.declared.iter().any(|d| d.name == p.name))
            .map(|p| p.name.as_str())
            .collect()
    }
}

/// For each program, list the other profiles that attach to it under `root`.
/// Returns `NAME free` or `NAME conflict SOURCE` lines and notes about hidden attachments.
pub fn conflicts(root: &Path) -> Result<(Vec<String>, Vec<String>)> {
    ensure!(root.is_dir(), "{} is not a directory", root.display());
    let policy = Policy::read(root)?;
    let lines = PROGRAMS
        .iter()
        .map(|(name, path)| {
            let sources: Vec<_> = policy
                .attached(&label(name), path)
                .into_iter()
                .map(|a| a.source)
                .collect();
            if sources.is_empty() {
                format!("{name}\tfree")
            } else {
                format!("{name}\tconflict\t{}", sources.join(", "))
            }
        })
        .collect();
    let notes = policy
        .unreadable()
        .into_iter()
        .map(|name| {
            format!(
                "The kernel does not show where loaded profile {name} attaches, \
                 and no file in /etc/apparmor.d declares it."
            )
        })
        .collect();
    Ok((lines, notes))
}

// Whether a local rule names `path` with an execute permission.
fn allowed(local: &str, path: &str) -> bool {
    local.lines().any(|line| {
        let mut words = line
            .split_ascii_whitespace()
            .skip_while(|word| matches!(*word, "allow" | "audit" | "owner"));
        words
            .next()
            .is_some_and(|word| word.trim_matches('"') == path)
            && words.next().is_some_and(|mode| mode.contains('x'))
    })
}

/// Rules that the NetworkManager profile under `root` still needs in its local file: one for each
/// installed VPN plugin service and for pppd, which the profile does not let it execute.
pub fn missing_rules(root: &Path) -> Result<Vec<String>> {
    let read = |path: &Path| match fs::read_to_string(path) {
        Err(e) if gone(&e) => Ok(String::new()),
        other => other.with_context(|| format!("Cannot read {}", path.display())),
    };
    let mut programs = BTreeSet::new();
    for dir in ["/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"] {
        let dir = under(root, dir);
        let entries = match fs::read_dir(&dir) {
            Err(e) if gone(&e) => continue,
            other => other.with_context(|| format!("Cannot list {}", dir.display()))?,
        };
        for entry in entries {
            let file = entry?.path();
            if file.extension().is_some_and(|e| e == "name") {
                programs.extend(read(&file)?.lines().filter_map(|line| {
                    let value = line.trim().strip_prefix("program")?.trim_start();
                    let value = value.strip_prefix('=')?.trim();
                    value.starts_with('/').then(|| value.to_owned())
                }));
            }
        }
    }
    if under(root, "/usr/sbin/pppd").try_exists()? {
        programs.insert("/usr/sbin/pppd".into());
    }
    let local = read(&under(root, "/etc/apparmor.d/local/tungral-NetworkManager"))?;
    Ok(programs
        .into_iter()
        .filter(|path| !allowed(&local, path))
        .map(|path| match path.contains(char::is_whitespace) {
            true => format!("\"{path}\" Ux,"),
            false => format!("{path} Ux,"),
        })
        .collect())
}

/// Judge each program by its running processes and the loaded policy under `root`.
fn inspect(root: &Path) -> Vec<Value> {
    let list = fs::read_to_string(under(root, PROFILES));
    let policy = Policy::read(root);
    let processes = processes(root);
    PROGRAMS
        .iter()
        .map(|&(name, program)| {
            let label = label(name);
            let present = under(root, program).try_exists().ok();
            let (found, complete) = running(root, program, name == "tungral-panel", &processes);
            let ours = match &list {
                Ok(text) => mode(text, name).unwrap_or("unloaded"),
                Err(_) => "unavailable",
            };
            let others: Vec<_> = policy
                .iter()
                .flat_map(|p| p.attached(&label, program))
                .filter(|a| a.mode.is_some())
                .collect();
            // Two loaded profiles that name the same path leave a new process unconfined.
            let both = !matches!(ours, "unloaded" | "unavailable");
            let covered = policy.is_ok()
                && !(both && others.iter().any(|a| a.literal))
                && (ours == "enforce"
                    || others
                        .iter()
                        .any(|a| a.mode.as_deref().is_some_and(enforcing)));
            let unconfined: Vec<_> = found
                .iter()
                .filter(|(_, current)| !confined(current, &label, ours))
                .map(|(pid, _)| *pid)
                .collect();
            let state = if !unconfined.is_empty() {
                "unconfined"
            } else if !complete {
                "unknown"
            } else if found.is_empty() {
                "no_process"
            } else {
                "confined"
            };
            let passed = match present {
                Some(false) if unconfined.is_empty() => true,
                Some(_) => covered && matches!(state, "confined" | "no_process"),
                None => false,
            };
            let others: Vec<_> = others
                .iter()
                .map(|a| {
                    json!({"name":a.name,"source":a.source,"mode":a.mode,
                        "conflict":both && a.literal})
                })
                .collect();
            let found: Vec<_> = found
                .iter()
                .map(|(pid, label)| json!({"pid":pid,"label":label}))
                .collect();
            let file = under(root, &format!("/etc/apparmor.d/tungral.{name}")).is_file();
            let mut row = json!({"profile":label,"program":program,"program_installed":present,
                "profile_installed":file,"mode":ours,"other_profiles":others,"state":state,
                "unconfined":unconfined,"processes":found,"passed":passed});
            if name == "NetworkManager" && (file || ours == "enforce") {
                // Null when the plugin list or the local file cannot be read.
                row["local_rules_needed"] = json!(missing_rules(root).ok());
            }
            row
        })
        .collect()
}

/// Whether every installed program is confined. No installed program is no evidence.
pub fn passed(status: &Value) -> bool {
    status.as_array().is_some_and(|list| {
        list.len() == PROGRAMS.len()
            && list.iter().any(|p| p["program_installed"] == true)
            && list.iter().all(|p| p["passed"] == true)
    })
}

/// Report installed files, loaded modes and the confinement of running processes.
/// Reload only installed profiles and require confirmation of enforcement.
pub fn status(reload: bool) -> Result<Value> {
    if reload {
        let files: Vec<String> = PROGRAMS
            .iter()
            .map(|(name, _)| format!("/etc/apparmor.d/tungral.{name}"))
            .filter(|path| Path::new(path).is_file())
            .collect();
        history::recorded("apparmor-reload", &files, reload_installed, || {
            let list = fs::read_to_string(PROFILES).ok()?;
            Some(files.iter().all(|path| {
                let name = path.rsplit_once('.').map_or("", |(_, name)| name);
                let disabled = format!("/etc/apparmor.d/disable/tungral.{name}");
                Path::new(&disabled).exists() || mode(&list, name) == Some("enforce")
            }))
        })?;
    }
    Ok(Value::Array(inspect(Path::new("/"))))
}

fn reload_installed() -> Result<()> {
    let installed: Vec<&str> = PROGRAMS
        .iter()
        .map(|(name, _)| *name)
        // A profile that `activate` withdrew stays out until its link is removed.
        .filter(|name| {
            Path::new(&format!("/etc/apparmor.d/tungral.{name}")).is_file()
                && !Path::new(&format!("/etc/apparmor.d/disable/tungral.{name}")).exists()
        })
        .collect();
    let labels: Vec<String> = installed.iter().map(|name| label(name)).collect();
    // A reload replaces what was loaded, which can differ from the files.
    let dir = saved_policy()?;
    profile_set("keep", &dir, &labels)?;
    let loaded = (|| -> Result<()> {
        for name in &installed {
            let path = format!("/etc/apparmor.d/tungral.{name}");
            ensure!(
                Command::new("/usr/sbin/apparmor_parser")
                    .args(["-r", "-T", &path])
                    .status()?
                    .success(),
                "Cannot reload {path}"
            );
        }
        let list = fs::read_to_string(PROFILES).unwrap_or_default();
        ensure!(
            !installed.is_empty() && installed.iter().all(|n| mode(&list, n) == Some("enforce")),
            "Could not verify enforcement of installed profiles"
        );
        Ok(())
    })();
    let changed = profile_set("differs", &dir, &labels)?;
    if let Err(e) = loaded {
        let changed: Vec<String> = changed.lines().map(str::to_owned).collect();
        if !changed.is_empty() {
            profile_set("putback", &dir, &changed)
                .with_context(|| format!("{e:#}. The earlier policy is saved in {dir}"))?;
        }
        return Err(e.context("The policy loaded before is in place"));
    }
    if changed.is_empty() {
        fs::remove_dir_all(&dir).with_context(|| format!("Cannot remove {dir}"))?;
    } else {
        eprintln!(
            "The loaded policy of {} differed from its file. The earlier one is saved in {dir}. \
             To load it again: {PROFILE_SET} putback {dir} NAME",
            changed.lines().collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn vpn_plugins_and_pppd_need_a_local_rule() {
        let tree = Host(tempfile::tempdir().unwrap());
        assert!(missing_rules(tree.0.path()).unwrap().is_empty());
        tree.write(
            "/usr/lib/NetworkManager/VPN/nm-openvpn-service.name",
            "[VPN Connection]\nprogram=/usr/libexec/nm-openvpn-service\n",
        );
        tree.write(
            "/etc/NetworkManager/VPN/own.name",
            "program = /opt/own-service\n",
        );
        tree.write("/usr/sbin/pppd", "");
        tree.write(
            "/etc/apparmor.d/local/tungral-NetworkManager",
            "# /usr/sbin/pppd Ux,\ndeny /usr/sbin/pppd x,\n/opt/own-service r,\n",
        );
        let all = [
            "/opt/own-service Ux,",
            "/usr/libexec/nm-openvpn-service Ux,",
            "/usr/sbin/pppd Ux,",
        ];
        assert_eq!(missing_rules(tree.0.path()).unwrap(), all);
        tree.write(
            "/etc/apparmor.d/local/tungral-NetworkManager",
            "  /usr/libexec/nm-openvpn-service Ux,\n  audit /usr/sbin/pppd Px,\n",
        );
        assert_eq!(
            missing_rules(tree.0.path()).unwrap(),
            ["/opt/own-service Ux,"]
        );
    }

    #[test]
    fn only_saved_policies_of_earlier_boots_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let saved = d.path().join("saved");
        let put = |name: &str, boot: Option<&str>| {
            let dir = saved.join(name);
            fs::create_dir_all(&dir).unwrap();
            if let Some(boot) = boot {
                fs::write(dir.join("boot"), boot).unwrap();
            }
            dir
        };
        let old = put("1", Some("before\n"));
        let kept = [
            put("2", Some("now\n")),
            put("3", None),
            put("notes", Some("before\n")),
            put("../outside", Some("before\n")),
        ];
        symlink(&kept[3], saved.join("4")).unwrap();
        prune_policies(&saved, "now\n");
        assert!(!old.exists());
        assert!(
            kept.iter()
                .all(|dir| dir.join("boot").exists() || dir.ends_with("3"))
        );
        assert!(kept[1].exists() && saved.join("4").is_symlink());
    }

    #[test]
    fn exact_label() {
        let text = "tungral-Xorg (complain)\ntungrald (enforce)\n";
        assert_eq!(mode(text, "Xorg"), Some("complain"));
        assert_eq!(mode(text, "tungrald"), Some("enforce"));
        assert_eq!(mode(text, "tungral-wids"), None);
    }

    struct Host(tempfile::TempDir);

    impl Host {
        fn new() -> Self {
            let host = Self(tempfile::tempdir().unwrap());
            host.process(1, "/usr/sbin/init", "unconfined", &["init"]);
            host
        }
        fn path(&self, path: &str) -> PathBuf {
            under(self.0.path(), path)
        }
        fn write(&self, path: &str, text: &str) {
            let path = self.path(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fn process(&self, pid: u32, exe: &str, label: &str, args: &[&str]) {
            self.write(&format!("/proc/{pid}/attr/current"), &format!("{label}\n"));
            self.write(&format!("/proc/{pid}/cmdline"), &(args.join("\0") + "\0"));
            let link = self.path(&format!("/proc/{pid}/exe"));
            let _ = fs::remove_file(&link);
            symlink(exe, link).unwrap();
        }
        fn loaded(&self, profiles: &[(&str, &str)]) {
            let list: String = profiles
                .iter()
                .map(|(n, m)| format!("{n} ({m})\n"))
                .collect();
            self.write(PROFILES, &list);
        }
        fn kernel(&self, name: &str, mode: &str) {
            let dir = format!("/sys/kernel/security/apparmor/policy/profiles/{name}.0");
            self.write(&format!("{dir}/name"), name);
            self.write(&format!("{dir}/mode"), mode);
            self.write(&format!("{dir}/attach"), "<unknown>");
        }
        fn entry(&self, name: &str) -> Value {
            let at = PROGRAMS.iter().position(|p| p.0 == name).unwrap();
            inspect(self.0.path())[at].clone()
        }
        fn passed(&self) -> bool {
            passed(&Value::Array(inspect(self.0.path())))
        }
    }

    #[test]
    fn mixed_label_requires_the_enforcing_service() {
        let current = "tungral-manager//&tungral-pipewire (mixed)";
        assert!(confined(current, "tungral-pipewire", "enforce"));
        assert!(!confined(current, "tungral-pipewire", "complain"));
        assert!(!confined(current, "tungral-pipewire", "unloaded"));
        assert!(!confined(current, "tungral-other", "enforce"));
    }

    #[test]
    fn processes_decide() {
        let host = Host::new();
        assert!(!host.passed(), "nothing installed is no evidence");
        let nm = "/usr/sbin/NetworkManager";
        host.write(nm, "\x7fELF");
        host.loaded(&[("tungral-NetworkManager", "enforce")]);
        assert_eq!(host.entry("NetworkManager")["state"], "no_process");
        assert!(host.passed());

        host.process(40, nm, "unconfined", &[nm]);
        let entry = host.entry("NetworkManager");
        assert_eq!(entry["state"], "unconfined");
        assert_eq!(entry["unconfined"], json!([40]));
        assert!(
            !host.passed(),
            "a loaded label leaves an older process free"
        );

        let deleted = format!("{nm} (deleted)");
        host.process(40, &deleted, "tungral-NetworkManager (complain)", &[nm]);
        assert_eq!(host.entry("NetworkManager")["unconfined"], json!([40]));

        host.process(40, nm, "tungral-NetworkManager (enforce)", &[nm]);
        assert_eq!(host.entry("NetworkManager")["state"], "confined");
        assert!(host.passed());

        host.loaded(&[("tungral-NetworkManager", "complain")]);
        assert!(!host.passed());
        fs::remove_file(host.path(PROFILES)).unwrap();
        assert_eq!(host.entry("NetworkManager")["mode"], "unavailable");
        assert!(!host.passed());
    }

    #[test]
    fn unreadable_processes_are_unknown() {
        let host = Host::new();
        host.write("/usr/bin/weston", "\x7fELF");
        host.loaded(&[("tungral-weston", "enforce")]);
        assert!(host.passed());
        // A plain file cannot be read as a link, like an exe link without permission.
        host.write("/proc/50/exe", "");
        assert_eq!(host.entry("weston")["state"], "unknown");
        assert!(!host.passed());
        assert_eq!(host.entry("Xorg")["passed"], true, "absent programs pass");

        let hidden = Host::new();
        hidden.write("/usr/bin/weston", "\x7fELF");
        hidden.loaded(&[("tungral-weston", "enforce")]);
        fs::remove_file(hidden.path("/proc/1/exe")).unwrap();
        assert_eq!(hidden.entry("weston")["state"], "unknown");
        assert!(!hidden.passed());
    }

    #[test]
    fn scripts_are_found_by_their_argument() {
        let host = Host::new();
        let script = "/usr/local/bin/tungral-panel";
        host.write(script, "#!/usr/bin/python3\n");
        host.loaded(&[("tungral-panel", "enforce")]);
        let python = "/usr/bin/python3.13";
        host.process(60, python, "unconfined", &["python3", "-m", "http.server"]);
        host.process(61, python, "unconfined", &["python3", "-c", script]);
        assert_eq!(host.entry("tungral-panel")["state"], "no_process");

        let kernel_argv = ["/usr/bin/python3", script];
        host.process(62, python, "tungral-panel (enforce)", &kernel_argv);
        assert_eq!(host.entry("tungral-panel")["state"], "confined");
        assert!(host.passed());

        // Starting the interpreter by hand does not attach the profile.
        host.process(63, python, "unconfined", &["python3", "-I", script]);
        assert_eq!(host.entry("tungral-panel")["unconfined"], json!([63]));

        host.process(63, python, "unconfined", &["python3", "tungral-panel"]);
        symlink("/usr/local/bin", host.path("/proc/63/cwd")).unwrap();
        assert_eq!(host.entry("tungral-panel")["unconfined"], json!([63]));
    }

    #[test]
    fn other_profiles_for_the_same_path() {
        let host = Host::new();
        host.write("/usr/lib/xorg/Xorg", "\x7fELF");
        host.write(
            "/etc/apparmor.d/Xorg",
            "profile Xorg /usr/lib/xorg/Xorg flags=(complain) {\n}\n",
        );
        host.kernel("Xorg", "complain");
        host.loaded(&[("Xorg", "complain")]);
        let entry = host.entry("Xorg");
        assert_eq!(entry["other_profiles"][0]["mode"], "complain");
        assert_eq!(entry["passed"], false);

        host.kernel("Xorg", "enforce");
        assert_eq!(host.entry("Xorg")["passed"], true);

        host.loaded(&[("Xorg", "enforce"), ("tungral-Xorg", "enforce")]);
        let entry = host.entry("Xorg");
        assert_eq!(entry["other_profiles"][0]["conflict"], true);
        assert_eq!(entry["passed"], false);

        let (lines, notes) = conflicts(host.0.path()).unwrap();
        assert!(lines.contains(&"Xorg\tconflict\t/etc/apparmor.d/Xorg".into()));
        assert!(lines.contains(&"weston\tfree".into()) && notes.is_empty());
        host.kernel("elsewhere", "enforce");
        assert!(conflicts(host.0.path()).unwrap().1[0].contains("elsewhere"));
    }
}
