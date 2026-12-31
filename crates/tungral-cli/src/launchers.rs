// SPDX-License-Identifier: MPL-2.0
//! The opt-in launchers, the backend each would use and the known applications that start
//! without them.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// Each wrapper with the applications that `scripts/tungral-wrap.sh` accepts for it.
const WRAPPERS: [(&str, &[&str]); 3] = [
    (
        "tungral-wrap-browser",
        &["firefox", "firefox-esr", "chromium"],
    ),
    ("tungral-wrap-agent", &["claude", "codex", "ollama"]),
    ("tungral-wrap-mail", &["thunderbird"]),
];
const PROGRAMS: [&str; 2] = ["usr/local/bin", "usr/bin"];
/// In the order in which an entry of the same name hides the next one.
const ENTRIES: [&str; 2] = ["usr/local/share/applications", "usr/share/applications"];
const UNITS: [&str; 4] = [
    "etc/systemd/system",
    "etc/systemd/user",
    "usr/lib/systemd/system",
    "usr/lib/systemd/user",
];

/// Files of one directory, empty when it is absent and None when it cannot be read.
fn files(dir: &Path, suffix: &str) -> Option<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.ok()?.path();
        if path.to_str().is_some_and(|p| p.ends_with(suffix)) && path.is_file() {
            found.push(path);
        }
    }
    found.sort();
    Some(found)
}

/// Whether a line with this key runs `name` itself.
fn starts(text: &str, key: &str, name: &str) -> bool {
    text.lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix(key)?
                .trim_start()
                .strip_prefix('=')
        })
        .any(|command| {
            command
                .split_whitespace()
                .map(|word| word.trim_matches(['"', '\'']))
                .map(|word| word.trim_start_matches(['@', '-', ':', '+', '!']))
                .find(|word| !(word.ends_with("/env") || *word == "env" || word.contains('=')))
                .is_some_and(|word| Path::new(word).file_name().is_some_and(|f| f == name))
        })
}

/// Desktop entries and units that run `name` without a launcher.
fn started_by(root: &Path, user_entries: Option<&Path>, name: &str) -> Option<Vec<PathBuf>> {
    let mut entries = BTreeMap::new();
    let system = ENTRIES.map(|dir| root.join(dir));
    for dir in user_entries
        .into_iter()
        .chain(system.iter().map(PathBuf::as_path))
    {
        for path in files(dir, ".desktop")? {
            entries.entry(path.file_name()?.to_owned()).or_insert(path);
        }
    }
    let mut found = Vec::new();
    for path in entries.into_values() {
        if starts(&fs::read_to_string(&path).ok()?, "Exec", name) {
            found.push(path);
        }
    }
    for dir in UNITS {
        for path in files(&root.join(dir), ".service")? {
            if starts(&fs::read_to_string(&path).ok()?, "ExecStart", name) {
                found.push(path);
            }
        }
    }
    Some(found)
}

/// Processes of this name outside a sandbox unit, by what /proc shows to this account.
fn running_outside(proc: &Path, name: &str) -> Option<usize> {
    // The kernel keeps 15 bytes of a command name.
    let comm = &name[..name.len().min(15)];
    let mut count = 0;
    for entry in fs::read_dir(proc).ok()? {
        let path = entry.ok()?.path();
        if fs::read_to_string(path.join("comm")).is_ok_and(|c| c.trim_end() == comm)
            && !fs::read_to_string(path.join("cgroup"))
                .is_ok_and(|g| g.contains("/tungral-sandbox-"))
        {
            count += 1;
        }
    }
    Some(count)
}

/// `check` is the result of the sandbox check, which launches gVisor.
fn inspect(root: &Path, user_entries: Option<&Path>, check: &Value) -> Value {
    let installed = |name: &str| root.join("usr/local/bin").join(name).is_file();
    // tungral-isolated refuses the native backend under another active profile.
    let native = match fs::read_to_string(root.join("etc/tungral/active")) {
        Ok(active) => Some(active.trim() == "balanced"),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(true),
        Err(_) => None,
    };
    let names = ["tungral-isolated"]
        .into_iter()
        .chain(WRAPPERS.map(|(name, _)| name));
    let launchers: Vec<_> = names
        .map(|name| {
            let usable = installed(name) && installed("tungral-isolated");
            json!({"name":name,"installed":installed(name),
                "backend":usable.then_some("gvisor"),
                "can_start":if usable { check["result"].clone() } else { json!("not_installed") },
                "cause":check["cause"],
                "balanced_option":{"backend":"native","permitted":native,"can_start":"not_tested"}})
        })
        .collect();
    let mut applications = Vec::new();
    for (wrapper, names) in WRAPPERS {
        for &name in names {
            let Some(path) = PROGRAMS
                .iter()
                .map(|dir| root.join(dir).join(name))
                .find(|path| path.is_file())
            else {
                continue;
            };
            applications.push(json!({"name":name,"path":path,"wrapper":wrapper,
                "started_without_it_by":started_by(root, user_entries, name),
                "processes_outside_the_sandbox":running_outside(&root.join("proc"), name)}));
        }
    }
    json!({"launchers":launchers,"applications":applications,
        "coverage":"A launcher confines only what is started through it. Direct starts run outside the sandbox."})
}

pub fn report(check: &Value) -> Value {
    let user = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .map(|dir| dir.join("applications"));
    inspect(Path::new("/"), user.as_deref(), check)
}

#[derive(clap::Args)]
pub struct Desktop {
    #[arg(value_parser=["install","remove","status"])]
    action: String,
    #[arg(long)]
    commit: bool,
}

const TERMINAL: &str = "tungral-wrap-agent";

// Keep the previous GUI templates only to identify unchanged files on removal.
fn entries(root: &Path, legacy: bool) -> Vec<(PathBuf, String)> {
    WRAPPERS.iter().filter(|(wrapper,_)| (*wrapper != TERMINAL) == legacy).flat_map(|(wrapper,tools)|tools.iter().map(move |tool|{
        let path=root.join(ENTRIES[0]).join(format!("tungral-{tool}.desktop"));
        let text=format!("[Desktop Entry]\nType=Application\nName={tool} (Tungral offline)\nExec=/usr/local/bin/{wrapper} {tool}\nTryExec=/usr/local/bin/{wrapper}\nTerminal=true\nCategories=Utility;\nStartupNotify=false\n");
        (path,text)
    })).collect()
}

fn inspect_entry(path: &Path, text: &str) -> &'static str {
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => "absent",
        Err(_) => "unknown",
        Ok(m) if !m.is_file() || m.len() != text.len() as u64 => "modified",
        Ok(_) => match fs::read(path) {
            Ok(b) if b == text.as_bytes() => "installed",
            Ok(_) => "modified",
            Err(_) => "unknown",
        },
    }
}

fn inventory(files: &[(PathBuf, String)]) -> Value {
    let mut found = BTreeMap::new();
    for (p, t) in files {
        found.insert(p.display().to_string(), inspect_entry(p, t));
    }
    json!(found)
}

pub fn menu_status() -> Value {
    let list = inventory(&entries(Path::new("/"), false));
    let states: Vec<_> = list
        .as_object()
        .into_iter()
        .flat_map(|map| map.values())
        .collect();
    let state = if states.is_empty() || states.iter().any(|s| *s == "unknown") {
        "unknown"
    } else if states.iter().all(|s| *s == "installed") {
        "installed"
    } else if states.iter().all(|s| *s == "absent") {
        "absent"
    } else {
        "changed"
    };
    json!({"state":state,"files":list})
}

pub fn desktop(options: Desktop) -> anyhow::Result<()> {
    let all = entries(Path::new("/"), false);
    let old = entries(Path::new("/"), true);
    let mut files = all.clone();
    let install = options.action == "install";
    if options.action == "status" {
        anyhow::ensure!(!options.commit, "Status is read only");
        let probe = tungral_sandbox::check(None);
        println!(
            "{}",
            json!({"entries":inventory(&files),"legacy":inventory(&old),"sandbox":report(&probe)})
        );
        return Ok(());
    }
    if !install {
        files.extend(old.clone());
    }
    let before = inventory(&files);
    if !options.commit {
        println!(
            "{}",
            json!({"preview":options.action,"entries":before,"scope":"offline terminal commands only, no file or URL association"})
        );
        return Ok(());
    }
    if !install {
        files.retain(|(p, t)| {
            let keep = inspect_entry(p, t) != "modified";
            if !keep {
                eprintln!("Preserving modified file at {}", p.display());
            }
            keep
        });
    } else {
        anyhow::ensure!(
            Path::new("/usr/local/bin").join(TERMINAL).is_file(),
            "Install {TERMINAL} first"
        );
        anyhow::ensure!(
            !old.iter().any(|(p, t)| inspect_entry(p, t) == "installed"),
            "Remove legacy shortcuts first with tungral wrappers remove --commit"
        );
    }
    let before = inventory(&files);
    tungral_kernel::deployment::managed::exact("wrappers", &files, install, || {
        // During rollback the previous set can contain both installed and absent entries.
        let now = inventory(&files);
        let wanted = if install { "installed" } else { "absent" };
        anyhow::ensure!(
            now == before || files.iter().all(|(p, t)| inspect_entry(p, t) == wanted),
            "Desktop entry readback failed"
        );
        Ok(())
    })?;
    println!("{}", inventory(&all));
    Ok(())
}

#[cfg(test)]
mod menu_tests {
    use super::*;
    #[test]
    fn fixed_commands_and_edited_entries() {
        let temp = tempfile::tempdir().unwrap();
        let files = entries(temp.path(), false);
        assert_eq!(files.len(), 3);
        assert_eq!(entries(temp.path(), true).len(), 4);
        assert!(files.iter().all(|(_, t)| t.contains(TERMINAL)));
        for (p, t) in files {
            assert!(t.contains("Exec=/usr/local/bin/tungral-wrap-"));
            assert!(!t.contains('%') && !t.contains("MimeType="));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, &t).unwrap();
            assert_eq!(inspect_entry(&p, &t), "installed");
            fs::write(&p, format!("{t}Hidden=true\n")).unwrap();
            assert_eq!(inspect_entry(&p, &t), "modified");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn installed_applications_and_their_direct_starts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let check = json!({"result":"failed","cause":"attach_denied"});
        let empty = inspect(root, None, &check);
        assert_eq!(empty["launchers"][0]["installed"], false);
        assert_eq!(empty["launchers"][1]["can_start"], "not_installed");
        assert!(empty["applications"].as_array().unwrap().is_empty());
        for name in ["tungral-isolated", "tungral-wrap-browser"] {
            put(root, &format!("usr/local/bin/{name}"), "");
        }
        put(root, "usr/bin/firefox-esr", "");
        put(root, "usr/bin/ollama", "");
        put(
            root,
            "usr/share/applications/firefox-esr.desktop",
            "[Desktop Entry]\nExec=/usr/lib/firefox-esr/firefox-esr %u\n",
        );
        put(
            root,
            "etc/systemd/system/ollama.service",
            "[Service]\nExecStart=-/usr/bin/env A=1 /usr/bin/ollama serve\n",
        );
        put(root, "proc/7/comm", "firefox-esr\n");
        put(root, "proc/7/cgroup", "0::/user.slice/app.scope\n");
        put(root, "proc/8/comm", "ollama\n");
        put(
            root,
            "proc/8/cgroup",
            "0::/u/tungral-sandbox-1.service/sandbox\n",
        );
        put(root, "etc/tungral/active", "tinfoil-max\n");
        let report = inspect(root, None, &check);
        assert_eq!(report["launchers"][1]["backend"], "gvisor");
        assert_eq!(report["launchers"][1]["can_start"], "failed");
        assert_eq!(
            report["launchers"][1]["balanced_option"]["permitted"],
            false
        );
        assert_eq!(report["launchers"][2]["installed"], false);
        let apps = &report["applications"];
        assert_eq!(
            apps[0]["started_without_it_by"].as_array().unwrap().len(),
            1
        );
        assert_eq!(apps[0]["processes_outside_the_sandbox"], 1);
        assert_eq!(
            apps[1]["started_without_it_by"].as_array().unwrap().len(),
            1
        );
        assert_eq!(apps[1]["processes_outside_the_sandbox"], 0);
        // An entry of the account that uses the wrapper hides the system entry.
        put(
            root,
            "home/firefox-esr.desktop",
            "Exec=/usr/local/bin/tungral-wrap-browser firefox-esr %u\n",
        );
        let report = inspect(root, Some(&root.join("home")), &check);
        let direct = &report["applications"][0]["started_without_it_by"];
        assert!(direct.as_array().unwrap().is_empty(), "{direct}");
        // A directory that cannot be listed leaves the answer open.
        put(root, "usr/local/share/applications", "");
        fs::remove_dir_all(root.join("proc")).unwrap();
        let report = inspect(root, None, &check);
        assert!(report["applications"][0]["started_without_it_by"].is_null());
        assert!(report["applications"][0]["processes_outside_the_sandbox"].is_null());
    }
}
