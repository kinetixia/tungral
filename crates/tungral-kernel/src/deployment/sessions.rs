// SPDX-License-Identifier: MPL-2.0
//! Read-only check of what the session policy covers. Running processes decide, not unit files.
//! The policy is meant for every process below `user@UID.service`. Session scopes, display
//! managers and system services are counted but do not change the state.
use super::managed::{self, PUBLISHED_SESSION};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

/// Processes named per group. The counts cover all of them.
const LISTED: usize = 8;
/// Accounts and sessions in one report.
const GROUPS: usize = 64;

struct Sources {
    proc: PathBuf,
    linger: PathBuf,
    passwd: PathBuf,
    /// The policy files with the text that commit writes. The first one dates the policy.
    files: Vec<(PathBuf, &'static str)>,
    coredump: Vec<PathBuf>,
    ticks: u64,
    /// Unprivileged callers cannot see other accounts' processes when /proc hides them.
    root: bool,
}

impl Sources {
    fn host() -> Self {
        Self {
            proc: "/proc".into(),
            linger: "/var/lib/systemd/linger".into(),
            passwd: "/etc/passwd".into(),
            files: managed::session_files()
                .map(|(path, text)| (path.into(), text))
                .into(),
            coredump: ["/usr/lib", "/usr/local/lib", "/run", "/etc"]
                .map(|dir| format!("{dir}/systemd/coredump.conf").into())
                .into(),
            ticks: rustix::param::clock_ticks_per_second(),
            root: rustix::process::geteuid().is_root(),
        }
    }
}

/// None when a process ended while it was read, which is not an error.
fn gone<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if e.kind() == ErrorKind::NotFound
                || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[derive(Debug, PartialEq)]
enum Scope {
    Manager(u32),
    Session(u32, String),
    Other,
}

fn scope(cgroup: &str) -> Scope {
    let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::")) else {
        return Scope::Other;
    };
    let mut parts = path.split('/').skip(1);
    if parts.next() != Some("user.slice") {
        return Scope::Other;
    }
    let uid = parts.next().and_then(|slice| {
        slice
            .strip_prefix("user-")?
            .strip_suffix(".slice")?
            .parse()
            .ok()
    });
    let (Some(uid), Some(unit)) = (uid, parts.next()) else {
        return Scope::Other;
    };
    if unit == format!("user@{uid}.service") {
        Scope::Manager(uid)
    } else if let Some(id) = unit
        .strip_prefix("session-")
        .and_then(|rest| rest.strip_suffix(".scope"))
    {
        Scope::Session(uid, id.to_owned())
    } else {
        Scope::Other
    }
}

struct Process {
    pid: u32,
    parent: u32,
    name: String,
    no_new_privs: bool,
    soft: String,
    hard: String,
    start_ticks: u64,
    cgroup: String,
}

impl Process {
    fn limited(&self) -> bool {
        self.soft == "0" && self.hard == "0"
    }
    fn covered(&self) -> bool {
        self.no_new_privs && self.limited()
    }
}

/// None for a process that has ended, also as a zombie, which holds no memory.
fn process(dir: &Path, pid: u32) -> io::Result<Option<Process>> {
    let text = |name: &str| gone(fs::read_to_string(dir.join(name)));
    let (Some(status), Some(limits), Some(cgroup), Some(stat)) = (
        text("status")?,
        text("limits")?,
        text("cgroup")?,
        text("stat")?,
    ) else {
        return Ok(None);
    };
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    if field("State").is_some_and(|state| state.starts_with(['Z', 'X'])) {
        return Ok(None);
    }
    let core = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .map(str::split_ascii_whitespace)
        .and_then(|mut words| Some((words.next()?, words.next()?)));
    // Fields after the program name, which can hold spaces and parentheses. Field 3 comes first.
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_ascii_whitespace().nth(19)?.parse().ok());
    let (Some(name), Some(parent), Some(privs), Some((soft, hard)), Some(start_ticks)) = (
        field("Name"),
        field("PPid").and_then(|v| v.parse().ok()),
        field("NoNewPrivs"),
        core,
        start,
    ) else {
        // An exiting process can show partial files.
        return match gone(fs::symlink_metadata(dir.join("status")))? {
            Some(_) => Err(ErrorKind::InvalidData.into()),
            None => Ok(None),
        };
    };
    Ok(Some(Process {
        pid,
        parent,
        name: name.to_owned(),
        no_new_privs: privs == "1",
        soft: soft.to_owned(),
        hard: hard.to_owned(),
        start_ticks,
        cgroup,
    }))
}

#[derive(Default)]
struct Group {
    processes: usize,
    privileged: usize,
    dumpable: usize,
    listed: Vec<Value>,
}

impl Group {
    fn add(&mut self, p: &Process) {
        self.processes += 1;
        self.privileged += usize::from(!p.no_new_privs);
        self.dumpable += usize::from(!p.limited());
        if !p.covered() && self.listed.len() < LISTED {
            self.listed.push(
                json!({"pid":p.pid,"name":p.name,"no_new_privs":p.no_new_privs,
                "core_soft":p.soft,"core_hard":p.hard}),
            );
        }
    }
    fn json(&self) -> Value {
        json!({"processes":self.processes,"without_no_new_privs":self.privileged,
            "core_limit_nonzero":self.dumpable,"listed":self.listed})
    }
}

#[derive(Default)]
struct Account {
    lingering: bool,
    manager: Option<Process>,
    covered: Group,
    sessions: BTreeMap<String, Group>,
}

fn file_state(path: &Path, written: &str) -> &'static str {
    match fs::read_to_string(path) {
        Ok(text) if text == written => "current",
        Ok(text) if text == PUBLISHED_SESSION => "published",
        Ok(_) => "edited",
        Err(e) if e.kind() == ErrorKind::NotFound => "missing",
        Err(_) => "unreadable",
    }
}

/// Where the kernel sends the memory of a crashed program.
fn handler(pattern: &str) -> &'static str {
    let Some(command) = pattern.strip_prefix('|') else {
        // Nothing can be created below a device node, whatever the limit or the privilege.
        return if pattern.starts_with("/dev/null/") {
            "discarded"
        } else {
            "file"
        };
    };
    match command.split_ascii_whitespace().next() {
        Some("/bin/false" | "/usr/bin/false") => "discarded",
        Some(path) if path.ends_with("/systemd-coredump") => "systemd-coredump",
        _ => "program",
    }
}

/// `Storage=` and `ProcessSizeMax=` of coredump.conf with its drop-ins, later names last.
fn coredump_settings(configs: &[PathBuf]) -> Option<(String, String)> {
    let mut main = None;
    let mut drop_ins = BTreeMap::new();
    for config in configs {
        if config.try_exists().ok()? {
            main = Some(config.clone());
        }
        match fs::read_dir(config.with_extension("conf.d")) {
            Ok(entries) => {
                for entry in entries {
                    let path = entry.ok()?.path();
                    if path.extension().is_some_and(|ext| ext == "conf") {
                        drop_ins.insert(path.file_name()?.to_owned(), path);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    let mut found = ("external".to_owned(), "default".to_owned());
    for path in main.into_iter().chain(drop_ins.into_values()) {
        let text = gone(fs::read_to_string(path)).ok()?.unwrap_or_default();
        for (key, value) in text.lines().filter_map(|line| line.trim().split_once('=')) {
            match key.trim_end() {
                "Storage" => value.trim().clone_into(&mut found.0),
                "ProcessSizeMax" => value.trim().clone_into(&mut found.1),
                _ => {}
            }
        }
    }
    Some(found)
}

/// `passed` is true only when no crash can write memory to a file or hand it to a program.
fn judge(sources: &Sources) -> Value {
    let pattern = fs::read_to_string(sources.proc.join("sys/kernel/core_pattern"))
        .ok()
        .map(|text| text.trim_end_matches('\n').to_owned());
    let kind = pattern.as_deref().map_or("unknown", handler);
    let detail = match kind {
        "discarded" => "No core is written and no handler receives one",
        "file" => {
            "A core limit of zero stops the file. A process with a larger limit writes its memory to disk"
        }
        "systemd-coredump" => {
            "The kernel passes the memory to systemd-coredump whatever the limit is. It stores no core of a process with a zero limit, but writes the command line and environment to the journal, which no coredump.conf setting prevents"
        }
        "program" => "The kernel passes the memory to this program whatever the core limit is",
        _ => "kernel.core_pattern cannot be read",
    };
    let settings = (kind == "systemd-coredump").then(|| {
        coredump_settings(&sources.coredump)
            .map(|(storage, size)| json!({"Storage":storage,"ProcessSizeMax":size}))
    });
    json!({"core_pattern":pattern,"handler":kind,"passed":kind == "discarded","detail":detail,
        "coredump_conf":settings.flatten()})
}

pub fn core_dumps() -> Value {
    judge(&Sources::host())
}

fn accounts(sources: &Sources, issues: &mut Vec<String>) -> (BTreeMap<u32, Account>, Group) {
    let mut accounts = BTreeMap::<u32, Account>::new();
    let mut system = Group::default();
    match fs::read_dir(&sources.linger) {
        Ok(entries) => {
            let passwd = fs::read_to_string(&sources.passwd).unwrap_or_default();
            for entry in entries {
                let uid = entry.ok().and_then(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    passwd.lines().find_map(|line| {
                        let mut fields = line.split(':');
                        (fields.next()? == name).then(|| fields.nth(1)?.parse().ok())?
                    })
                });
                match uid {
                    Some(uid) => accounts.entry(uid).or_default().lingering = true,
                    None => issues.push("A lingering account cannot be resolved".into()),
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => issues.push("The lingering accounts cannot be read".into()),
    }
    if !sources.root && fs::read_to_string(sources.proc.join("1/status")).is_err() {
        issues.push("Processes of other accounts are hidden, run as root".into());
    }
    let mut unreadable = 0;
    let Ok(entries) = fs::read_dir(&sources.proc) else {
        issues.push("The process list cannot be read".into());
        return (accounts, system);
    };
    for entry in entries {
        let Ok(entry) = entry else {
            unreadable += 1;
            continue;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let p = match process(&entry.path(), pid) {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        match scope(&p.cgroup) {
            Scope::Manager(uid) => {
                let account = accounts.entry(uid).or_default();
                if p.name == "systemd" && p.parent == 1 {
                    account.manager = Some(p);
                } else if p.name != "(sd-pam)" || !p.cgroup.trim_end().ends_with("/init.scope") {
                    // The PAM helper of the manager keeps the values from before the unit's.
                    account.covered.add(&p);
                }
            }
            Scope::Session(uid, id) => {
                let account = accounts.entry(uid).or_default();
                account.sessions.entry(id).or_default().add(&p);
            }
            // Kernel threads have no program memory.
            Scope::Other if p.parent != 2 && p.pid != 2 => system.add(&p),
            Scope::Other => {}
        }
    }
    if unreadable > 0 {
        issues.push(format!("{unreadable} processes cannot be read"));
    }
    (accounts, system)
}

fn evaluate(sources: &Sources) -> Value {
    let (mut degraded, mut unknown, mut pending) = (Vec::new(), Vec::new(), Vec::new());
    let files: Vec<_> = sources
        .files
        .iter()
        .map(|(path, text)| (path, file_state(path, text)))
        .collect();
    let installed = files.iter().any(|(_, state)| *state != "missing");
    for (path, state) in &files {
        let path = path.display();
        match *state {
            "missing" if installed => degraded.push(format!("{path} is missing")),
            "edited" => degraded.push(format!("{path} is not the text that commit writes")),
            "published" => degraded.push(format!("{path} is the published drop-in")),
            "unreadable" => unknown.push(format!("{path} cannot be read")),
            _ => {}
        }
    }
    let core = judge(sources);
    if installed && core["handler"] == "unknown" {
        unknown.push("kernel.core_pattern cannot be read".into());
    } else if installed && core["passed"] != true {
        degraded.push("kernel.core_pattern lets a crash keep or pass on memory".into());
    }
    let written = sources.files.first().and_then(|(path, _)| {
        let time = fs::metadata(path).ok()?.modified().ok()?;
        Some(time.duration_since(UNIX_EPOCH).ok()?.as_secs())
    });
    let boot = fs::read_to_string(sources.proc.join("stat"))
        .ok()
        .and_then(|stat| {
            stat.lines()
                .find_map(|line| line.strip_prefix("btime ")?.trim().parse::<u64>().ok())
        });

    let (accounts, system) = accounts(sources, &mut unknown);
    let truncated = accounts.len() > GROUPS || accounts.values().any(|a| a.sessions.len() > GROUPS);
    let mut rows = Vec::new();
    for (uid, account) in &accounts {
        let manager = account.manager.as_ref().map(|manager| {
            let older = written.zip(boot).map(|(written, boot)| {
                boot.saturating_add(manager.start_ticks / sources.ticks.max(1)) <= written
            });
            let state = if manager.covered() {
                "applied"
            } else if !installed {
                "not_applied"
            } else {
                match older {
                    Some(true) => "older_than_policy",
                    Some(false) => "not_applied",
                    None => "unknown",
                }
            };
            // The root manager can raise the limit of its units, as any root process can. Only
            // core_pattern keeps their memory, so their limit does not decide the state.
            let raised = if *uid == 0 {
                0
            } else {
                account.covered.dumpable
            };
            if installed {
                match state {
                    "older_than_policy" => pending.push(format!(
                        "The user manager of UID {uid} started before the policy"
                    )),
                    "not_applied" => degraded.push(format!(
                        "The user manager of UID {uid} started after the policy and runs without it"
                    )),
                    "unknown" => unknown.push(format!(
                        "When the user manager of UID {uid} started cannot be compared"
                    )),
                    // Below a manager that has the policy no process should lack it.
                    _ if account.covered.privileged + raised > 0 => degraded.push(format!(
                        "A process below user@{uid}.service lacks the policy"
                    )),
                    _ => {}
                }
            }
            json!({"pid":manager.pid,"state":state,"started_before_policy":older,
                "no_new_privs":manager.no_new_privs,"core_soft":manager.soft,
                "core_hard":manager.hard})
        });
        if rows.len() < GROUPS {
            let sessions: Vec<_> = account
                .sessions
                .iter()
                .take(GROUPS)
                .map(|(id, group)| {
                    let mut row = group.json();
                    row["id"] = json!(id);
                    row["covered_by_policy"] = json!(false);
                    row
                })
                .collect();
            rows.push(
                json!({"uid":uid,"lingering":account.lingering,"manager":manager,
                "below_manager":account.covered.json(),"sessions":sessions}),
            );
        }
    }
    let (state, reasons) = if !installed && unknown.is_empty() {
        ("off", Vec::new())
    } else if !degraded.is_empty() {
        degraded.append(&mut unknown);
        ("degraded", degraded)
    } else if !unknown.is_empty() {
        ("unknown", unknown)
    } else if !pending.is_empty() {
        ("pending", pending)
    } else {
        ("active", Vec::new())
    };
    let files: Vec<_> = files
        .iter()
        .map(|(path, state)| json!({"path":path,"state":state}))
        .collect();
    json!({"state":state,"reasons":reasons.into_iter().take(GROUPS).collect::<Vec<_>>(),
        "files":files,"core_dumps":core,"accounts":rows,"truncated":truncated,
        "not_covered":system.json()})
}

pub fn status() -> Value {
    evaluate(&Sources::host())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: &str = "0::/user.slice/user-1000.slice/user@1000.service";

    struct Host {
        dir: tempfile::TempDir,
        sources: Sources,
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Boot is at time zero plus 1000 seconds, so a start of 0 ticks is older than any file.
    fn host() -> Host {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        put(&root.join("proc/stat"), "btime 1000\n");
        put(
            &root.join("proc/sys/kernel/core_pattern"),
            "/dev/null/core\n",
        );
        put(
            &root.join("passwd"),
            "alice:x:1000:1000::/home/alice:/bin/sh\n",
        );
        let files = vec![
            (root.join("etc/first.conf"), "first\n"),
            (root.join("etc/second.conf"), "second\n"),
        ];
        for (path, text) in &files {
            put(path, text);
        }
        let sources = Sources {
            proc: root.join("proc"),
            linger: root.join("linger"),
            passwd: root.join("passwd"),
            files,
            coredump: vec![root.join("etc/systemd/coredump.conf")],
            ticks: 100,
            root: true,
        };
        Host { dir, sources }
    }

    impl Host {
        /// `values` are NoNewPrivs and both core limits, `start` is in seconds after boot.
        fn run(
            &self,
            pid: u32,
            parent: u32,
            name: &str,
            cgroup: &str,
            values: (u8, &str),
            start: u64,
        ) {
            let (nnp, core) = values;
            let dir = self.sources.proc.join(pid.to_string());
            put(
                &dir.join("status"),
                &format!(
                    "Name:\t{name}\nState:\tS (sleeping)\nPPid:\t{parent}\nNoNewPrivs:\t{nnp}\n"
                ),
            );
            put(
                &dir.join("limits"),
                &format!(
                    "Max core file size        {core}                    {core}          bytes\n"
                ),
            );
            put(&dir.join("cgroup"), &format!("{cgroup}\n"));
            let zeros = "0 ".repeat(18);
            put(
                &dir.join("stat"),
                &format!("{pid} (a) b) S {zeros}{} 0\n", start * self.sources.ticks),
            );
        }
        fn manager(&self, nnp: u8, core: &str, start: u64) {
            let cgroup = format!("{UNIT}/init.scope");
            self.run(10, 1, "systemd", &cgroup, (nnp, core), start);
            self.run(11, 10, "(sd-pam)", &cgroup, (0, "unlimited"), start);
        }
        fn state(&self) -> (String, Value) {
            let report = evaluate(&self.sources);
            (report["state"].as_str().unwrap().to_owned(), report)
        }
    }

    const LATER: u64 = 4_000_000_000;

    #[test]
    fn cgroups_tell_managers_and_sessions_apart() {
        assert_eq!(
            scope(&format!("{UNIT}/app.slice/x.service\n")),
            Scope::Manager(1000)
        );
        assert_eq!(
            scope("0::/user.slice/user-0.slice/session-c1.scope"),
            Scope::Session(0, "c1".into())
        );
        for other in [
            "0::/system.slice/lightdm.service",
            "0::/user.slice/user-1000.slice/user@1001.service",
            "0::/system.slice/user@1000.service",
            "1:name=systemd:/user.slice",
        ] {
            assert_eq!(scope(other), Scope::Other, "{other}");
        }
    }

    #[test]
    fn a_manager_is_judged_by_its_process_and_its_age() {
        let h = host();
        assert_eq!(h.state().0, "active");
        h.manager(1, "0", LATER);
        h.run(
            12,
            10,
            "bash",
            &format!("{UNIT}/app.slice/a.service"),
            (1, "0"),
            LATER,
        );
        h.run(
            20,
            1,
            "bash",
            "0::/user.slice/user-1000.slice/session-2.scope",
            (0, "unlimited"),
            5,
        );
        h.run(
            30,
            1,
            "sshd",
            "0::/system.slice/ssh.service",
            (0, "unlimited"),
            5,
        );
        let (state, report) = h.state();
        assert_eq!(state, "active", "{report}");
        let account = &report["accounts"][0];
        assert_eq!(account["manager"]["state"], "applied");
        assert_eq!(account["below_manager"]["processes"], 1);
        assert_eq!(account["sessions"][0]["without_no_new_privs"], 1);
        assert_eq!(account["sessions"][0]["covered_by_policy"], false);
        assert_eq!(report["not_covered"]["core_limit_nonzero"], 1);

        h.manager(0, "unlimited", 5);
        let (state, report) = h.state();
        assert_eq!(state, "pending", "{report}");
        assert_eq!(
            report["accounts"][0]["manager"]["state"],
            "older_than_policy"
        );

        h.manager(0, "0", LATER);
        assert_eq!(h.state().0, "degraded");
        h.manager(1, "0", LATER);
        h.run(
            12,
            10,
            "bash",
            &format!("{UNIT}/app.slice/a.service"),
            (0, "0"),
            LATER,
        );
        let (state, report) = h.state();
        assert_eq!(state, "degraded", "{report}");
        assert_eq!(
            report["accounts"][0]["below_manager"]["listed"][0]["pid"],
            12
        );
    }

    #[test]
    fn units_of_the_root_manager_may_raise_their_core_limit() {
        for (uid, state) in [(0, "active"), (1000, "degraded")] {
            let h = host();
            let unit = format!("0::/user.slice/user-{uid}.slice/user@{uid}.service");
            let init = format!("{unit}/init.scope");
            h.run(10, 1, "systemd", &init, (1, "0"), LATER);
            let bus = format!("{unit}/app.slice/dbus.service");
            h.run(12, 10, "dbus-daemon", &bus, (1, "unlimited"), LATER);
            let (found, report) = h.state();
            assert_eq!(found, state, "{report}");
            let below = &report["accounts"][0]["below_manager"];
            assert_eq!(below["core_limit_nonzero"], 1);
            h.run(12, 10, "dbus-daemon", &bus, (0, "0"), LATER);
            assert_eq!(h.state().0, "degraded");
        }
    }

    #[test]
    fn missing_and_edited_files_are_named() {
        let h = host();
        let second = h.sources.files[1].0.clone();
        fs::remove_file(&second).unwrap();
        let (state, report) = h.state();
        assert_eq!(state, "degraded");
        assert!(
            report["reasons"][0]
                .as_str()
                .unwrap()
                .contains("second.conf is missing")
        );
        put(&second, "local\n");
        assert!(
            h.state().1["reasons"][0]
                .as_str()
                .unwrap()
                .contains("second.conf")
        );
        fs::remove_file(&second).unwrap();
        fs::remove_file(&h.sources.files[0].0).unwrap();
        h.manager(0, "unlimited", 5);
        let (state, report) = h.state();
        assert_eq!(state, "off");
        assert_eq!(report["accounts"][0]["manager"]["state"], "not_applied");
    }

    #[test]
    fn unreadable_data_is_never_a_pass() {
        let h = host();
        h.manager(1, "0", LATER);
        // A directory in place of a file cannot be read, unlike a file that is gone.
        let limits = h.sources.proc.join("10/limits");
        fs::remove_file(&limits).unwrap();
        fs::create_dir(&limits).unwrap();
        assert_eq!(h.state().0, "unknown");
        // A process that ended during the check is not an error.
        fs::remove_dir(&limits).unwrap();
        assert_eq!(h.state().0, "active");
        fs::remove_file(h.sources.proc.join("sys/kernel/core_pattern")).unwrap();
        assert_eq!(h.state().0, "unknown");
        let hidden = Sources {
            root: false,
            ..h.sources
        };
        assert!(evaluate(&hidden)["reasons"].to_string().contains("hidden"));
        drop(h.dir);
    }

    #[test]
    fn the_listing_is_bounded_and_lingering_accounts_appear() {
        let h = host();
        put(&h.sources.linger.join("alice"), "");
        let (_, report) = h.state();
        assert_eq!(report["accounts"][0]["lingering"], true);
        assert!(report["accounts"][0]["manager"].is_null());
        h.manager(1, "0", LATER);
        for pid in 100..140 {
            h.run(
                pid,
                10,
                "sh",
                &format!("{UNIT}/app.slice/x.scope"),
                (0, "0"),
                LATER,
            );
        }
        let (_, report) = h.state();
        let below = &report["accounts"][0]["below_manager"];
        assert_eq!(below["without_no_new_privs"], 40);
        assert_eq!(below["listed"].as_array().unwrap().len(), LISTED);
    }

    #[test]
    fn only_a_discarding_core_pattern_passes() {
        for (pattern, kind) in [
            ("/dev/null/core", "discarded"),
            ("|/bin/false", "discarded"),
            ("core", "file"),
            ("/var/crash/core.%p", "file"),
            (
                "|/usr/lib/systemd/systemd-coredump %P %u",
                "systemd-coredump",
            ),
            ("|/usr/share/apport/apport %p", "program"),
        ] {
            assert_eq!(handler(pattern), kind, "{pattern}");
        }
        let h = host();
        let pattern = h.sources.proc.join("sys/kernel/core_pattern");
        put(&pattern, "|/usr/lib/systemd/systemd-coredump %P\n");
        let conf = h.sources.coredump[0].clone();
        put(&conf, "[Coredump]\n#Storage=external\nStorage=journal\n");
        put(
            &conf.with_extension("conf.d").join("a.conf"),
            "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
        );
        let core = judge(&h.sources);
        assert_eq!(core["passed"], false);
        assert_eq!(
            core["coredump_conf"],
            json!({"Storage":"none","ProcessSizeMax":"0"})
        );
    }
}
