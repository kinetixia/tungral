// SPDX-License-Identifier: MPL-2.0
//! Begin and outcome records of administrative operations in audit.jsonl, and the operations
//! that have no outcome, running or interrupted.
use super::{Store, timestamp};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{FlockOperation, OFlags, flock},
    param::clock_ticks_per_second,
    process::geteuid,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ACKNOWLEDGE: &str = "history-acknowledge";

thread_local! {
    /// Logs locked by an enclosing operation of this thread. A second open file description
    /// would wait for that lock forever, so nested records go through a duplicate.
    static HELD: RefCell<Vec<(PathBuf, File)>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn held(path: &Path) -> Option<std::io::Result<File>> {
    HELD.with_borrow(|held| {
        held.iter()
            .find(|(p, _)| p == path)
            .map(|(_, file)| file.try_clone())
    })
}

pub(super) fn id() -> Result<String> {
    Ok(format!(
        "{}-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        std::process::id()
    ))
}

/// The fields that every record of one operation carries.
pub(super) fn event(store: &Store, operation: &str) -> Result<Value> {
    Ok(
        json!({"id":id()?,"boot_id":store.boot,"uid":geteuid().as_raw(),
        "sudo_uid":std::env::var("SUDO_UID").ok().and_then(|v|v.parse::<u32>().ok()),
        "login_uid":crate::read("/proc/self/loginuid"),"operation":operation}),
    )
}

/// One record is one write, so that a full disk cannot interleave parts of two.
pub(super) fn append(log: &mut File, event: &Value) -> Result<()> {
    log.write_all(format!("{event}\n").as_bytes())?;
    Ok(log.sync_all()?)
}

/// The result of reading the state back after a change. None means that it cannot be read.
pub(super) fn readback(found: Option<bool>) -> &'static str {
    match found {
        Some(true) => "confirmed",
        Some(false) => "mismatch",
        None => "unknown",
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Closing {
    #[default]
    No,
    /// An operation that only closes something runs. A record that fails does not stop it.
    Recorded,
    /// The same without any record, so nothing inside may wait for the log.
    Unrecorded,
}

thread_local! {
    static CLOSING: Cell<Closing> = const { Cell::new(Closing::No) };
}

/// Whether a nested change has to go on when it cannot be recorded.
pub(super) fn closing() -> bool {
    CLOSING.get() != Closing::No
}

pub(super) fn unrecorded() -> bool {
    CLOSING.get() == Closing::Unrecorded
}

pub(super) fn warn(error: &anyhow::Error) {
    eprintln!("Warning: this change is not recorded in the audit log: {error:#}");
}

/// The held lock and the mode of one operation, undone on every way out.
struct Running {
    held: bool,
    before: Closing,
}

impl Running {
    fn new(store: &Store, log: Option<&File>, closes: bool) -> Result<Self> {
        let running = Self {
            held: log.is_some(),
            before: CLOSING.get(),
        };
        if let Some(log) = log {
            let entry = (store.state.join("audit.jsonl"), log.try_clone()?);
            HELD.with_borrow_mut(|held| held.push(entry));
        }
        CLOSING.set(match (closes, log) {
            (true, Some(_)) => Closing::Recorded,
            (true, None) => Closing::Unrecorded,
            (false, _) => running.before,
        });
        Ok(running)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.held {
            HELD.with_borrow_mut(|held| held.pop());
        }
        CLOSING.set(self.before);
    }
}

fn begin(store: &Store, operation: &str, keys: &[String], closes: bool) -> Result<(File, Value)> {
    // An operation that only closes something does not wait for one that hangs.
    let mut log = if closes {
        store.open_log_within(Duration::from_secs(10))?
    } else {
        store.open_log()?
    };
    let mut event = event(store, operation)?;
    event["keys"] = json!(keys);
    event["unix_time"] = json!(timestamp()?);
    event["phase"] = json!("begin");
    event["result"] = json!("begin");
    append(&mut log, &event)?;
    Ok((log, event))
}

pub(super) fn record<T>(
    store: &Store,
    operation: &str,
    keys: &[String],
    closes: bool,
    run: impl FnOnce() -> Result<T>,
    verify: impl FnOnce() -> Option<bool>,
) -> Result<T> {
    let mut record = match begin(store, operation, keys, closes) {
        Ok(record) => Some(record),
        Err(e) if closes => {
            warn(&e);
            None
        }
        Err(e) => {
            return Err(e.context(format!(
                "{operation} was not started, because it cannot be recorded"
            )));
        }
    };
    let running = Running::new(store, record.as_ref().map(|(log, _)| log), closes)?;
    let outcome = run();
    drop(running);
    let found = verify();
    let mut written = Ok(());
    if let Some((log, event)) = &mut record {
        let result = match (&outcome, found) {
            (Err(_), _) | (Ok(_), Some(false)) => "failed",
            (Ok(_), None) => "unknown",
            (Ok(_), Some(true)) => "complete",
        };
        event["unix_time"] = json!(timestamp()?);
        event["phase"] = json!("outcome");
        event["result"] = json!(result);
        event["readback"] = json!(readback(found));
        written = append(log, event).context("The outcome is not recorded in the audit log");
    }
    let value = outcome?;
    match written {
        Err(e) if closes => warn(&e),
        other => other?,
    }
    ensure!(
        found != Some(false),
        "{operation} ran, but the state read back does not match"
    );
    if found.is_none() {
        eprintln!("Warning: the result of {operation} could not be read back.");
    }
    Ok(value)
}

/// Run one change of the system between its begin and outcome records. `keys` names what
/// changes and must not hold secrets. `verify` reads the result back. Without a record the
/// change is not started.
pub fn recorded<T>(
    operation: &str,
    keys: &[String],
    run: impl FnOnce() -> Result<T>,
    verify: impl FnOnce() -> Option<bool>,
) -> Result<T> {
    // Without root the services that are asked decide, and the log cannot be written.
    if !geteuid().is_root() {
        return run();
    }
    record(&Store::host()?, operation, keys, false, run, verify)
}

/// As `recorded`, for a change that only closes something. It runs also when the log cannot
/// be written, with a warning.
pub fn recorded_closing<T>(
    operation: &str,
    keys: &[String],
    run: impl FnOnce() -> Result<T>,
    verify: impl FnOnce() -> Option<bool>,
) -> Result<T> {
    if !geteuid().is_root() {
        return run();
    }
    record(&Store::host()?, operation, keys, true, run, verify)
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub id: Option<String>,
    pub operation: String,
    pub unix_time: u64,
    pub boot_id: Option<String>,
    pub uid: Option<u64>,
    pub login_uid: Option<String>,
    pub keys: Vec<String>,
    /// The recorded result. A begin without an outcome is "running" while its process lives,
    /// and "interrupted" otherwise.
    pub result: String,
    pub readback: Option<String>,
    /// An interrupted entry that a later success or an acknowledgement has closed.
    pub settled: bool,
}

impl Entry {
    /// Whether this later entry leaves nothing open of `earlier`.
    fn settles(&self, earlier: &Entry) -> bool {
        // What a key names counts, not the value after "=".
        let named = |key: &String| key.split('=').next().map(str::to_owned);
        let same = self.operation == earlier.operation;
        self.result == "complete"
            && match earlier.operation.as_str() {
                // A later deployment plans only what is still left to do.
                "apply" => same || self.operation == "recovery",
                "recovery" | "bypass" => same,
                "profile-apply" if self.operation == "profile-restore" => true,
                _ => {
                    same && earlier
                        .keys
                        .iter()
                        .all(|key| self.keys.iter().any(|k| named(k) == named(key)))
                }
            }
    }
}

#[derive(Debug, Serialize)]
pub struct History {
    /// Newest first.
    pub entries: Vec<Entry>,
    /// Lines that are not a record, such as one cut off by a power loss.
    pub unreadable_lines: usize,
}

impl History {
    /// The record ID ends in the process ID. A process that cannot be read counts as ended.
    fn mark_running(&mut self, boot: &str, proc: &Path) {
        for entry in &mut self.entries {
            let pid = entry
                .id
                .as_deref()
                .and_then(|id| id.rsplit_once('-'))
                .and_then(|(_, pid)| pid.parse::<u32>().ok());
            // A later process that reuses the ID started after the record was written.
            if entry.result == "interrupted"
                && entry.boot_id.as_deref() == Some(boot)
                && pid
                    .and_then(|pid| started(proc, pid))
                    .is_some_and(|start| start <= entry.unix_time)
            {
                entry.result = "running".into();
                entry.settled = false;
            }
        }
    }

    pub fn unfinished(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(|e| e.result == "interrupted" && !e.settled)
    }
}

/// When a live process started, in seconds since the epoch and never later than it did.
fn started(proc: &Path, pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(proc.join(format!("{pid}/stat"))).ok()?;
    // The command name in parentheses may hold spaces. The state follows it, and the start
    // time in clock ticks since boot is nineteen fields further.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    if matches!(fields.next()?, "Z" | "X") {
        return None;
    }
    let ticks: u64 = fields.nth(18)?.parse().ok()?;
    let boot: u64 = fs::read_to_string(proc.join("stat"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    Some(boot + ticks / clock_ticks_per_second())
}

/// Records written before the operation ID are paired by operation and path.
fn parse(text: &str) -> History {
    let mut entries: Vec<(String, Entry)> = Vec::new();
    let mut settled: Vec<(usize, String)> = Vec::new();
    let mut unreadable_lines = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap_or_default();
        let text = |name: &str| row[name].as_str().map(str::to_owned);
        let Some(operation) = text("operation") else {
            unreadable_lines += 1;
            continue;
        };
        if operation == ACKNOWLEDGE {
            if let Some(target) = text("acknowledged") {
                settled.push((usize::MAX, target));
            }
            continue;
        }
        let path = text("path");
        let id = text("id");
        let pair = id
            .clone()
            .unwrap_or_else(|| format!("{operation}\0{}", path.as_deref().unwrap_or("")));
        let result = text("result").unwrap_or_else(|| "unknown".into());
        let mut keys: Vec<String> = match row["keys"].as_array() {
            Some(keys) => keys
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            None => row["sysctl"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c["key"].as_str().map(str::to_owned))
                .collect(),
        };
        keys.extend(path);
        let open = entries
            .iter()
            .rposition(|(k, e)| *k == pair && (id.is_some() || e.result == "interrupted"));
        let begins = result == "begin";
        let index = match open {
            Some(index) => index,
            None => {
                entries.push((
                    pair,
                    Entry {
                        id,
                        operation,
                        unix_time: row["unix_time"].as_u64().unwrap_or(0),
                        boot_id: text("boot_id"),
                        uid: row["uid"].as_u64(),
                        login_uid: text("login_uid"),
                        keys: Vec::new(),
                        result: "interrupted".into(),
                        readback: None,
                        settled: false,
                    },
                ));
                entries.len() - 1
            }
        };
        let entry = &mut entries[index].1;
        for key in keys {
            if !entry.keys.contains(&key) {
                entry.keys.push(key);
            }
        }
        if !begins {
            entry.result = result;
            entry.readback = text("readback");
        }
    }
    let mut entries: Vec<Entry> = entries.into_iter().map(|(_, e)| e).collect();
    for index in 0..entries.len() {
        let (entry, later) = entries[index..].split_first().expect("index in range");
        let done = later.iter().any(|e| e.settles(entry))
            || settled.iter().any(|(_, id)| entry.id.as_ref() == Some(id));
        entries[index].settled = entries[index].result == "interrupted" && done;
    }
    entries.reverse();
    History {
        entries,
        unreadable_lines,
    }
}

/// None while an operation holds the log, because its outcome is still to come.
fn read(path: &Path) -> Result<Option<History>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(parse(""))),
        Err(e) => return Err(e).with_context(|| format!("Cannot read {}", path.display())),
    };
    ensure!(file.metadata()?.is_file(), "Unsafe audit log");
    match flock(&file, FlockOperation::NonBlockingLockShared) {
        Ok(()) => {}
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(parse(&String::from_utf8_lossy(&bytes))))
}

fn current(store: &Store) -> Result<Option<History>> {
    let mut history = read(&store.state.join("audit.jsonl"))?;
    if let Some(history) = &mut history {
        history.mark_running(&store.boot, Path::new("/proc"));
    }
    Ok(history)
}

fn log_path() -> Result<PathBuf> {
    Ok(Store::host()?.state.join("audit.jsonl"))
}

pub fn history() -> Result<History> {
    match current(&Store::host()?)? {
        Some(history) => Ok(history),
        None => bail!("An administrative operation is running. Try again after it ends"),
    }
}

fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from the day count, in eras of 400 years that begin in March.
    let z = days + 719_468;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year_of_era + z / 146_097 * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

fn check_hint(entry: &Entry) -> String {
    let keys = entry.keys.join(", ");
    match entry.operation.as_str() {
        "apply" | "recovery" | "bypass" => "/etc/tungral/active and `tungral doctor`".into(),
        "session-harden" => "`tungral session-harden --status`".into(),
        "amnesia" => "`tungral amnesia status`".into(),
        "install" | "uninstall" => "the files of the installation".into(),
        name if name.starts_with("profile-") => {
            "`tungral apparmor status`. `profile-set.sh restore` finishes an unfinished run".into()
        }
        name if name.starts_with("firewall") => "`nft list table inet tungral`".into(),
        name if name.starts_with("apparmor") => "`tungral apparmor status`".into(),
        _ if keys.is_empty() => "the system state".into(),
        _ => keys,
    }
}

fn describe(history: Result<Option<History>>) -> Vec<String> {
    let history = match history {
        Ok(Some(history)) => history,
        Ok(None) => {
            return vec![
                "Interrupted operations: state unknown: an administrative operation is running"
                    .into(),
            ];
        }
        Err(e) => return vec![format!("Interrupted operations: state unknown: {e:#}")],
    };
    let mut warnings: Vec<String> = history
        .unfinished()
        .map(|entry| {
            let settle = entry.id.as_ref().map_or_else(
                || "Run the operation again.".into(),
                |id| format!("Then run it again or: tungral history --acknowledge {id}"),
            );
            format!(
                "The operation {} started {} did not record an outcome. Check {}. {settle}",
                entry.operation,
                utc(entry.unix_time),
                check_hint(entry)
            )
        })
        .collect();
    warnings.extend(
        history
            .entries
            .iter()
            .filter(|e| e.result == "running")
            .map(|entry| {
                format!(
                    "The operation {} started {} is still running",
                    entry.operation,
                    utc(entry.unix_time)
                )
            }),
    );
    if history.unreadable_lines > 0 {
        warnings.push(format!(
            "The administrative log has {} unreadable lines",
            history.unreadable_lines
        ));
    }
    warnings
}

pub fn warnings() -> Vec<String> {
    let path = log_path();
    if !geteuid().is_root()
        && path
            .as_ref()
            .is_ok_and(|p| fs::metadata(p).is_err_and(|e| e.kind() != ErrorKind::NotFound))
    {
        return vec!["Administrative operations: reading their state needs root".into()];
    }
    describe(Store::host().and_then(|store| current(&store)))
}

fn settle(store: &Store, target: &str) -> Result<()> {
    let mut log = store.open_log()?;
    let mut bytes = Vec::new();
    File::open(store.state.join("audit.jsonl"))?.read_to_end(&mut bytes)?;
    let mut history = parse(&String::from_utf8_lossy(&bytes));
    history.mark_running(&store.boot, Path::new("/proc"));
    ensure!(
        history
            .unfinished()
            .any(|e| e.id.as_deref() == Some(target)),
        "No unsettled interrupted operation has the ID {target}"
    );
    let mut event = event(store, ACKNOWLEDGE)?;
    event["acknowledged"] = json!(target);
    event["unix_time"] = json!(timestamp()?);
    event["result"] = json!("complete");
    append(&mut log, &event)
}

/// Record that the administrator has checked an interrupted operation.
pub fn acknowledge(target: &str) -> Result<()> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    ensure!(
        fs::exists(log_path()?)?,
        "There is no administrative history"
    );
    settle(&Store::host()?, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &Path) -> Store {
        Store {
            sys: dir.into(),
            active: dir.join("active"),
            state: dir.join("state"),
            boot: "test".into(),
        }
    }

    fn load(store: &Store) -> History {
        read(&store.state.join("audit.jsonl")).unwrap().unwrap()
    }

    #[test]
    fn an_operation_of_a_live_process_is_running() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("stat"), "cpu 1\nbtime 1000\n").unwrap();
        let hz = clock_ticks_per_second();
        let process = |pid: u32, state: &str, start: u64| {
            let fields = format!("{state}{} {} 0", " 0".repeat(18), start * hz);
            fs::create_dir_all(d.path().join(pid.to_string())).unwrap();
            fs::write(
                d.path().join(format!("{pid}/stat")),
                format!("{pid} (a) b) {fields}"),
            )
            .unwrap();
        };
        let result = |id: &str, boot: &str| {
            let mut history = parse(&format!(
                r#"{{"id":"{id}","boot_id":"{boot}","operation":"install","unix_time":1500,"result":"begin"}}"#
            ));
            history.mark_running("now", d.path());
            history.entries[0].result.clone()
        };
        process(7, "S", 500);
        process(8, "S", 501);
        process(9, "Z", 500);
        fs::create_dir_all(d.path().join("10/stat")).unwrap();
        assert_eq!(result("1-7", "now"), "running");
        assert_eq!(result("1-6", "now"), "interrupted", "ended");
        assert_eq!(result("1-8", "now"), "interrupted", "reused process ID");
        assert_eq!(result("1-9", "now"), "interrupted", "not yet reaped");
        assert_eq!(result("1-10", "now"), "interrupted", "unreadable");
        assert_eq!(result("1-7", "earlier"), "interrupted");
        assert_eq!(result("7", "now"), "interrupted", "no process part");
    }

    #[test]
    fn a_running_operation_is_named_and_cannot_be_acknowledged() {
        let d = tempfile::tempdir().unwrap();
        let s = store(d.path());
        let mut begin = event(&s, "install").unwrap();
        begin["unix_time"] = json!(timestamp().unwrap());
        begin["result"] = json!("begin");
        append(&mut s.open_log().unwrap(), &begin).unwrap();
        let warnings = describe(current(&s));
        assert!(warnings[0].ends_with("is still running"), "{warnings:?}");
        assert_eq!(warnings.len(), 1);
        assert!(settle(&s, begin["id"].as_str().unwrap()).is_err());
    }

    #[test]
    fn begin_and_outcome_share_an_id_and_the_read_back() {
        let d = tempfile::tempdir().unwrap();
        let s = store(d.path());
        let keys = ["kind=off".to_owned()];
        record(&s, "radio", &keys, false, || Ok(()), || Some(true)).unwrap();
        assert!(record(&s, "radio", &keys, false, || Ok(()), || Some(false)).is_err());
        record(&s, "radio", &keys, false, || Ok(()), || None).unwrap();
        assert!(record::<()>(&s, "radio", &keys, false, || bail!("no"), || Some(true)).is_err());
        let found: Vec<_> = load(&s)
            .entries
            .into_iter()
            .map(|e| (e.result, e.readback.unwrap()))
            .collect();
        let expected = [
            ("failed", "confirmed"),
            ("unknown", "unknown"),
            ("failed", "mismatch"),
            ("complete", "confirmed"),
        ];
        assert_eq!(found, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
        let log = fs::read_to_string(s.state.join("audit.jsonl")).unwrap();
        assert_eq!(log.lines().count(), 8);
        let first: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        for field in ["id", "boot_id", "uid", "login_uid", "keys"] {
            assert!(first.get(field).is_some(), "{field}");
        }
    }

    #[test]
    fn a_nested_record_does_not_wait_for_its_own_lock() {
        let d = tempfile::tempdir().unwrap();
        let s = store(d.path());
        let outer = || record(&s, "inner", &[], false, || Ok(()), || Some(true));
        record(&s, "outer", &[], false, outer, || Some(true)).unwrap();
        assert_eq!(load(&s).entries.len(), 2);
        assert!(held(&s.state.join("audit.jsonl")).is_none());
    }

    #[test]
    fn a_missing_outcome_is_reported_until_settled() {
        let d = tempfile::tempdir().unwrap();
        let s = store(d.path());
        record(&s, "radio", &[], false, || Ok(()), || Some(true)).unwrap();
        let path = s.state.join("audit.jsonl");
        let mut log = s.open_log().unwrap();
        // A killed process leaves only the begin record, a power loss a cut line.
        log.write_all(
            b"{\"id\":\"9-9\",\"operation\":\"wifi\",\"result\":\"begin\",\"unix_time\":86461}\n{\"id\":\"cut",
        )
        .unwrap();
        assert!(read(&path).unwrap().is_none(), "the lock is held");
        drop(log);
        let warnings = describe(read(&path));
        assert!(
            warnings[0].contains("wifi started 1970-01-02 00:01 UTC"),
            "{warnings:?}"
        );
        assert!(warnings[1].contains("1 unreadable"));
        record(&s, "radio", &[], false, || Ok(()), || Some(true)).unwrap();
        assert_eq!(load(&s).unfinished().count(), 1, "another kind");
        assert!(settle(&s, "8-8").is_err());
        settle(&s, "9-9").unwrap();
        assert_eq!(load(&s).unfinished().count(), 0);
        assert_eq!(
            load(&s).unreadable_lines,
            1,
            "the next record starts a new line"
        );
    }

    #[test]
    fn older_records_are_paired_by_operation_and_path() {
        let line = |result: &str, path: &str| {
            format!(
                "{{\"operation\":\"module-harden\",\"path\":\"{path}\",\"result\":\"{result}\"}}\n"
            )
        };
        let open = parse(&(line("begin", "/a") + &line("begin", "/b") + &line("complete", "/a")));
        assert_eq!(open.unfinished().count(), 1);
        assert_eq!(open.unfinished().next().unwrap().keys, ["/b"]);
        let both = line("begin", "/b") + &line("begin", "/a") + &line("complete", "/a");
        assert_eq!(parse(&both).unfinished().count(), 1, "another file");
        let again = line("begin", "/b") + &line("begin", "/b") + &line("complete", "/b");
        assert_eq!(parse(&again).unfinished().count(), 0);
        assert_eq!(utc(1_767_225_599), "2025-12-31 23:59 UTC");
        assert_eq!(utc(1_709_164_800), "2024-02-29 00:00 UTC");
    }

    #[test]
    fn only_a_closing_operation_runs_without_its_record() {
        let d = tempfile::tempdir().unwrap();
        // A file in place of the directory cannot be written, also not by root.
        fs::write(d.path().join("state"), "").unwrap();
        let s = store(d.path());
        let ran = std::cell::Cell::new(0);
        let run = || {
            ran.set(ran.get() + 1);
            Ok(())
        };
        assert!(record(&s, "radio", &[], false, run, || Some(true)).is_err());
        assert_eq!(ran.get(), 0);
        record(&s, "radio", &[], true, run, || Some(true)).unwrap();
        assert_eq!(ran.get(), 1);
        // The read-back still counts.
        assert!(record(&s, "radio", &[], true, run, || Some(false)).is_err());
        assert!(!closing() && !unrecorded());
    }

    /// One interrupted operation, then a later success, as (operation, keys) pairs.
    fn open_after(first: (&str, &[&str]), then: (&str, &[&str])) -> usize {
        let line = |id: u8, (operation, keys): (&str, &[&str]), result: &str| {
            format!(
                "{}\n",
                json!({"id":id.to_string(),"operation":operation,"keys":keys,"result":result})
            )
        };
        let text = line(1, first, "begin") + &line(2, then, "complete");
        parse(&text).unfinished().count()
    }

    #[test]
    fn a_success_elsewhere_does_not_settle_an_interrupted_operation() {
        for (operation, one, other) in [
            ("firewall-offline", "account alice", "account bob"),
            ("wifi", "connection 1111", "connection 2222"),
            ("radio", "wlan=off", "wwan=off"),
            ("backtrack", "kernel.kptr_restrict", "kernel.sysrq"),
        ] {
            let first: (&str, &[&str]) = (operation, &[one]);
            assert_eq!(open_after(first, (operation, &[other])), 1, "{operation}");
            assert_eq!(
                open_after(first, (operation, &[one, other])),
                0,
                "{operation}"
            );
        }
        // The key names the radio, so the other state of the same radio settles it.
        assert_eq!(
            open_after(("radio", &["wlan=off"]), ("radio", &["wlan=on"])),
            0
        );
        let both: (&str, &[&str]) = ("firewall-commit", &["inet tungral", "/etc/x"]);
        assert_eq!(open_after(both, ("firewall-commit", &["inet tungral"])), 1);
    }

    #[test]
    fn a_later_profile_operation_settles_one_with_other_keys() {
        for operation in ["apply", "recovery", "bypass"] {
            let first: (&str, &[&str]) = (operation, &["a", "b"]);
            assert_eq!(open_after(first, (operation, &[])), 0, "{operation}");
        }
        assert_eq!(open_after(("apply", &["a"]), ("recovery", &[])), 0);
        assert_eq!(open_after(("recovery", &["a"]), ("apply", &["a"])), 1);
        assert_eq!(open_after(("apply", &["a"]), ("bypass", &[])), 1);
        assert_eq!(
            open_after(("profile-apply", &["a"]), ("profile-restore", &[])),
            0
        );
    }

    #[test]
    fn a_full_disk_stops_the_operation_before_its_change() {
        let d = tempfile::tempdir().unwrap();
        let s = store(d.path());
        fs::create_dir(&s.state).unwrap();
        let mut full = OpenOptions::new().append(true).open("/dev/full").unwrap();
        assert!(append(&mut full, &json!({})).is_err());
        std::os::unix::fs::symlink("/dev/full", s.state.join("audit.jsonl")).unwrap();
        let ran = std::cell::Cell::new(false);
        let run = || {
            ran.set(true);
            Ok(())
        };
        assert!(record(&s, "radio", &[], false, run, || Some(true)).is_err());
        assert!(!ran.get());
    }
}
