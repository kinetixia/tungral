// SPDX-License-Identifier: MPL-2.0
//! Evidence of the wireless monitor: the reader of each interface writes it, the status judges it.
//! It holds counters, the event name and times, never frame contents.
use crate::{
    cached::Cache,
    wids::{Baseline, Detector},
};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    time::{ClockId, clock_gettime},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    os::{fd::AsFd, unix::fs::PermissionsExt},
    path::Path,
    process::Command,
    sync::Mutex,
    time::Duration,
};
use tungral_kernel::{probe, read};

pub const DIRECTORY: &str = "/run/tungral-wids";
const CONFIGURATION: &str = "/etc/tungral/wids.json";
const LINE_LIMIT: usize = 4096;
/// The reader reports at least this often, whether or not frames arrive.
const HEARTBEAT_MS: u64 = 5_000;
/// A reader that missed three heartbeats hangs.
const HUNG_MS: u64 = 15_000;
const RECENT_MS: u64 = 30_000;
/// Above the jitter between two clock reads, below the length of a suspend and resume.
const SLEPT_MS: u64 = 250;
/// One heartbeat and the sampling around it, for the first report after a resume.
const RESUME_MS: u64 = 8_000;

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub interface: String,
    pub boot_id: String,
    /// Times are milliseconds since boot, suspend included.
    pub started_ms: u64,
    pub written_ms: u64,
    /// Time asleep and successful suspends of this boot when the record was written.
    #[serde(default)]
    pub suspended_ms: u64,
    #[serde(default)]
    pub suspends: Option<u64>,
    pub frame_ms: Option<u64>,
    pub alert_ms: Option<u64>,
    pub frames: u64,
    pub alerts: u64,
    pub last: Option<String>,
    pub invalid_lines: u64,
    /// Why there is no threshold, so deauthentication rates are not judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_error: Option<String>,
}

fn clock_ms(clock: ClockId) -> u64 {
    let time = clock_gettime(clock);
    time.tv_sec.unsigned_abs() * 1000 + time.tv_nsec.unsigned_abs() / 1_000_000
}

fn now_ms() -> u64 {
    clock_ms(ClockId::Boottime)
}

/// How long this boot slept, and how often. Suspend to idle may leave both clocks running, so
/// only the count shows every suspend.
fn sleeps() -> (u64, Option<u64>) {
    let awake = clock_ms(ClockId::Monotonic);
    let slept = now_ms().saturating_sub(awake);
    let count = read("/sys/power/suspend_stats/success").and_then(|text| text.trim().parse().ok());
    (slept, count)
}

/// The clocks at the time of a status.
#[derive(Clone, Copy)]
struct Now {
    ms: u64,
    suspended_ms: u64,
    suspends: Option<u64>,
    /// Since this process first saw that many suspends.
    seen_for_ms: u64,
}

fn now() -> Now {
    static SEEN: Mutex<Option<(Option<u64>, u64)>> = Mutex::new(None);
    let (suspended_ms, suspends) = sleeps();
    let ms = now_ms();
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let since = match *seen {
        Some((count, since)) if count == suspends => since,
        _ => ms,
    };
    *seen = Some((suspends, since));
    Now {
        ms,
        suspended_ms,
        suspends,
        seen_for_ms: ms.saturating_sub(since),
    }
}

pub fn interface_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() <= 15
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn publish(directory: &Path, evidence: &Evidence) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    writeln!(file, "{}", serde_json::to_string(evidence)?)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    file.persist(directory.join("status.json"))?;
    Ok(())
}

/// The other observations do not depend on the profile, so an invalid one is named in the evidence
/// and no other profile's threshold takes its place.
fn judged(threshold: Result<usize>, error: &mut Option<String>) -> Option<usize> {
    match threshold {
        Ok(limit) => {
            *error = None;
            Some(limit)
        }
        Err(e) => {
            let reason = format!("{e:#}");
            if error.as_ref() != Some(&reason) {
                eprintln!("Profile invalid, deauthentication rates are not judged: {reason}");
            }
            *error = Some(reason);
            None
        }
    }
}

/// Read TShark lines until the stream ends. Alerts and counts are published by time, also when
/// no further line arrives: the first alert at once, later ones at most every 250 ms.
pub fn run(
    input: impl AsFd,
    interface: &str,
    base: &Baseline,
    threshold: impl Fn() -> Result<usize>,
) -> Result<()> {
    ensure!(interface_name(interface), "Invalid interface name");
    let directory = Path::new(DIRECTORY).join(interface);
    let mut detector = Detector::default();
    let mut profile_error = None;
    let mut limit = judged(threshold(), &mut profile_error);
    let mut evidence = Evidence {
        interface: interface.to_owned(),
        boot_id: read("/proc/sys/kernel/random/boot_id").context("Cannot read the boot ID")?,
        started_ms: now_ms(),
        written_ms: now_ms(),
        suspended_ms: sleeps().0,
        suspends: sleeps().1,
        frame_ms: None,
        alert_ms: None,
        frames: 0,
        alerts: 0,
        last: None,
        invalid_lines: 0,
        profile_error: profile_error.clone(),
    };
    publish(&directory, &evidence)?;
    let (mut pending, mut skipping) = (Vec::new(), false);
    let mut chunk = [0; 8192];
    loop {
        let interval = if detector.alerts != evidence.alerts {
            if evidence.alerts == 0 { 0 } else { 250 }
        } else if detector.frames != evidence.frames
            || detector.invalid_lines != evidence.invalid_lines
        {
            2_000
        } else {
            HEARTBEAT_MS
        };
        let wait = (evidence.written_ms + interval).saturating_sub(now_ms());
        let timeout = Timespec::try_from(Duration::from_millis(wait))?;
        let ready = match poll(&mut [PollFd::new(&input, PollFlags::IN)], Some(&timeout)) {
            Ok(ready) => ready > 0,
            Err(Errno::INTR) => false,
            Err(e) => return Err(e.into()),
        };
        let mut ended = false;
        if ready {
            let count = rustix::io::read(&input, &mut chunk)?;
            ended = count == 0;
            pending.extend_from_slice(&chunk[..count]);
            let mut rest = pending.as_slice();
            while let Some(end) = rest.iter().position(|&c| c == b'\n') {
                let line = &rest[..end];
                rest = &rest[end + 1..];
                if std::mem::take(&mut skipping) {
                    continue;
                }
                if line.len() > LINE_LIMIT {
                    detector.invalid_lines = detector.invalid_lines.saturating_add(1);
                    continue;
                }
                let (frames, alerts) = (detector.frames, detector.alerts);
                let now = now_ms();
                detector.observe(
                    base,
                    &String::from_utf8_lossy(line),
                    Duration::from_millis(now),
                    limit,
                );
                if detector.frames != frames {
                    evidence.frame_ms = Some(now);
                }
                if detector.alerts != alerts {
                    evidence.alert_ms = Some(now);
                }
            }
            let used = pending.len() - rest.len();
            pending.drain(..used);
            // An over-long line is dropped up to its end, so that no frame can stop the monitor.
            if pending.len() > LINE_LIMIT {
                if !std::mem::replace(&mut skipping, true) {
                    detector.invalid_lines = detector.invalid_lines.saturating_add(1);
                }
                pending.clear();
            }
        }
        let due = if detector.alerts != evidence.alerts && evidence.alerts == 0 {
            true
        } else {
            now_ms() >= evidence.written_ms + interval
        };
        if due || ended {
            evidence.written_ms = now_ms();
            (evidence.suspended_ms, evidence.suspends) = sleeps();
            evidence.frames = detector.frames;
            evidence.alerts = detector.alerts;
            evidence.last = detector.last.map(str::to_owned);
            evidence.invalid_lines = detector.invalid_lines;
            limit = judged(threshold(), &mut profile_error);
            evidence.profile_error.clone_from(&profile_error);
            publish(&directory, &evidence)?;
        }
        if ended {
            bail!("End of the WIDS stream");
        }
    }
}

/// `-` and `\xHH` as systemd writes them into unit names.
fn unescape(instance: &str) -> String {
    let mut out = Vec::new();
    let mut rest = instance.as_bytes();
    while let [first, tail @ ..] = rest {
        rest = tail;
        match (first, tail) {
            (b'-', _) => out.push(b'/'),
            (b'\\', [b'x', high, low, after @ ..]) => {
                let digit = |c: u8| char::from(c).to_digit(16);
                if let (Some(high), Some(low)) = (digit(*high), digit(*low)) {
                    out.push((high * 16 + low) as u8);
                    rest = after;
                } else {
                    out.push(b'\\');
                }
            }
            _ => out.push(*first),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Active and sub state of each instance in the output of `systemctl list-units --plain`.
fn parse_units(text: &str) -> BTreeMap<String, (String, String)> {
    text.lines()
        .filter_map(|line| {
            let mut words = line
                .split_whitespace()
                .skip_while(|word| !word.starts_with("tungral-wids@"));
            let name = words
                .next()?
                .strip_prefix("tungral-wids@")?
                .strip_suffix(".service")?;
            let _load = words.next()?;
            let state = (words.next()?.to_owned(), words.next()?.to_owned());
            Some((unescape(name), state))
        })
        .collect()
}

type Units = Option<BTreeMap<String, (String, String)>>;

/// A unit on its way to another state is asked about again with the next sample.
fn settled(units: &Units) -> bool {
    units.iter().flatten().all(|(_, (active, sub))| {
        matches!(active.as_str(), "active" | "failed" | "inactive") && sub != "auto-restart"
    })
}

fn units() -> Units {
    let out = probe::output(
        Command::new("/usr/bin/systemctl")
            .args(["list-units", "--all", "--plain", "--no-legend", "--full"])
            .arg("tungral-wids@*.service")
            .env("LC_ALL", "C"),
    )
    .ok()?;
    out.status
        .success()
        .then(|| parse_units(&String::from_utf8_lossy(&out.stdout)))
}

/// What one instance's runtime directory holds.
enum Found {
    /// No evidence file, with the age of the directory if there is one.
    Nothing(Option<u64>),
    Unreadable(&'static str),
    Record(Evidence),
}

fn find(directory: &Path) -> Found {
    let path = directory.join("status.json");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Found::Nothing(
            fs::metadata(directory)
                .and_then(|meta| meta.modified())
                .ok()
                .map(|time| time.elapsed().unwrap_or_default().as_millis() as u64),
        ),
        Err(_) => Found::Unreadable("the evidence cannot be read"),
        Ok(meta) if !meta.is_file() || meta.len() > LINE_LIMIT as u64 => {
            Found::Unreadable("the evidence is not a small regular file")
        }
        Ok(_) => match fs::read_to_string(&path) {
            Err(_) => Found::Unreadable("the evidence cannot be read"),
            Ok(text) => match serde_json::from_str(&text) {
                Ok(record) => Found::Record(record),
                Err(_) => Found::Unreadable("the evidence cannot be parsed"),
            },
        },
    }
}

fn judge(
    interface: &str,
    unit: Option<&(String, String)>,
    found: &Found,
    boot_id: Option<&str>,
    now: Now,
) -> (&'static str, Option<&'static str>) {
    match unit.map(|(active, sub)| (active.as_str(), sub.as_str())) {
        Some(("failed", _)) => return ("failed", Some("the unit failed")),
        Some(("activating", sub)) if sub.starts_with("auto-restart") => {
            return ("failed", Some("the unit fails and is restarted"));
        }
        Some(("activating", _)) => return ("starting", None),
        Some(("inactive" | "deactivating", _)) => return ("inactive", None),
        _ => {}
    }
    let record = match found {
        Found::Nothing(Some(age)) if *age < RECENT_MS => return ("starting", None),
        Found::Nothing(_) => return ("failed", Some("the reader wrote no evidence")),
        Found::Unreadable(reason) => return ("failed", Some(reason)),
        Found::Record(record) => record,
    };
    let Some(boot_id) = boot_id else {
        return ("unknown", Some("the boot ID cannot be read"));
    };
    if record.interface != interface {
        return ("failed", Some("the evidence names another interface"));
    }
    if record.boot_id != boot_id || record.written_ms > now.ms {
        return ("failed", Some("the evidence is from another boot"));
    }
    let stopped = ("failed", Some("the reader stopped reporting"));
    let slept = now.suspended_ms.saturating_sub(record.suspended_ms);
    let age = now.ms - record.written_ms;
    if record.suspends != now.suspends {
        // From before the last suspend. A clock that stood still tells how long the reader has
        // been awake since, otherwise it gets one heartbeat from when the resume was seen.
        let overdue = if slept > SLEPT_MS {
            age.saturating_sub(slept) > HUNG_MS
        } else {
            now.seen_for_ms > RESUME_MS
        };
        return if overdue { stopped } else { ("starting", None) };
    }
    if age > HUNG_MS {
        return stopped;
    }
    let now = now.ms;
    match record.frame_ms {
        Some(frame) if now.saturating_sub(frame) <= RECENT_MS => ("monitoring", None),
        None if now.saturating_sub(record.started_ms) < RECENT_MS => ("starting", None),
        _ => ("no_recent_frames", None),
    }
}

/// The state of all instances is that of the worst one.
fn worst(states: impl Iterator<Item = &'static str>) -> Option<&'static str> {
    const ORDER: [&str; 6] = [
        "failed",
        "unknown",
        "inactive",
        "starting",
        "no_recent_frames",
        "monitoring",
    ];
    states.min_by_key(|state| ORDER.iter().position(|known| known == state))
}

/// Set `wids_status` and `wids`, one entry per interface that has a unit or a runtime directory.
pub fn add(report: &mut Value) {
    let configured = match fs::metadata(CONFIGURATION) {
        Ok(meta) => Some(meta.is_file()),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    let mut directories = Vec::new();
    let mut listed = true;
    match fs::read_dir(DIRECTORY) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) if entry.path().is_dir() => {
                        directories.push(entry.file_name().to_string_lossy().into_owned());
                    }
                    Ok(_) => {}
                    Err(_) => listed = false,
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => listed = false,
    }
    // Without a configuration and a runtime directory there is nothing to ask systemd about.
    // Every start and end of an instance changes the parent of the runtime directories.
    directories.sort();
    let changed = fs::metadata(DIRECTORY)
        .and_then(|meta| meta.modified())
        .ok();
    let key = format!("{configured:?} {directories:?} {changed:?}");
    static UNITS: Cache<Units> = Cache::new();
    let mut unit_asked = None;
    let units = if configured != Some(false) || !directories.is_empty() {
        let (units, asked) = UNITS.get(&key, now_ms(), settled, units);
        unit_asked = Some(asked / 1000);
        units
    } else {
        Some(BTreeMap::new())
    };
    let mut names = directories;
    names.extend(units.iter().flat_map(|units| units.keys().cloned()));
    names.retain(|name| interface_name(name));
    names.sort();
    names.dedup();
    let boot_id = read("/proc/sys/kernel/random/boot_id");
    let clocks = now();
    let now = clocks.ms;
    let mut states = Vec::new();
    let instances: Vec<_> = names
        .iter()
        .map(|name| {
            let found = find(&Path::new(DIRECTORY).join(name));
            let unit = units.as_ref().and_then(|units| units.get(name));
            let (state, reason) = judge(name, unit, &found, boot_id.as_deref(), clocks);
            states.push(state);
            let record = match &found {
                Found::Record(record)
                    if record.interface == *name && boot_id.as_ref() == Some(&record.boot_id) =>
                {
                    Some(record)
                }
                _ => None,
            };
            let age = |time: Option<u64>| time.map(|time| now.saturating_sub(time) / 1000);
            json!({
                "interface": name,
                "state": state,
                "reason": reason,
                "unit_sample_boot_seconds": unit_asked,
                "frames": record.map(|r| r.frames),
                "alerts": record.map(|r| r.alerts),
                "last": record.and_then(|r| r.last.as_deref()),
                "invalid_lines": record.map(|r| r.invalid_lines),
                "profile_error": record.and_then(|r| r.profile_error.as_deref()),
                "sample_age_seconds": age(record.map(|r| r.written_ms)),
                "frame_age_seconds": age(record.and_then(|r| r.frame_ms)),
                "alert_age_seconds": age(record.and_then(|r| r.alert_ms)),
            })
        })
        .collect();
    let state = match configured {
        Some(false) => "unconfigured",
        None => "unknown",
        _ if !listed => "unknown",
        _ => worst(states.into_iter()).unwrap_or(if units.is_some() {
            "inactive"
        } else {
            "unknown"
        }),
    };
    report["wids_status"] = json!(state);
    report["wids"] = json!(instances);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Evidence {
        Evidence {
            interface: "mon0".into(),
            boot_id: "a".into(),
            started_ms: 1_000,
            written_ms: 100_000,
            suspended_ms: 0,
            suspends: Some(0),
            frame_ms: Some(99_000),
            alert_ms: None,
            frames: 1,
            alerts: 0,
            last: None,
            invalid_lines: 0,
            profile_error: None,
        }
    }

    fn at(ms: u64) -> Now {
        Now {
            ms,
            suspended_ms: 0,
            suspends: Some(0),
            seen_for_ms: 0,
        }
    }

    #[test]
    fn a_record_from_before_a_suspend_has_one_heartbeat() {
        let state = |now: Now| {
            let found = Found::Record(record());
            judge("mon0", None, &found, Some("a"), now).0
        };
        let resumed = |ms, suspended_ms, seen_for_ms| Now {
            ms,
            suspended_ms,
            suspends: Some(1),
            seen_for_ms,
        };
        // Clocks that stood still, and suspend to idle that left them running.
        assert_eq!(state(resumed(3_701_000, 3_600_000, 0)), "starting");
        assert_eq!(state(resumed(3_716_000, 3_600_000, 0)), "failed");
        assert_eq!(state(resumed(3_700_000, 0, 0)), "starting");
        assert_eq!(state(resumed(3_700_000, 0, RESUME_MS + 1)), "failed");
    }

    #[test]
    fn only_current_evidence_of_this_instance_reads_as_monitoring() {
        let state = |change: fn(&mut Evidence), unit: Option<(&str, &str)>, now| {
            let mut evidence = record();
            change(&mut evidence);
            let unit = unit.map(|(a, s)| (a.to_owned(), s.to_owned()));
            judge(
                "mon0",
                unit.as_ref(),
                &Found::Record(evidence),
                Some("a"),
                at(now),
            )
            .0
        };
        let running = Some(("active", "running"));
        assert_eq!(state(|_| (), running, 101_000), "monitoring");
        assert_eq!(state(|_| (), None, 101_000), "monitoring");
        // A silent channel with a live reader, and a reader that hangs.
        assert_eq!(
            state(|r| r.written_ms = 140_000, running, 141_000),
            "no_recent_frames"
        );
        assert_eq!(state(|_| (), running, 116_000), "failed");
        assert_eq!(
            state(|r| r.boot_id = "b".into(), running, 101_000),
            "failed"
        );
        assert_eq!(
            state(|r| r.interface = "mon1".into(), running, 101_000),
            "failed"
        );
        assert_eq!(state(|_| (), running, 99_999), "failed");
        assert_eq!(
            state(|r| r.frame_ms = None, running, 101_000),
            "no_recent_frames"
        );
        assert_eq!(
            state(
                |r| (r.frame_ms, r.started_ms) = (None, 90_000),
                running,
                101_000
            ),
            "starting"
        );
        for (unit, expected) in [
            (("failed", "failed"), "failed"),
            (("activating", "auto-restart"), "failed"),
            (("activating", "start"), "starting"),
            (("inactive", "dead"), "inactive"),
        ] {
            assert_eq!(state(|_| (), Some(unit), 101_000), expected);
        }
        for (found, expected) in [
            (Found::Nothing(Some(1_000)), "starting"),
            (Found::Nothing(Some(60_000)), "failed"),
            (Found::Nothing(None), "failed"),
            (Found::Unreadable("x"), "failed"),
        ] {
            assert_eq!(
                judge("mon0", None, &found, Some("a"), at(101_000)).0,
                expected
            );
        }
        assert_eq!(
            judge("mon0", None, &Found::Record(record()), None, at(101_000)).0,
            "unknown"
        );
        assert_eq!(
            worst(["monitoring", "failed", "starting"].into_iter()),
            Some("failed")
        );
        assert_eq!(
            worst(["monitoring", "no_recent_frames"].into_iter()),
            Some("no_recent_frames")
        );
    }

    #[test]
    fn an_invalid_profile_gives_no_threshold_and_names_why() {
        let mut error = None;
        assert_eq!(judged(Ok(5), &mut error), Some(5));
        assert_eq!(error, None);
        assert_eq!(
            judged(Err(anyhow::anyhow!("Unknown profile")), &mut error),
            None
        );
        assert_eq!(error.as_deref(), Some("Unknown profile"));
        assert_eq!(judged(Ok(5), &mut error), Some(5));
        assert_eq!(error, None);
    }

    #[test]
    fn instances_are_read_from_systemctl() {
        let units = parse_units(
            "tungral-wids@mon0.service loaded failed failed Passive radio monitor on mon0\n\
             tungral-wids@wlan\\x2dmon.service loaded active running Passive radio monitor\n\
             other.service loaded active running x\n",
        );
        assert_eq!(units.len(), 2);
        assert_eq!(units["mon0"], ("failed".into(), "failed".into()));
        assert_eq!(units["wlan-mon"].0, "active");
        assert!(interface_name("wlan-mon") && !interface_name("..") && !interface_name("a/b"));
    }
}
