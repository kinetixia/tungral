// SPDX-License-Identifier: MPL-2.0
//! Load a policy for a limited time. A transient timer puts the previous table back unless the
//! caller confirms.
use super::{NFT, NFT_LIMIT, add, commit, committed, elements, listing, nft, output, table_loaded};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{FlockOperation, flock};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc::{self, RecvTimeoutError},
    time::{Duration, Instant},
};
use tungral_kernel::deployment::{history, managed::FIREWALL};

pub(super) const UNIT: &str = "tungral-firewall-trial";
/// The restore script exists exactly while a trial is open. A reboot ends the trial with it.
const DIR: &str = "/run/tungral-firewall-trial";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

fn script_path() -> PathBuf {
    PathBuf::from(DIR).join("restore.nft")
}

fn lock_file() -> Result<fs::File> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(DIR)
        .with_context(|| format!("Cannot create {DIR}. This needs root"))?;
    Ok(fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(PathBuf::from(DIR).join("lock"))?)
}

fn lock() -> Result<fs::File> {
    let file = lock_file()?;
    flock(&file, FlockOperation::LockExclusive)?;
    Ok(file)
}

/// Held while something else changes the loaded table, so that a restore does not run in
/// between. A change that closes something does not wait for long and goes on without it.
pub(super) fn exclude() -> Option<fs::File> {
    let file = lock_file().ok()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while flock(&file, FlockOperation::NonBlockingLockExclusive).is_err() {
        if Instant::now() >= deadline {
            eprintln!("Warning: a firewall trial holds its lock; going on without it");
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(file)
}

fn unit_active(unit: &str) -> Result<bool> {
    let out = output(
        SYSTEMCTL,
        30,
        &["show", "--property=ActiveState", "--value", unit],
    )?;
    ensure!(out.status.success(), "Cannot read the state of {unit}");
    let state = String::from_utf8_lossy(&out.stdout);
    Ok(matches!(
        state.trim(),
        "active" | "activating" | "deactivating" | "reloading"
    ))
}

/// Whether a restore is still to come.
pub(super) fn pending() -> Result<bool> {
    Ok(script_path().try_exists()?
        && (unit_active(&format!("{UNIT}.timer"))? || unit_active(&format!("{UNIT}.service"))?))
}

fn restore_script(previous: Option<&str>) -> String {
    format!(
        "add table inet tungral\ndelete table inet tungral\n{}",
        previous.unwrap_or_default()
    )
}

/// The loaded table as nft input, or None when there is none.
fn previous() -> Result<Option<String>> {
    if !table_loaded().map_err(anyhow::Error::msg)? {
        return Ok(None);
    }
    let out = output(NFT, NFT_LIMIT, &["-n", "list", "table", "inet", "tungral"])?;
    ensure!(out.status.success(), "Cannot list the loaded table");
    Ok(Some(String::from_utf8(out.stdout)?))
}

fn schedule(minutes: u8) -> Result<()> {
    let status = Command::new("/usr/bin/systemd-run")
        .args(["--quiet", "--collect", "--expand-environment=no"])
        .arg("--service-type=oneshot")
        .arg(format!("--unit={UNIT}"))
        .arg(format!("--on-active={minutes}min"))
        .arg("--timer-property=AccuracySec=1s")
        .args(["--property=Restart=on-failure", "--property=RestartSec=5s"])
        .arg(std::env::current_exe()?)
        .args(["firewall", "--trial-restore"])
        .status()?;
    ensure!(
        status.success() && unit_active(&format!("{UNIT}.timer"))?,
        "systemd did not accept the timer"
    );
    Ok(())
}

fn cancel() -> Result<()> {
    let timer = format!("{UNIT}.timer");
    let out = output(SYSTEMCTL, 30, &["stop", &timer])?;
    ensure!(
        out.status.success() && !unit_active(&timer)?,
        "Cannot stop {timer}"
    );
    fs::remove_file(script_path())?;
    Ok(())
}

/// The restore job is scheduled first. Without it nothing is loaded.
fn load(tunnel: bool, minutes: u8, allow_blocked_sources: bool) -> Result<()> {
    let _lock = lock()?;
    ensure!(
        !pending()?,
        "A trial is already running. Confirm it or end it with: systemctl start {UNIT}.service"
    );
    // A trial that the saved policy ended leaves its timer behind.
    if !script_path().try_exists()? {
        let _ = output(SYSTEMCTL, 30, &["stop", &format!("{UNIT}.timer")]);
    }
    let script = restore_script(previous()?.as_deref());
    arm(&script, minutes, || {
        commit(tunnel, false, allow_blocked_sources)
    })
}

fn arm(script: &str, minutes: u8, apply: impl FnOnce() -> Result<()>) -> Result<()> {
    nft(script, true).context("The loaded table cannot be restored later. Nothing was loaded")?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(script_path())?;
    file.write_all(script.as_bytes())?;
    file.sync_all()?;
    if let Err(e) = schedule(minutes) {
        fs::remove_file(script_path())?;
        return Err(e.context("Cannot schedule the restore, so nothing was loaded"));
    }
    if let Err(e) = apply() {
        // The timer stays armed unless the previous rules are certainly back.
        nft(script, false).and_then(|()| cancel())?;
        return Err(e);
    }
    Ok(())
}

pub(super) fn start(tunnel: bool, minutes: u8, allow_blocked_sources: bool) -> Result<()> {
    let keys = [
        "inet tungral".to_owned(),
        format!("previous rules after {minutes} minutes"),
    ];
    let deadline = Instant::now() + Duration::from_secs(u64::from(minutes) * 60);
    history::recorded(
        "firewall-trial",
        &keys,
        || load(tunnel, minutes, allow_blocked_sources),
        || committed(tunnel),
    )?;
    confirm(tunnel, minutes, deadline, None)
}

/// A code that only a caller who still receives the output can know.
fn code() -> Result<String> {
    let mut bytes = [0; 2];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:04}", u16::from_ne_bytes(bytes) % 10_000))
}

pub(super) fn program(uid: u32, minutes: u8) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(u64::from(minutes) * 60);
    history::recorded(
        "egress-trial",
        &[format!("uid {uid}")],
        || {
            let _lock = lock()?;
            ensure!(
                !pending()? && !script_path().try_exists()?,
                "Another firewall trial is pending"
            );
            super::egress::prepare(uid)?;
            arm(super::egress::REMOVE, minutes, || {
                super::egress::apply(uid, false)
            })
        },
        || super::egress::verified(uid),
    )?;
    confirm(false, minutes, deadline, Some(uid))
}

fn confirm(tunnel: bool, minutes: u8, deadline: Instant, program: Option<u32>) -> Result<()> {
    let code = code()?;
    let mut out = std::io::stdout();
    writeln!(
        out,
        "The new rules are loaded for {minutes} minutes. Type {code} and press Enter to keep them. Otherwise the previous rules return."
    )?;
    out.flush()?;
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) if line.trim() == code => return keep(tunnel, program),
            Ok(_) => writeln!(out, "Not the code. Type {code} to keep the new rules.")?,
            Err(RecvTimeoutError::Timeout) => {
                bail!("Not confirmed in time. {UNIT}.timer puts the previous rules back")
            }
            Err(RecvTimeoutError::Disconnected) => bail!(
                "No confirmation can be read. {UNIT}.timer puts the previous rules back when the trial ends"
            ),
        }
    }
}

fn keep(tunnel: bool, program: Option<u32>) -> Result<()> {
    history::recorded(
        "firewall-trial-keep",
        &["inet tungral".to_owned()],
        || {
            let _lock = lock()?;
            ensure!(
                script_path().try_exists()?,
                "Too late: the trial has ended. The previous rules are back, or the saved policy was loaded"
            );
            if let Some(uid) = program {
                ensure!(
                    fs::read_to_string(script_path())? == super::egress::REMOVE
                        && super::egress::verified(uid) == Some(true),
                    "The egress rule is no longer verified"
                );
            }
            cancel()
        },
        || program.map_or_else(|| committed(tunnel), super::egress::verified),
    )?;
    if program.is_some() {
        println!(
            "Kept for this boot. Use tungral egress rollback --commit to remove the restriction."
        );
    } else {
        println!(
            "Kept. These rules are not saved for the next boot; --commit --persist saves them."
        );
    }
    Ok(())
}

/// The listing without the elements of one of its sets. A `flush set` instead would crash nft
/// 1.1.3 on a set with timed elements that the same file declares.
fn without_elements(listing: &str, set: &str) -> String {
    let cut = || {
        let start = listing.find(&format!("\tset {set} {{\n"))?;
        let block = &listing[start..start + listing[start..].find("\n\t}")?];
        let from = block.find("\n\t\telements = {")?;
        let length = block[from..].find('}')? + 1;
        Some((start + from, start + from + length))
    };
    cut().map_or_else(
        || listing.to_owned(),
        |(from, to)| format!("{}{}", &listing[..from], &listing[to..]),
    )
}

/// What ends a trial: the saved script, without what must not come back as it was. `recorded`
/// holds the members of the offline record, None when it cannot be read, and `live` those of the
/// loaded table.
fn restore_input(script: &str, recorded: Option<&[String]>, live: &[String]) -> String {
    // The listing holds timed portal exceptions, which would start to live again.
    let input = without_elements(script, "portal_ifs");
    if !input.contains("set offline_uids {") {
        return input;
    }
    match recorded {
        Some(members) => without_elements(&input, "offline_uids") + &add("offline_uids", members),
        // Without the record the accounts of both tables stay offline.
        None => input + &add("offline_uids", live),
    }
}

/// Offline accounts need their set. An earlier state without it gives way to the saved policy.
fn needs_saved(script: &str, recorded: Option<&[String]>) -> bool {
    !script.contains("set offline_uids {") && recorded.is_none_or(|members| !members.is_empty())
}

fn saved_policy() -> Result<Option<String>> {
    match fs::read_to_string(FIREWALL) {
        Ok(saved) => Ok(Some(restore_script(Some(&saved)))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Cannot read {FIREWALL}")),
    }
}

fn put_back() -> Result<()> {
    let _lock = lock()?;
    let script = match fs::read_to_string(script_path()) {
        Ok(script) => script,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if script == super::egress::REMOVE {
        super::egress::remove()?;
        fs::remove_file(script_path())?;
        let _ = output(SYSTEMCTL, 30, &["stop", &format!("{UNIT}.timer")]);
        return Ok(());
    }
    let recorded = match crate::offline::recorded() {
        Ok(accounts) => Some(crate::offline::members(&accounts)),
        Err(e) => {
            eprintln!("Warning: the offline accounts cannot be read: {e:#}");
            None
        }
    };
    let saved = if needs_saved(&script, recorded.as_deref()) {
        saved_policy()?
    } else {
        None
    };
    let input = match saved {
        Some(saved) => saved,
        None => {
            let live = listing(&["list", "set", "inet", "tungral", "offline_uids"])
                .and_then(|listed| elements("offline_uids", &listed));
            if recorded.is_none() && live.is_err() && Path::new(FIREWALL).exists() {
                bail!("The offline accounts cannot be read. The rules of the trial stay");
            }
            restore_input(&script, recorded.as_deref(), &live.unwrap_or_default())
        }
    };
    nft(&input, false)?;
    match fs::remove_file(script_path()) {
        // The saved policy was loaded while this ran and has to stay on top.
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(saved) = saved_policy()? {
                nft(&saved, false)?;
            }
        }
        other => other?,
    }
    // Ended by hand, the timer would still be there and block the next trial.
    if let Err(e) = output(SYSTEMCTL, 30, &["stop", &format!("{UNIT}.timer")]) {
        eprintln!("Warning: the timer of the trial is still there: {e:#}");
    }
    Ok(())
}

/// What the timer runs. It restores also when the log cannot be written.
pub(super) fn restore() -> Result<()> {
    if !script_path().try_exists()? {
        return Ok(());
    }
    history::recorded_closing(
        "firewall-trial-restore",
        &["inet tungral".to_owned()],
        put_back,
        || script_path().try_exists().ok().map(|open| !open),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_restore_replaces_or_removes_the_table_in_one_transaction() {
        let none = restore_script(None);
        assert_eq!(none, "add table inet tungral\ndelete table inet tungral\n");
        let earlier = restore_script(Some("table inet tungral {\n}\n"));
        assert!(earlier.starts_with(&none) && earlier.ends_with("table inet tungral {\n}\n"));
    }

    #[test]
    fn a_restore_brings_back_no_portal_exception_and_exactly_the_recorded_accounts() {
        let script = restore_script(Some(
            "table inet tungral {\n\tset offline_uids {\n\t\ttype uid\n\t\telements = { 1000,\n\t\t\t     1001 }\n\t}\n\n\tset portal_ifs {\n\t\tflags timeout\n\t\telements = { \"wl0\" timeout 10m expires 9m }\n\t}\n}\n",
        ));
        let members = |uids: &[&str]| uids.iter().map(|u| (*u).to_owned()).collect::<Vec<_>>();
        let live = members(&["1000", "1002"]);
        // 1001 was brought online during the trial.
        let known = restore_input(&script, Some(&members(&["1000"])), &live);
        assert!(!known.contains("elements = {") && !known.contains("flush"));
        assert!(known.contains("set portal_ifs {\n\t\tflags timeout\n\t}"));
        assert!(known.ends_with("add element inet tungral offline_uids { 1000 }\n"));
        let unknown = restore_input(&script, None, &live);
        assert!(unknown.contains("1001 }") && !unknown.contains("wl0"));
        assert!(unknown.ends_with("offline_uids { 1000, 1002 }\n"));
        let none = restore_script(None);
        assert_eq!(restore_input(&none, Some(&[]), &[]), none);
        assert!(needs_saved(&none, Some(&members(&["1000"]))));
        assert!(needs_saved(&none, None));
        assert!(!needs_saved(&none, Some(&[])));
        assert!(!needs_saved(&script, None));
    }
}
