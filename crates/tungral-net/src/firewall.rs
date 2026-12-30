// SPDX-License-Identifier: MPL-2.0
//! Load the nftables policy, keep it across reboots on request and open timed portal exceptions.
use crate::apt;

pub mod egress;
mod remote;
mod trial;
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Write},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, ExitStatus, Output, Stdio},
    time::Duration,
};
use tungral_kernel::{
    deployment::{
        history,
        managed::{self, FIREWALL, FIREWALL_MARK},
    },
    probe,
};

const NFT: &str = "/usr/sbin/nft";
const NFT_LIMIT: u32 = 30;
const TIME_ACCOUNTS: [&str; 3] = ["systemd-timesync", "_chrony", "ntpsec"];
/// Sets whose contents the saved policy carries. Portal exceptions are never saved.
const SAVED_SETS: [&str; 4] = [
    "offline_uids",
    "forward_from",
    "time_uids",
    "time_port_uids",
];

pub enum Request<'a> {
    Check {
        tunnel: bool,
    },
    Commit {
        tunnel: bool,
        persist: bool,
        allow_blocked_sources: bool,
        allow_remote: bool,
        /// Minutes after which the previous rules return unless the caller confirms.
        trial: Option<u8>,
    },
    /// What the timer of a trial runs.
    TrialRestore,
    NoPersist,
    Offline {
        account: &'a str,
        offline: bool,
    },
    Portal {
        interface: &'a str,
        minutes: u8,
    },
}

/// A program that `timeout` ends after `seconds`, and kills five seconds later if it stays.
pub(crate) fn limited(program: &str, seconds: u32) -> Command {
    let mut command = Command::new("/usr/bin/timeout");
    command.args(["--kill-after=5", &seconds.to_string(), program]);
    command
}

/// Fails with the reason when the limit ended the program.
pub(crate) fn in_time(status: ExitStatus, program: &str, seconds: u32) -> Result<()> {
    ensure!(
        !matches!(status.code(), Some(124 | 137)) && status.signal() != Some(9),
        "{program} did not answer within {seconds} seconds"
    );
    Ok(())
}

/// The output of a program under a time limit, with untranslated messages. Within a report the
/// limit is that of the report.
pub(crate) fn output(program: &str, seconds: u32, args: &[&str]) -> Result<Output> {
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C");
    probe::bounded(&mut command, Duration::from_secs(seconds.into())).map_err(|e| {
        if e.kind() == ErrorKind::TimedOut {
            anyhow::anyhow!("{program} did not answer in time")
        } else {
            anyhow::Error::new(e).context(format!("Cannot run {program}"))
        }
    })
}

fn policy(tunnel: bool) -> Result<String> {
    let name = if tunnel { "tunnel" } else { "tungral" };
    let path = format!("/usr/local/share/tungral/configs/nftables/{name}.nft");
    fs::read_to_string(&path).with_context(|| format!("Cannot read {path}"))
}

pub(crate) fn nft(script: &str, check: bool) -> Result<()> {
    let mut command = limited(NFT, NFT_LIMIT);
    if check {
        command.arg("--check");
    }
    let mut child = command.args(["-f", "-"]).stdin(Stdio::piped()).spawn()?;
    let written = child
        .stdin
        .take()
        .context("No input pipe")?
        .write_all(script.as_bytes());
    let status = child.wait()?;
    in_time(status, NFT, NFT_LIMIT)?;
    ensure!(status.success(), "nft rejected the rules ({status})");
    Ok(written?)
}

pub(crate) fn listing(args: &[&str]) -> Result<Value> {
    let output = output(NFT, NFT_LIMIT, &[&["-j", "-n"], args].concat())?;
    ensure!(
        output.status.success(),
        "nft {}: {}",
        args.join(" "),
        tungral_kernel::visible::line(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// The elements of one set as nft input.
pub(crate) fn elements(set: &str, listing: &Value) -> Result<Vec<String>> {
    let found = listing["nftables"]
        .as_array()
        .and_then(|items| items.iter().find_map(|item| item.get("set")))
        .with_context(|| format!("No listing of set {set}"))?;
    let Some(items) = found.get("elem") else {
        return Ok(Vec::new());
    };
    items
        .as_array()
        .context("Unexpected set listing")?
        .iter()
        .map(|item| match item {
            Value::Number(uid) => Ok(uid.to_string()),
            Value::Object(object) if set == "offline_uids" => object
                .get("range")
                .and_then(|r| Some(format!("{}-{}", r[0].as_u64()?, r[1].as_u64()?)))
                .with_context(|| format!("Unexpected element in set {set}: {item}")),
            Value::String(name) if valid_interface(name) => Ok(format!("\"{name}\"")),
            _ => bail!("Unexpected element in set {set}: {item}"),
        })
        .collect()
}

pub(crate) fn add(set: &str, members: &[String]) -> String {
    if members.is_empty() {
        return String::new();
    }
    format!(
        "add element inet tungral {set} {{ {} }}\n",
        members.join(", ")
    )
}

/// The members of the time sets: the service accounts that exist here, and root for ntpsec.
fn time_accounts() -> Result<(Vec<String>, Vec<String>)> {
    let mut uids = Vec::new();
    let mut port_uids = Vec::new();
    for account in TIME_ACCOUNTS {
        let output = Command::new("/usr/bin/getent")
            .args(["passwd", account])
            .output()?;
        match output.status.code() {
            Some(0) => {
                let line = String::from_utf8(output.stdout)?;
                let uid: u32 = line
                    .split(':')
                    .nth(2)
                    .and_then(|v| v.parse().ok())
                    .with_context(|| format!("Invalid account entry for {account}"))?;
                uids.push(uid.to_string());
                if account == "ntpsec" {
                    port_uids.push("0".to_owned());
                }
            }
            Some(2) => {}
            _ => bail!("Cannot look up the account {account}"),
        }
    }
    Ok((uids, port_uids))
}

fn with_time(text: &str, (uids, port_uids): &(Vec<String>, Vec<String>)) -> String {
    format!(
        "{text}\nflush set inet tungral time_uids\nflush set inet tungral time_port_uids\n{}{}",
        add("time_uids", uids),
        add("time_port_uids", port_uids)
    )
}

/// Container and virtual machine networking stops under a forward policy of drop.
fn forwarding_notice() -> Option<String> {
    let mut found = Vec::new();
    for (path, name) in [
        ("/proc/sys/net/ipv4/ip_forward", "IPv4 forwarding"),
        ("/proc/sys/net/ipv6/conf/all/forwarding", "IPv6 forwarding"),
    ] {
        match fs::read_to_string(path) {
            Ok(value) if value.trim() == "0" => {}
            Ok(_) => found.push(format!("{name} is on")),
            Err(e) if e.kind() == ErrorKind::NotFound && name.starts_with("IPv6") => {}
            Err(_) => found.push(format!("{name} has an unknown state")),
        }
    }
    match fs::read_dir("/sys/class/net") {
        Ok(entries) => found.extend(
            entries
                .flatten()
                .filter(|e| e.path().join("bridge").is_dir())
                .map(|e| format!("bridge {} exists", e.file_name().to_string_lossy())),
        ),
        Err(_) => found.push("the list of bridges cannot be read".to_owned()),
    }
    (!found.is_empty()).then(|| {
        format!(
            "Notice: {}. The policy drops forwarded traffic, so networking of containers, virtual machines and hotspots stops. To opt in one local interface, run: nft add element inet tungral forward_from '{{ \"NAME\" }}'. Never add the uplink.",
            found.join(", ")
        )
    })
}

/// A table loaded by an earlier version has `offline_uids` without ranges, and nft cannot
/// change the type of a set in place. It is replaced in the same transaction with its members.
fn upgraded(policy: String) -> Result<String> {
    let Ok(listed) = listing(&["list", "set", "inet", "tungral", "offline_uids"]) else {
        return Ok(policy);
    };
    let flags = listed["nftables"]
        .as_array()
        .and_then(|items| items.iter().find_map(|item| item.get("set")))
        .and_then(|set| set["flags"].as_array());
    if flags.is_some_and(|f| f.iter().any(|v| v == "interval")) {
        return Ok(policy);
    }
    Ok(format!(
        "add table inet tungral\nflush table inet tungral\ndelete set inet tungral offline_uids\n{policy}\n{}",
        add("offline_uids", &elements("offline_uids", &listed)?)
    ))
}

fn commit(tunnel: bool, persist: bool, allow_blocked_sources: bool) -> Result<()> {
    let blocked = apt::findings(Path::new("/etc/apt"));
    for finding in &blocked {
        eprintln!("apt source: {finding}");
    }
    ensure!(
        blocked.is_empty() || allow_blocked_sources,
        "Updates would stop. Change these sources to https or pass --allow-blocked-sources"
    );
    let offline = crate::offline::members(&crate::offline::recorded()?);
    let text = upgraded(format!(
        "{}\n{}",
        policy(tunnel)?,
        add("offline_uids", &offline)
    ))?;
    let time = time_accounts()?;
    nft(&with_time(&text, &time), false)?;
    if let Some(notice) = forwarding_notice() {
        eprintln!("{notice}");
    }
    if persist {
        let mut saved = format!("{FIREWALL_MARK}{}", with_time(&text, &time));
        for set in SAVED_SETS.iter().filter(|s| !s.starts_with("time_")) {
            let listed = listing(&["list", "set", "inet", "tungral", set])?;
            saved.push_str(&add(set, &elements(set, &listed)?));
        }
        nft(&saved, true)?;
        managed::firewall(Some(&saved))?;
        println!("Saved to {FIREWALL}. Repeat this command after changing a set.");
    } else if Path::new(FIREWALL).exists() {
        eprintln!("The policy saved for boot is unchanged. Use --persist to replace it.");
    }
    Ok(())
}

/// Whether the loaded table is the committed policy. None when nft cannot tell.
fn committed(tunnel: bool) -> Option<bool> {
    committed_state(table_loaded(), tunnel, output_chain)
}

fn output_chain() -> Option<String> {
    let chain = output(
        NFT,
        NFT_LIMIT,
        &["list", "chain", "inet", "tungral", "output"],
    )
    .ok()
    .filter(|o| o.status.success())?;
    Some(String::from_utf8_lossy(&chain.stdout).into_owned())
}

fn committed_state(
    loaded: Result<bool, &str>,
    tunnel: bool,
    chain: impl FnOnce() -> Option<String>,
) -> Option<bool> {
    if !loaded.ok()? {
        return Some(false);
    }
    Some(is_tunnel(&chain()?) == tunnel)
}

fn portal(interface: &str, minutes: u8) -> Result<()> {
    ensure!(
        valid_interface(interface) && Path::new("/sys/class/net").join(interface).exists(),
        "No such interface: {interface}"
    );
    let tunnel =
        is_tunnel(&output_chain().context("The Tungral firewall is not loaded or cannot be read")?);
    // Delete before adding: an existing element keeps its old timeout.
    let element = format!("element inet tungral portal_ifs {{ \"{interface}\"");
    nft(
        &format!("add {element} }}\ndelete {element} }}\nadd {element} timeout {minutes}m }}\n"),
        false,
    )?;
    println!("DNS, HTTP and HTTPS are open on {interface} for {minutes} minutes.");
    portal_resolver(interface, minutes)?;
    if tunnel {
        println!("This traffic leaves outside the tunnel.");
    }
    Ok(())
}

/// The unit name behind a portal timer of this interface.
fn portal_unit<'a>(timer: &'a str, interface: &str) -> Option<&'a str> {
    let unit = timer.strip_suffix(".timer")?;
    let (_, rest) = unit.strip_prefix("tungral-portal-")?.split_once('-')?;
    (rest == interface).then_some(unit)
}

/// The quoted string that `busctl` prints for a string property or an object path.
fn quoted(args: &[&str]) -> Result<String> {
    let output = Command::new("/usr/bin/busctl").args(args).output()?;
    ensure!(
        output.status.success(),
        "Cannot read the resolver settings: busctl {}",
        args.join(" ")
    );
    let text = String::from_utf8(output.stdout)?;
    let value = text.split('"').nth(1);
    Ok(value.context("Unexpected output of busctl")?.to_owned())
}

/// What to set on the link to get back its DNSOverTLS and DNSSEC. resolved reports the value in
/// effect, so one that equals the global setting is restored as the default.
fn link_modes(interface: &str) -> Result<[String; 2]> {
    const NAME: &str = "org.freedesktop.resolve1";
    const ROOT: &str = "/org/freedesktop/resolve1";
    let index = fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))?;
    let manager = format!("{NAME}.Manager");
    let link = quoted(&["call", NAME, ROOT, &manager, "GetLink", "i", index.trim()])?;
    let mode = |property: &str| -> Result<String> {
        let own = quoted(&[
            "get-property",
            NAME,
            &link,
            &format!("{NAME}.Link"),
            property,
        ])?;
        let global = quoted(&["get-property", NAME, ROOT, &manager, property])?;
        Ok(if own == global { String::new() } else { own })
    };
    Ok([mode("DNSOverTLS")?, mode("DNSSEC")?])
}

/// Let the link's DHCP server answer names in clear text for as long as the exception lasts.
/// The restore job is scheduled first, so it runs even when this command is killed. A reboot
/// drops the settings themselves, which resolved keeps for the running system only.
fn portal_resolver(interface: &str, minutes: u8) -> Result<()> {
    let succeeds = |program: &str, args: &[&str]| -> Result<bool> {
        Ok(Command::new(program).args(args).status()?.success())
    };
    let active = ["is-active", "--quiet", "systemd-resolved.service"];
    if !succeeds("/usr/bin/systemctl", &active)? {
        println!("systemd-resolved is not running, so no resolver setting was changed.");
        return Ok(());
    }
    // An earlier exception is ended first, so that the settings read below are not its own.
    // Every run has its own unit name, because a finished transient unit can linger.
    let timers = Command::new("/usr/bin/systemctl")
        .args([
            "list-units",
            "--plain",
            "--no-legend",
            "tungral-portal-*.timer",
        ])
        .output()?;
    ensure!(timers.status.success(), "Cannot list the portal timers");
    for timer in String::from_utf8(timers.stdout)?.split_whitespace() {
        let Some(unit) = portal_unit(timer, interface) else {
            continue;
        };
        ensure!(
            succeeds("/usr/bin/systemctl", &["start", &format!("{unit}.service")])?
                && succeeds("/usr/bin/systemctl", &["stop", timer])?,
            "Cannot end the earlier portal exception on {interface}"
        );
    }
    let explicit = link_modes(interface)?;
    let unit = format!("tungral-portal-{}-{interface}", std::process::id());
    let output = Command::new("/usr/bin/resolvectl")
        .args(["domain", interface])
        .output()?;
    ensure!(
        output.status.success(),
        "Cannot read the domains of {interface}"
    );
    let listed = String::from_utf8(output.stdout)?;
    let domains = listed.split_once(':').map_or("", |(_, rest)| rest);
    let restore = r#"i=$1; t=$2; s=$3; shift 3; r=/usr/bin/resolvectl; $r dnsovertls "$i" "$t"; $r dnssec "$i" "$s"; $r domain "$i" "${@:-}""#;
    let scheduled = Command::new("/usr/bin/systemd-run")
        .args(["--quiet", "--collect", "--expand-environment=no"])
        .arg("--service-type=oneshot")
        .arg(format!("--unit={unit}"))
        .arg(format!("--on-active={minutes}min"))
        .args(["--timer-property=AccuracySec=1s", "/bin/sh", "-c", restore])
        .args(["sh", interface])
        .args(&explicit)
        .args(domains.split_whitespace())
        .status()?;
    ensure!(
        scheduled.success(),
        "Cannot schedule the end of the resolver exception"
    );
    for args in [
        ["dnsovertls", interface, "no"],
        ["dnssec", interface, "no"],
        ["domain", interface, "~."],
    ] {
        ensure!(
            succeeds("/usr/bin/resolvectl", &args)?,
            "resolvectl {} failed",
            args.join(" ")
        );
    }
    println!("Encrypted DNS and DNSSEC are off on {interface} until the same time.");
    Ok(())
}

pub fn run(request: Request) -> Result<()> {
    match request {
        Request::Check { tunnel } => nft(&upgraded(policy(tunnel)?)?, true),
        Request::Commit {
            tunnel,
            persist,
            allow_blocked_sources,
            allow_remote,
            trial: None,
        } => {
            if !allow_remote && let Some(reason) = remote::caller() {
                bail!(
                    "{reason}. The policy drops the replies of a connection from the network and cuts the caller off. Nothing was loaded. Use a local console, try it with --trial MINUTES, which restores the previous rules unless you confirm, or pass --allow-remote"
                );
            }
            ensure!(
                !trial::pending()?,
                "A trial is running and would replace these rules when it ends. Confirm it, wait, or end it with: systemctl start {}.service",
                trial::UNIT
            );
            let mut keys = vec!["inet tungral".to_owned()];
            keys.extend(persist.then(|| FIREWALL.to_owned()));
            history::recorded(
                "firewall-commit",
                &keys,
                || commit(tunnel, persist, allow_blocked_sources),
                || committed(tunnel),
            )
        }
        Request::Commit {
            tunnel,
            allow_blocked_sources,
            trial: Some(minutes),
            ..
        } => trial::start(tunnel, minutes, allow_blocked_sources),
        Request::TrialRestore => trial::restore(),
        Request::Offline { account, offline } => {
            let keys = [format!("account {}", account.escape_default())];
            let run = || {
                let _lock = trial::exclude();
                crate::offline::switch(account, offline)
            };
            let verify = || crate::offline::holds(account, offline);
            if offline {
                history::recorded_closing("firewall-offline", &keys, run, verify)
            } else {
                history::recorded("firewall-online", &keys, run, verify)
            }
        }
        Request::NoPersist => {
            ensure!(
                crate::offline::recorded()?.is_empty(),
                "Accounts are offline and need the saved policy. Bring them back with --online first"
            );
            managed::firewall(None)?;
            println!("The saved policy is removed. Loaded rules stay until reload or reboot.");
            Ok(())
        }
        Request::Portal { interface, minutes } => {
            ensure!(valid_interface(interface), "No such interface: {interface}");
            let keys = [
                format!("portal_ifs {interface}"),
                format!("resolver settings of {interface}"),
            ];
            history::recorded(
                "firewall-portal",
                &keys,
                || portal(interface, minutes),
                || {
                    let listed = listing(&["list", "set", "inet", "tungral", "portal_ifs"]).ok()?;
                    Some(listed.to_string().contains(&format!("\"{interface}\"")))
                },
            )
        }
    }
}

/// The objects of one table listing by kind and name, without handles and set members.
/// The rules of a chain keep their order.
fn canonical(listing: &Value) -> Option<BTreeMap<String, Vec<Value>>> {
    let mut objects = BTreeMap::<String, Vec<Value>>::new();
    for item in listing["nftables"].as_array()? {
        let (kind, object) = item.as_object()?.iter().next()?;
        if kind == "metainfo" {
            continue;
        }
        let mut object = object.as_object()?.clone();
        object.remove("handle");
        if kind == "set" || kind == "map" {
            object.remove("elem");
        }
        let name = object.get(if kind == "rule" { "chain" } else { "name" });
        let key = format!(
            "{kind} {}",
            name.and_then(Value::as_str).unwrap_or_default()
        );
        objects.entry(key).or_default().push(Value::Object(object));
    }
    Some(objects)
}

/// What the loaded table has beyond a shipped policy and what it lacks.
fn differences(live: &Value, expected: &Value) -> Option<Vec<String>> {
    let (live, expected) = (canonical(live)?, canonical(expected)?);
    let mut found = Vec::new();
    let names: BTreeSet<_> = live.keys().chain(expected.keys()).collect();
    for name in names {
        if live.get(name) != expected.get(name) {
            let count = |side: &BTreeMap<String, Vec<Value>>| side.get(name).map_or(0, Vec::len);
            found.push(format!(
                "{name}: {} loaded, {} in the shipped policy",
                count(&live),
                count(&expected)
            ));
        }
    }
    Some(found)
}

/// The listing that a policy file gives in an empty network namespace of its own.
fn expected(path: &str) -> Option<Value> {
    let script = r#""$0" -f "$1" && exec "$0" -j -n list table inet tungral"#;
    let output = probe::bounded(
        Command::new("/usr/bin/unshare").args(["--net", "/bin/sh", "-c", script, NFT, path]),
        probe::HELPER,
    )
    .ok()
    .filter(|output| output.status.success())?;
    serde_json::from_slice(&output.stdout).ok()
}

fn compare(live: &Value, shipped: &[(&str, Option<Value>)]) -> Value {
    let policy = |hook: &str| {
        live["nftables"]
            .as_array()?
            .iter()
            .filter_map(|v| v.get("chain"))
            .find(|c| c["hook"] == hook && c["type"] == "filter")?
            .get("policy")
            .cloned()
    };
    let mut report = json!({"input":policy("input"),"forward":policy("forward"),
        "output":policy("output"),"state":"unknown","policy":null,"differences":[]});
    let mut closest: Option<Vec<String>> = None;
    let mut complete = true;
    for (name, listing) in shipped {
        match listing.as_ref().and_then(|l| differences(live, l)) {
            Some(found) if found.is_empty() => {
                report["state"] = json!("match");
                report["policy"] = json!(name);
                return report;
            }
            Some(found) if closest.as_ref().is_none_or(|c| found.len() < c.len()) => {
                closest = Some(found);
            }
            Some(_) => {}
            None => complete = false,
        }
    }
    match closest {
        Some(found) if complete => {
            report["state"] = json!("differs");
            report["differences"] = json!(found);
            report["action"] = json!(
                "The loaded table inet tungral is not a shipped policy. Compare `sudo nft list table inet tungral` with the policy. To remove your changes run `sudo nft delete table inet tungral`, then `sudo tungral firewall --commit` with the options you used before"
            );
        }
        _ => report["reason"] = json!("A shipped policy cannot be read or loaded for comparison"),
    }
    report
}

/// The chain policies of the loaded table and whether its rules are exactly those of a shipped
/// policy. `state` is `match`, `differs`, `absent` or `unknown`. Needs root.
pub fn evidence() -> Value {
    let unread = |reason: &str| json!({"input":null,"forward":null,"output":null,"state":"unknown","reason":reason});
    match table_loaded() {
        Ok(true) => {}
        Ok(false) => {
            return json!({"input":null,"forward":null,"output":null,"state":"absent"});
        }
        Err(reason) => return unread(reason),
    }
    let Ok(live) = listing(&["list", "table", "inet", "tungral"]) else {
        return unread("The loaded table cannot be listed");
    };
    let shipped = ["tungral", "tunnel"].map(|name| {
        let path = format!("/usr/local/share/tungral/configs/nftables/{name}.nft");
        (name, expected(&path))
    });
    compare(&live, &shipped)
}

/// None for a part means that it could not be read.
fn state_warnings(
    saved: Option<bool>,
    loaded: Result<bool, &'static str>,
    failed: bool,
) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if failed {
        warnings.push(
            "HIGH: the saved firewall policy failed to load. See journalctl -u tungral-firewall.service",
        );
    }
    match (saved, loaded) {
        (Some(true), Ok(false)) => warnings.push("HIGH: a saved firewall policy is not loaded"),
        (Some(false), Ok(true)) => {
            warnings.push("The firewall policy is not saved and is gone after a reboot")
        }
        (None, _) => warnings.push("Saved firewall policy: state unknown"),
        (_, Err(reason)) => warnings.push(reason),
        _ => {}
    }
    warnings
}

/// Whether the saved text still describes the loaded table: same tunnel rule, same set members.
fn saved_is_current() -> Option<bool> {
    let saved = fs::read_to_string(FIREWALL).ok()?;
    if is_tunnel(&saved) != is_tunnel(&output_chain()?) {
        return Some(false);
    }
    for set in SAVED_SETS {
        let listed = listing(&["list", "set", "inet", "tungral", set]).ok()?;
        let mut live = elements(set, &listed).ok()?;
        let kept = saved_elements(&saved, set);
        live.sort();
        if live != kept {
            return Some(false);
        }
    }
    Some(true)
}

/// The members of one set in a saved policy. A repeated element counts once, as in the kernel.
fn saved_elements(saved: &str, set: &str) -> Vec<String> {
    let prefix = format!("add element inet tungral {set} {{ ");
    let mut members: Vec<String> = saved
        .lines()
        .filter_map(|l| l.strip_prefix(&prefix)?.strip_suffix(" }"))
        .flat_map(|l| l.split(", ").map(str::to_owned))
        .collect();
    members.sort();
    members.dedup();
    members
}

fn is_tunnel(rules: &str) -> bool {
    rules.contains("oifname != \"wg0\" drop")
}

/// Whether the table is there, or the warning that says why this cannot be told.
fn table_loaded() -> Result<bool, &'static str> {
    if !Path::new(NFT).exists() {
        return Err("Loaded firewall policy: state unknown: /usr/sbin/nft is not installed");
    }
    let tables = listing(&["list", "tables"]).map_err(|e| {
        if e.to_string().contains("Operation not permitted") {
            "Loaded firewall policy: state unknown: listing it needs root"
        } else {
            probe::failed("nft list", "the loaded tables cannot be listed");
            "Loaded firewall policy: state unknown: nft cannot list the tables"
        }
    })?;
    let items = tables["nftables"]
        .as_array()
        .ok_or("Loaded firewall policy: state unknown: unexpected nft output")?;
    Ok(items
        .iter()
        .any(|item| item["table"]["family"] == "inet" && item["table"]["name"] == "tungral"))
}

pub fn warnings() -> Vec<&'static str> {
    let saved = match fs::symlink_metadata(FIREWALL) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(false),
        Err(_) => None,
    };
    let loaded = table_loaded();
    let failed = probe::output(Command::new("/usr/bin/systemctl").args([
        "is-failed",
        "--quiet",
        "tungral-firewall.service",
    ]))
    .is_ok_and(|out| out.status.success());
    let mut warnings = state_warnings(saved, loaded, failed);
    // After a failed load the closed fallback is in place, which has nothing to compare.
    if saved == Some(true) && loaded == Ok(true) && !failed {
        match saved_is_current() {
            Some(true) => {}
            Some(false) => warnings.push(
                "The loaded firewall differs from the saved one. Run firewall --commit --persist",
            ),
            None => warnings.push("Saved firewall policy: comparison with the loaded one failed"),
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_commit_is_read_back_from_the_loaded_chain() {
        let chain = |rules: &str| Some(rules.to_owned());
        let tunnel = r#"oifname != "wg0" drop"#;
        assert_eq!(
            committed_state(Ok(true), true, || chain(tunnel)),
            Some(true)
        );
        assert_eq!(
            committed_state(Ok(true), false, || chain(tunnel)),
            Some(false)
        );
        assert_eq!(
            committed_state(Ok(true), false, || chain("accept")),
            Some(true)
        );
        assert_eq!(committed_state(Ok(false), false, || None), Some(false));
        assert_eq!(committed_state(Ok(true), false, || None), None);
        assert_eq!(committed_state(Err("unknown"), false, || None), None);
    }

    #[test]
    fn only_the_shipped_rules_match() {
        let table = |rules: &[Value], handle: u32, elem: Value| {
            let mut items = vec![
                json!({"metainfo":{}}),
                json!({"table":{"family":"inet","name":"tungral","handle":handle}}),
                json!({"chain":{"name":"input","type":"filter","hook":"input","policy":"drop"}}),
                json!({"set":{"name":"offline_uids","type":"uid","elem":elem}}),
            ];
            items.extend(rules.iter().enumerate().map(
                |(i, expr)| json!({"rule":{"chain":"input","handle":handle + i as u32,"expr":expr}}),
            ));
            json!({ "nftables": items })
        };
        let lo = json!([{"match":"lo"},{"accept":null}]);
        let drop = json!([{"match":"invalid"},{"drop":null}]);
        let shipped = [(
            "tungral",
            Some(table(&[lo.clone(), drop.clone()], 1, json!([]))),
        )];
        let judge = |live: &Value| compare(live, &shipped)["state"].clone();
        // Handles and set members are not part of the policy.
        let live = table(&[lo.clone(), drop.clone()], 40, json!([1000]));
        assert_eq!(judge(&live), "match");
        assert_eq!(compare(&live, &shipped)["input"], "drop");
        let accept = json!([{"accept":null}]);
        for rules in [
            vec![accept.clone(), lo.clone(), drop.clone()],
            vec![lo.clone(), drop.clone(), accept],
            vec![drop.clone(), lo.clone()],
            vec![lo.clone()],
        ] {
            assert_eq!(judge(&table(&rules, 1, json!([]))), "differs", "{rules:?}");
        }
        let unread = [("tungral", None)];
        assert_eq!(compare(&live, &unread)["state"], "unknown");
        let half = [shipped[0].clone(), ("tunnel", None)];
        let other = table(&[lo], 1, json!([]));
        assert_eq!(compare(&other, &half)["state"], "unknown");
    }

    #[test]
    fn set_listings_become_nft_input() {
        let listed = |elem: Value| json!({"nftables":[{"metainfo":{}},{"set":{"name":"offline_uids","elem":elem}}]});
        assert_eq!(
            elements("offline_uids", &listed(json!([1001, 1002]))).unwrap(),
            ["1001", "1002"]
        );
        assert_eq!(
            elements("forward_from", &listed(json!(["virbr0"]))).unwrap(),
            ["\"virbr0\""]
        );
        let empty = json!({"nftables":[{"set":{"name":"offline_uids"}}]});
        assert!(elements("offline_uids", &empty).unwrap().is_empty());
        assert!(elements("offline_uids", &json!({"nftables":[]})).is_err());
        for bad in [
            json!(["a\" }; flush ruleset; #"]),
            json!([{"range":[1, 2]}]),
        ] {
            assert!(elements("forward_from", &listed(bad)).is_err());
        }
    }

    #[test]
    fn portal_timers_are_matched_by_their_interface() {
        let unit = portal_unit("tungral-portal-41-wl-0.timer", "wl-0");
        assert_eq!(unit, Some("tungral-portal-41-wl-0"));
        for (timer, interface) in [("tungral-portal-41-wl-0.timer", "0"), ("●", "0")] {
            assert_eq!(portal_unit(timer, interface), None);
        }
    }

    #[test]
    fn saved_members_are_read_back() {
        let saved = add("forward_from", &["\"a\"".into(), "\"b\"".into()]);
        assert_eq!(saved_elements(&saved, "forward_from"), ["\"a\"", "\"b\""]);
        // commit writes the recorded accounts and then the live set, which holds them too.
        assert_eq!(
            saved_elements(&saved.repeat(2), "forward_from"),
            ["\"a\"", "\"b\""]
        );
        let ranged = json!({"nftables":[{"set":{"elem":[1000, {"range":[100000, 165535]}]}}]});
        assert_eq!(
            elements("offline_uids", &ranged).unwrap(),
            ["1000", "100000-165535"]
        );
        assert!(saved_elements(&saved, "offline_uids").is_empty());
    }

    #[test]
    fn saved_and_loaded_states() {
        assert!(state_warnings(Some(true), Ok(true), false).is_empty());
        assert!(state_warnings(Some(false), Ok(false), false).is_empty());
        for (saved, loaded) in [
            (Some(true), Ok(false)),
            (Some(false), Ok(true)),
            (None, Ok(true)),
            (Some(true), Err("why")),
        ] {
            assert_eq!(state_warnings(saved, loaded, false).len(), 1);
        }
        assert_eq!(state_warnings(Some(true), Ok(true), true).len(), 1);
    }
}
