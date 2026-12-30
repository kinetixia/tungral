// SPDX-License-Identifier: MPL-2.0
//! Take one account off the network. The firewall drops its own sockets, loopback included, so
//! what is left are services that would act for it over Unix sockets or as helper programs.
use crate::firewall::{self, listing};
use anyhow::{Context, Result, bail, ensure};
use std::{cell::Cell, fs, io::ErrorKind, path::PathBuf, process::Command};
use tungral_kernel::deployment::managed::{self, FIREWALL, FIREWALL_MARK};

pub(crate) const RECORD: &str = "/etc/tungral/offline";
/// No double hyphen: the mark also stands in an XML comment.
const MARK: &str = "Managed by the offline switch of tungral firewall.";
const DBUS: &str = "/etc/dbus-1/system.d/tungral-offline.conf";
const TMPFILES: &str = "/etc/tmpfiles.d/tungral-offline.conf";
const RELEASE: &str = "/run/tungral-offline-release.conf";
const APT: &str = "/etc/apt/apt.conf.d/90tungral-offline";
/// Services on the system bus that resolve or fetch for their caller.
const DESTINATIONS: [&str; 6] = [
    "org.freedesktop.resolve1",
    "org.freedesktop.Avahi",
    "org.freedesktop.PackageKit",
    "org.freedesktop.fwupd",
    "org.freedesktop.GeoClue2",
    "org.freedesktop.Flatpak.SystemHelper",
];
/// Socket directories and helper programs. All are searchable or executable by everyone, so
/// `r-x` gives back what the account had before. The id mapping helpers are here because a
/// process under a subordinate UID would not match the firewall set.
const PATHS: [&str; 9] = [
    "/run/systemd/resolve",
    "/run/avahi-daemon",
    "/run/nscd",
    "/run/cups",
    "/usr/bin/newuidmap",
    "/usr/bin/newgidmap",
    "/usr/sbin/sendmail",
    "/usr/sbin/postdrop",
    "/usr/sbin/exim4",
];
/// Restarting one of these ends connections opened before the change and reapplies the rules.
const SERVICES: [&str; 4] = ["systemd-resolved", "avahi-daemon", "nscd", "cups"];

/// Membership opens a socket to a daemon that reaches the network for its caller.
fn relaying_group(groups: &str) -> Option<&str> {
    groups.split_whitespace().find(|g| {
        [
            "debian-tor",
            "docker",
            "libvirt",
            "incus",
            "incus-admin",
            "lxd",
        ]
        .contains(g)
    })
}

/// An account in the record with its subordinate UID ranges as nft elements.
#[derive(Debug, PartialEq, Clone)]
pub(crate) struct Account {
    pub uid: u32,
    pub ranges: Vec<String>,
}

impl Account {
    fn members(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(self.uid.to_string()).chain(self.ranges.iter().cloned())
    }
}

pub(crate) fn members(accounts: &[Account]) -> Vec<String> {
    accounts.iter().flat_map(Account::members).collect()
}

/// `first` or `first-last`, as nft writes it.
fn bounds(range: &str) -> Option<(u32, u32)> {
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let (first, last) = (first.parse().ok()?, last.parse().ok()?);
    (0 < first && first <= last).then_some((first, last))
}

/// One account per line: the UID, then its ranges.
fn parse(record: &str) -> Result<Vec<Account>> {
    record
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let uid = fields.next().and_then(|v| v.parse().ok());
            let ranges: Vec<String> = fields.map(str::to_owned).collect();
            match uid {
                Some(uid) if ranges.iter().all(|r| bounds(r).is_some()) => {
                    Ok(Account { uid, ranges })
                }
                _ => bail!("Invalid entry in the offline record"),
            }
        })
        .collect()
}

pub(crate) fn recorded() -> Result<Vec<Account>> {
    match fs::read_to_string(RECORD) {
        Ok(text) => parse(&text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("Cannot read {RECORD}")),
    }
}

/// `getsubids` prints lines of `index: owner start count`.
fn subid_ranges(output: &str) -> Result<Vec<String>> {
    output
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            let range = match fields.as_slice() {
                [_, _, start, count] => start.parse::<u32>().ok().zip(count.parse::<u32>().ok()),
                _ => None,
            };
            let (start, count) = range.context("Unexpected output of getsubids")?;
            let last = count.checked_sub(1).and_then(|n| start.checked_add(n));
            let text = match last {
                Some(last) if last == start => start.to_string(),
                Some(last) => format!("{start}-{last}"),
                None => bail!("Invalid subordinate UID range"),
            };
            ensure!(bounds(&text).is_some(), "Invalid subordinate UID range");
            Ok(text)
        })
        .collect()
}

/// The subordinate UIDs of an account, from every source that `getsubids` asks.
fn subordinate(name: &str, uid: u32) -> Result<Vec<String>> {
    // Without the package there is no helper that could hand these UIDs to the account.
    if !fs::exists("/usr/bin/getsubids")? {
        return Ok(Vec::new());
    }
    let output = tungral_kernel::probe::output(Command::new("/usr/bin/getsubids").arg(name))?;
    if output.status.success() {
        return subid_ranges(&String::from_utf8(output.stdout)?);
    }
    // It fails the same way for "none" and for a broken source, so the file has to agree.
    let listed = match fs::read_to_string("/etc/subuid") {
        Ok(text) => text
            .lines()
            .filter_map(|l| l.split_once(':'))
            .any(|(owner, _)| owner == name || owner == uid.to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e).context("Cannot read /etc/subuid"),
    };
    ensure!(
        output.status.code() == Some(1) && !listed,
        "Cannot read the subordinate UIDs of {name}"
    );
    Ok(Vec::new())
}

fn dbus_policy(uids: &[u32]) -> String {
    let mut text = format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"\n \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n<!-- {MARK} -->\n<busconfig>\n"
    );
    for uid in uids {
        text.push_str(&format!("  <policy user=\"{uid}\">\n"));
        for name in DESTINATIONS {
            text.push_str(&format!("    <deny send_destination=\"{name}\"/>\n"));
        }
        text.push_str("  </policy>\n");
    }
    text + "</busconfig>\n"
}

fn acl_rules(denied: &[u32], released: Option<u32>) -> String {
    let mut text = format!("# {MARK}\n");
    for path in PATHS {
        for (uid, mode) in denied
            .iter()
            .map(|u| (*u, "---"))
            .chain(released.map(|u| (u, "r-x")))
        {
            text.push_str(&format!("a+ {path} - - - - u:{uid}:{mode}\n"));
        }
    }
    text
}

/// The saved policy with its `offline_uids` line replaced.
fn with_members(saved: &str, members: &[String]) -> String {
    let prefix = "add element inet tungral offline_uids ";
    let mut text: String = saved
        .lines()
        .filter(|l| !l.starts_with(prefix))
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&firewall::add("offline_uids", members));
    text
}

/// The `getent` entry of a name or UID, or None when there is no such account.
fn entry(key: &str) -> Result<Option<(String, u32)>> {
    let output =
        tungral_kernel::probe::output(Command::new("/usr/bin/getent").args(["passwd", "--", key]))?;
    match output.status.code() {
        Some(0) => {}
        Some(2) => return Ok(None),
        _ => bail!("Cannot look up the account {key}"),
    }
    let line = String::from_utf8(output.stdout)?;
    let mut fields = line.split(':');
    let name = fields.next();
    let uid = fields.nth(1).and_then(|v| v.parse().ok());
    let (name, uid) = name.zip(uid).context("Invalid account entry")?;
    Ok(Some((name.to_owned(), uid)))
}

/// Sockets of the given UIDs in `ss -H -tuane` output, each as an `ss -K` filter.
fn sockets(listing: &str, members: &[String]) -> Vec<Vec<String>> {
    let ranges: Vec<(u32, u32)> = members.iter().filter_map(|m| bounds(m)).collect();
    listing
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            let uid: u32 = fields
                .iter()
                .find_map(|f| f.strip_prefix("uid:"))?
                .parse()
                .ok()?;
            if !ranges.iter().any(|(a, b)| (*a..=*b).contains(&uid)) {
                return None;
            }
            let (kind, state, local, peer) = (
                *fields.first()?,
                *fields.get(1)?,
                *fields.get(4)?,
                *fields.get(5)?,
            );
            // Nothing reaches a listener: the input chain drops new connections.
            if state == "LISTEN" {
                return None;
            }
            let protocol = if kind == "udp" { "-u" } else { "-t" };
            let port = local.rsplit_once(':')?.1;
            let mut filter = vec![protocol.to_owned()];
            let any = ["0.0.0.0:", "*:", "[::]:"]
                .iter()
                .any(|p| local.starts_with(p));
            if any {
                filter.extend(["sport", "=", &format!(":{port}")].map(str::to_owned));
            } else {
                filter.extend(["src".to_owned(), local.to_owned()]);
            }
            if !peer.ends_with(":*") {
                filter.extend(["dst".to_owned(), peer.to_owned()]);
            }
            Some(filter)
        })
        .collect()
}

fn socket_listing() -> Result<String> {
    let output = Command::new("/usr/bin/ss")
        .args(["-H", "-t", "-u", "-a", "-n", "-e"])
        .output()
        .context("Cannot run ss from the iproute2 package")?;
    ensure!(output.status.success(), "Cannot list sockets");
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The firewall stops what these UIDs send. Destroying the sockets also ends what they receive.
fn end_connections(members: &[String]) -> Result<()> {
    for filter in sockets(&socket_listing()?, members) {
        // A socket may close by itself in between, so the listing below is what counts.
        Command::new("/usr/bin/ss")
            .arg("-K")
            .args(&filter)
            .stdout(std::process::Stdio::null())
            .status()?;
    }
    let left = sockets(&socket_listing()?, members);
    ensure!(
        left.is_empty(),
        "The account is offline, but {} of its sockets could not be closed. End its sessions",
        left.len()
    );
    Ok(())
}

/// PID and escaped command name of every process under one of the subordinate UIDs.
fn subordinate_processes(ranges: &[String]) -> Result<Vec<String>> {
    let ranges: Vec<(u32, u32)> = ranges.iter().filter_map(|m| bounds(m)).collect();
    let mut found = Vec::new();
    if ranges.is_empty() {
        return Ok(found);
    }
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that ended meanwhile has no status file. Any other failure hides one.
        let status = match fs::read(entry.path().join("status")) {
            Ok(status) => String::from_utf8_lossy(&status).into_owned(),
            Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => continue,
            Err(e) => return Err(e).with_context(|| format!("Cannot read process {pid}")),
        };
        if runs_under(&status, &ranges) {
            let name = fs::read(entry.path().join("comm")).unwrap_or_default();
            let name = String::from_utf8_lossy(&name);
            found.push(format!(
                "{pid} {}",
                name.trim_end_matches('\n').escape_default()
            ));
        }
    }
    Ok(found)
}

/// Whether one of the real, effective, saved or file system UIDs is in a range.
fn runs_under(status: &str, ranges: &[(u32, u32)]) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .into_iter()
        .flat_map(str::split_ascii_whitespace)
        .filter_map(|v| v.parse::<u32>().ok())
        .any(|uid| ranges.iter().any(|(a, b)| (*a..=*b).contains(&uid)))
}

/// Such a process would keep Unix sockets that no rule can name, so the account stays as it is.
fn refusal(name: &str, processes: &[String]) -> Result<()> {
    ensure!(
        processes.is_empty(),
        "{name} was not taken offline. Processes run under its subordinate UIDs:\n  {}\nStop its containers, or end all its sessions with: loginctl terminate-user {}",
        processes.join("\n  "),
        name.escape_default()
    );
    Ok(())
}

/// Recorded accounts that are gone or whose ranges changed since they went offline.
pub fn warnings() -> Vec<String> {
    let accounts = match recorded() {
        Ok(accounts) => accounts,
        Err(e) => return vec![format!("Offline accounts: state unknown: {e:#}")],
    };
    let running = accounts.iter().filter_map(|account| {
        let uid = account.uid;
        match subordinate_processes(&account.ranges) {
            Ok(found) if found.is_empty() => None,
            Ok(found) => Some(format!(
                "HIGH: processes under subordinate UIDs of offline UID {uid} still reach local Unix sockets. End them: {}",
                found.join(", ")
            )),
            Err(e) => Some(format!("Processes of offline UID {uid}: state unknown: {e:#}")),
        }
    });
    accounts
        .iter()
        .filter_map(|account| {
            let uid = account.uid;
            let found = entry(&uid.to_string()).and_then(|found| match found {
                Some((name, _)) => Ok(Some(subordinate(&name, uid)?)),
                None => Ok(None),
            });
            match found {
                Ok(None) => Some(format!(
                    "Offline UID {uid} has no account. A new account with this UID would be offline. Run firewall --online {uid}"
                )),
                Ok(Some(ranges)) if ranges != account.ranges => Some(format!(
                    "HIGH: the subordinate UIDs of offline UID {uid} changed. Run firewall --offline {uid}"
                )),
                Ok(Some(_)) => None,
                Err(e) => Some(format!("Offline UID {uid}: state unknown: {e:#}")),
            }
        })
        .chain(running)
        .collect()
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).status()?;
    ensure!(status.success(), "{program} {} failed", args.join(" "));
    Ok(())
}

/// Restart a unit that is installed and running.
fn restart(unit: &str) -> Result<()> {
    // try-restart fails for a unit that is not installed.
    let state = Command::new("/usr/bin/systemctl")
        .args(["show", "--property=LoadState", "--value", unit])
        .output()?;
    ensure!(state.status.success(), "Cannot read the state of {unit}");
    if state.stdout.trim_ascii() == b"loaded" {
        run("/usr/bin/systemctl", &["try-restart", unit])?;
    }
    Ok(())
}

/// Whether the loaded set and the record agree with the requested state. None when unknown.
pub(crate) fn holds(name: &str, offline: bool) -> Option<bool> {
    let uid = match entry(name).ok()? {
        Some((_, uid)) => uid,
        None => name.parse().ok()?,
    };
    let listed = listing(&["list", "set", "inet", "tungral", "offline_uids"]).ok()?;
    holds_state(&listed, &recorded().ok()?, uid, offline)
}

/// Both the loaded set and the record have to agree with the requested state.
fn holds_state(
    listed: &serde_json::Value,
    accounts: &[Account],
    uid: u32,
    offline: bool,
) -> Option<bool> {
    let live = firewall::elements("offline_uids", listed)
        .ok()?
        .contains(&uid.to_string());
    let kept = accounts.iter().any(|a| a.uid == uid);
    Some(live == offline && kept == offline)
}

pub(crate) fn switch(name: &str, offline: bool) -> Result<()> {
    let before = recorded()?;
    // A deleted account has no entry any more, and its UID is what the record holds.
    let numeric = name
        .parse::<u32>()
        .ok()
        .filter(|uid| !offline && before.iter().any(|a| a.uid == *uid));
    let (name, uid) = match (entry(name)?, numeric) {
        (Some(found), _) => found,
        (None, Some(uid)) => (name.to_owned(), uid),
        (None, None) => bail!("No such account: {name}"),
    };
    let name = name.as_str();
    ensure!(uid != 0, "Root cannot be taken offline");
    let saved = fs::read_to_string(FIREWALL).with_context(
        || "A saved policy is required, so that the change survives a reboot. Run firewall --commit --persist",
    )?;
    ensure!(
        saved.starts_with(FIREWALL_MARK),
        "Preserving a file that Tungral did not write at {FIREWALL}"
    );
    let live = |set: &str| -> Result<Vec<String>> {
        let listed = listing(&["list", "set", "inet", "tungral", set])
            .context("The Tungral firewall is not loaded or cannot be read")?;
        firewall::elements(set, &listed)
    };
    let was_live = live("offline_uids")?.contains(&uid.to_string());
    let mut account = Account {
        uid,
        ranges: Vec::new(),
    };
    if offline {
        let groups = Command::new("/usr/bin/id")
            .args(["-nG", "--", name])
            .output()?;
        ensure!(groups.status.success(), "Cannot read the groups of {name}");
        if let Some(group) = relaying_group(&String::from_utf8_lossy(&groups.stdout)) {
            bail!(
                "The group {group} gives {name} a way around this. Remove it from the group first"
            );
        }
        account.ranges = subordinate(name, uid)?;
        refusal(name, &subordinate_processes(&account.ranges)?)?;
        // Needed at the end to close connections, so its absence must show before any change.
        socket_listing()?;
    }
    // The record keeps the ranges, so that they can be released after the account is gone.
    let mut known: Vec<String> = account.members().collect();
    if let Some(old) = before.iter().find(|a| a.uid == uid) {
        known.extend(old.members());
    }
    let mut accounts: Vec<Account> = before.iter().filter(|a| a.uid != uid).cloned().collect();
    if offline {
        accounts.push(account.clone());
    }
    accounts.sort_by_key(|a| a.uid);
    let record = format!(
        "# {MARK}\n{}",
        accounts
            .iter()
            .map(|a| a.members().collect::<Vec<_>>().join(" ") + "\n")
            .collect::<String>()
    );
    let hook = format!(
        "// {MARK}\nDPkg::Post-Invoke {{ \"systemd-tmpfiles --create {TMPFILES} || true\"; }};\n"
    );
    let uids: Vec<u32> = accounts.iter().map(|a| a.uid).collect();
    let some = !uids.is_empty();
    let mut files: Vec<(PathBuf, Option<String>)> = vec![
        (RECORD.into(), some.then_some(record)),
        (
            FIREWALL.into(),
            Some(with_members(&saved, &members(&accounts))),
        ),
        (DBUS.into(), some.then(|| dbus_policy(&uids))),
        (TMPFILES.into(), some.then(|| acl_rules(&uids, None))),
        (APT.into(), some.then_some(hook)),
    ];
    for service in SERVICES {
        let drop_in = format!(
            "# {MARK}\n[Service]\nExecStartPost=+/usr/bin/systemd-tmpfiles --create {TMPFILES}\n"
        );
        files.push((
            format!("/etc/systemd/system/{service}.service.d/50-tungral-offline.conf").into(),
            some.then_some(drop_in),
        ));
    }
    // Only the change itself is checked again, so that a rollback can always finish.
    let unchecked = Cell::new(offline);
    let apply = || {
        // The files decide, so the same steps also serve a rollback.
        let current = recorded()?;
        let mut wanted: Vec<String> = current
            .iter()
            .filter(|a| a.uid == uid)
            .flat_map(|a| a.members())
            .collect();
        if wanted.is_empty() && was_live && offline {
            wanted.push(uid.to_string());
        }
        let mut stale = live("offline_uids")?;
        stale.retain(|m| known.contains(m));
        let mut script = String::new();
        if !stale.is_empty() {
            script = format!(
                "delete element inet tungral offline_uids {{ {} }}\n",
                stale.join(", ")
            );
        }
        script.push_str(&firewall::add("offline_uids", &wanted));
        firewall::nft(&script, false)?;
        run("/usr/bin/systemctl", &["daemon-reload"])?;
        run("/usr/bin/systemctl", &["reload", "dbus.service"])?;
        if !current.iter().any(|a| a.uid == uid) {
            // Also the way back after a failed --offline, when no file names the account.
            fs::write(RELEASE, acl_rules(&[], Some(uid)))?;
            run("/usr/bin/systemd-tmpfiles", &["--create", RELEASE])?;
            fs::remove_file(RELEASE)?;
        }
        if fs::exists(TMPFILES)? {
            run("/usr/bin/systemd-tmpfiles", &["--create", TMPFILES])?;
        }
        // One service that does not restart must not keep the others from getting the rules.
        let restarted = SERVICES.map(|service| restart(&format!("{service}.service")));
        restarted.into_iter().collect::<Result<()>>()?;
        // The mapping helpers are denied now. One may have started before that.
        if unchecked.replace(false) {
            refusal(name, &subordinate_processes(&account.ranges)?)?;
        }
        Ok(())
    };
    managed::transaction(
        "firewall-offline-files",
        &files,
        &[MARK, FIREWALL_MARK],
        apply,
    )?;
    if offline {
        end_connections(&account.members().collect::<Vec<_>>())?;
        println!(
            "{name} (UID {uid}) is offline and its connections are closed. End its sessions so that no process keeps one to a local service."
        );
    } else {
        println!("{name} (UID {uid}) is online again.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offline_account_is_read_back_from_the_set_and_the_record() {
        let set = |elem| serde_json::json!({"nftables":[{"set":{"elem":elem}}]});
        let (with, without) = (set(vec![1001]), set(vec![1002]));
        let kept = parse("1001\n").unwrap();
        assert_eq!(holds_state(&with, &kept, 1001, true), Some(true));
        assert_eq!(holds_state(&with, &[], 1001, true), Some(false));
        assert_eq!(holds_state(&without, &kept, 1001, true), Some(false));
        assert_eq!(holds_state(&without, &[], 1001, false), Some(true));
        assert_eq!(holds_state(&with, &[], 1001, false), Some(false));
        assert_eq!(holds_state(&serde_json::json!({}), &kept, 1001, true), None);
    }

    #[test]
    fn generated_rules_name_each_account() {
        let dbus = dbus_policy(&[1001, 1002]);
        assert_eq!(dbus.matches("org.freedesktop.resolve1").count(), 2);
        assert!(dbus.contains("<policy user=\"1002\">"));
        // dbus-daemon skips a file that is not valid XML.
        let comment = dbus
            .split_once("<!--")
            .unwrap()
            .1
            .split_once("-->")
            .unwrap()
            .0;
        assert!(!comment.contains("--"));
        let acl = acl_rules(&[1001], Some(1002));
        assert!(acl.contains("a+ /run/systemd/resolve - - - - u:1001:---\n"));
        assert!(acl.contains("a+ /usr/bin/newuidmap - - - - u:1002:r-x\n"));
    }

    #[test]
    fn groups_with_a_relaying_daemon_are_refused() {
        assert_eq!(relaying_group("bob audio docker\n"), Some("docker"));
        assert_eq!(relaying_group("bob audio dockers\n"), None);
    }

    #[test]
    fn saved_policy_members_are_replaced() {
        let saved = "# mark\nadd element inet tungral offline_uids { 5 }\nkeep\n";
        assert_eq!(
            with_members(saved, &["7".into(), "100-199".into()]),
            "# mark\nkeep\nadd element inet tungral offline_uids { 7, 100-199 }\n"
        );
        assert_eq!(with_members(saved, &[]), "# mark\nkeep\n");
    }

    #[test]
    fn record_holds_accounts_and_ranges() {
        let found = parse("# x\n5\n7 100000-165535 9\n").unwrap();
        assert_eq!(members(&found), ["5", "7", "100000-165535", "9"]);
        for bad in ["five\n", "7 0-5\n", "7 9-5\n", "7 x\n"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            subid_ranges("0: bob 100000 65536\n1: bob 9 1\n").unwrap(),
            ["100000-165535", "9"]
        );
        for bad in [
            "0: bob 0 5\n",
            "0: bob 5 0\n",
            "0: bob 4294967295 2\n",
            "junk\n",
        ] {
            assert!(subid_ranges(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn processes_under_subordinate_uids_refuse_the_change() {
        let ranges = [(100_000, 165_535)];
        assert!(runs_under(
            "Name:\tx\nUid:\t100000\t100000\t100000\t100000\n",
            &ranges
        ));
        assert!(runs_under("Uid:\t1000\t165535\t1000\t1000\n", &ranges));
        assert!(!runs_under(
            "Uid:\t1000\t1000\t1000\t1000\nGid:\t100000\n",
            &ranges
        ));
        assert!(refusal("bob", &[]).is_ok());
        let found = ["7 a".to_owned(), "9 b\\nc".to_owned()];
        let text = refusal("bob", &found).unwrap_err().to_string();
        assert!(text.contains("7 a\n  9 b\\nc"), "{text}");
        assert!(text.ends_with("loginctl terminate-user bob"));
    }

    #[test]
    fn only_the_sockets_of_members_are_closed() {
        let listing = "tcp ESTAB 0 0 10.0.0.2:5000 192.0.2.1:443 uid:100004 ino:1\n\
                       tcp ESTAB 0 0 10.0.0.2:5001 192.0.2.1:443 uid:1002 ino:2\n\
                       tcp LISTEN 0 5 127.0.0.1:80 0.0.0.0:* uid:1001 ino:3\n\
                       udp UNCONN 0 0 0.0.0.0:700 0.0.0.0:* uid:1001 ino:4\n\
                       tcp ESTAB 0 0 10.0.0.2:22 10.0.0.1:9 ino:5\n";
        assert_eq!(
            sockets(listing, &["1001".into(), "100000-165535".into()]),
            [
                vec!["-t", "src", "10.0.0.2:5000", "dst", "192.0.2.1:443"],
                vec!["-u", "sport", "=", ":700"],
            ]
        );
    }
}
