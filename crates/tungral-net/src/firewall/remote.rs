// SPDX-License-Identifier: MPL-2.0
//! Whether the calling login came over the network, so that a new policy would cut it off.
use super::output;
use std::{collections::HashSet, fs, io::ErrorKind, os::unix::process::parent_id, path::Path};

const LOGINCTL: &str = "/usr/bin/loginctl";
/// Programs of Debian packages that start a login or a session for a user on the network, as
/// /proc names them, which cuts a name to 15 characters.
const SERVERS: [&str; 17] = [
    "sshd",
    "sshd-session",
    "sshd-auth",
    "dropbear",
    "mosh-server",
    "telnetd",
    "in.telnetd",
    "cockpit-bridge",
    "shellinaboxd",
    "xrdp-sesman",
    "tigervncsession",
    "tigervncserver",
    "tightvncserver",
    "Xtigervnc",
    "Xtightvnc",
    "Xvnc",
    "nxagent",
];
/// Programs that carry the connection of a remote viewer of a desktop, which may be the local
/// one, so that the parents of this command do not show it.
const VIEWERS: [&str; 11] = [
    "xrdp",
    "Xtigervnc",
    "Xtightvnc",
    "Xvnc",
    "X0tigervnc",
    "x0tigervncserve",
    "x11vnc",
    "gnome-remote-de",
    "wayvnc",
    "krfb",
    "krdpserver",
];

struct Session {
    remote: bool,
    service: String,
}

struct Facts {
    ancestors: Vec<String>,
    ssh_environment: bool,
    /// Whether a viewer is connected to a desktop sharing program. None when unknown.
    viewer: Option<bool>,
    session: Option<Session>,
    /// Whether any session came over the network. None when logind cannot be asked.
    any_remote: Option<bool>,
}

fn judge(facts: &Facts) -> Option<&'static str> {
    let served = facts
        .ancestors
        .iter()
        .any(|name| SERVERS.contains(&name.as_str()));
    if served || facts.ssh_environment {
        return Some("This command runs in a login over the network");
    }
    match facts.viewer {
        Some(false) => {}
        Some(true) => return Some("A remote desktop viewer is connected"),
        None => return Some("Whether a remote desktop viewer is connected cannot be told"),
    }
    if let Some(session) = &facts.session {
        if session.remote {
            return Some("logind marks this session as remote");
        }
        // run0 opens a session of its own, and a multiplexer outlives the login that it serves.
        let multiplexed = facts
            .ancestors
            .iter()
            .any(|name| name.starts_with("tmux") || name.eq_ignore_ascii_case("screen"));
        if session.service != "systemd-run0" && !multiplexed {
            return None;
        }
    }
    match facts.any_remote {
        Some(false) => None,
        Some(true) => Some(
            "This command cannot be traced to a local login while a session from the network is open",
        ),
        None => Some(
            "Whether this command came over the network cannot be told, because logind does not answer",
        ),
    }
}

/// The command names of the parent processes, nearest first.
fn ancestors(proc: &Path, mut pid: u32) -> Vec<String> {
    let mut names = Vec::new();
    while pid > 1 && names.len() < 64 {
        let Ok(stat) = fs::read_to_string(proc.join(format!("{pid}/stat"))) else {
            break;
        };
        // The name is in parentheses and may hold spaces. The parent follows the state.
        let Some((head, tail)) = stat.rsplit_once(')') else {
            break;
        };
        names.push(head.split_once('(').map_or("", |(_, name)| name).to_owned());
        pid = tail
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|field| field.parse().ok())
            .unwrap_or(0);
    }
    names
}

/// The socket inodes of the established TCP connections. None when the tables cannot be read.
fn established(proc: &Path) -> Option<HashSet<String>> {
    let mut inodes = HashSet::new();
    for table in ["net/tcp", "net/tcp6"] {
        let text = match fs::read_to_string(proc.join(table)) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound && table == "net/tcp6" => continue,
            Err(_) => return None,
        };
        for line in text.lines().skip(1) {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            if fields.get(3) == Some(&"01") {
                inodes.insert(format!("socket:[{}]", fields.get(9)?));
            }
        }
    }
    Some(inodes)
}

/// Whether one of the sharing programs holds a TCP connection, over a tunnel on loopback too.
fn viewer(proc: &Path) -> Option<bool> {
    let connected = established(proc)?;
    if connected.is_empty() {
        return Some(false);
    }
    for entry in fs::read_dir(proc).ok()? {
        let dir = entry.ok()?.path();
        // A process that ends while it is read holds no connection.
        let Ok(name) = fs::read_to_string(dir.join("comm")) else {
            continue;
        };
        if !VIEWERS.contains(&name.trim_end()) {
            continue;
        }
        let open = fs::read_dir(dir.join("fd")).ok()?;
        if open
            .flatten()
            .filter_map(|fd| fs::read_link(fd.path()).ok())
            .any(|target| target.to_str().is_some_and(|t| connected.contains(t)))
        {
            return Some(true);
        }
    }
    Some(false)
}

fn session_id(cgroup: &str) -> Option<&str> {
    cgroup
        .split('/')
        .find_map(|part| part.trim().strip_prefix("session-")?.strip_suffix(".scope"))
}

fn loginctl(args: &[&str]) -> Option<String> {
    let out = output(LOGINCTL, 10, args)
        .ok()
        .filter(|out| out.status.success())?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn session(id: &str) -> Option<Session> {
    let text = loginctl(&[
        "show-session",
        id,
        "--property=Remote",
        "--property=Service",
    ])?;
    let property = |name: &str| text.lines().find_map(|line| line.strip_prefix(name));
    Some(Session {
        remote: property("Remote=")? == "yes",
        service: property("Service=")?.to_owned(),
    })
}

fn any_remote() -> Option<bool> {
    let listed = loginctl(&["list-sessions", "--no-legend"])?;
    let ids: Vec<_> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    if ids.is_empty() {
        return Some(false);
    }
    let shown = loginctl(&[&["show-session", "--property=Remote"], ids.as_slice()].concat())?;
    Some(shown.lines().any(|line| line == "Remote=yes"))
}

/// The reason why the caller would be cut off, or None for a local one.
pub(super) fn caller() -> Option<&'static str> {
    let cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    judge(&Facts {
        ancestors: ancestors(Path::new("/proc"), parent_id()),
        ssh_environment: ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
            .iter()
            .any(|name| std::env::var_os(name).is_some()),
        viewer: viewer(Path::new("/proc")),
        session: session_id(&cgroup).and_then(session),
        any_remote: any_remote(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(ancestors: &[&str], session: Option<(bool, &str)>, any: Option<bool>) -> Facts {
        Facts {
            ancestors: ancestors.iter().map(|name| (*name).to_owned()).collect(),
            ssh_environment: false,
            viewer: Some(false),
            session: session.map(|(remote, service)| Session {
                remote,
                service: service.to_owned(),
            }),
            any_remote: any,
        }
    }

    #[test]
    fn logins_from_the_network_are_told_apart_from_local_ones() {
        let local = |facts: Facts| judge(&facts).is_none();
        assert!(local(facts(&["bash"], Some((false, "login")), Some(true))));
        assert!(local(facts(&["bash"], None, Some(false))));
        // sudo dropped the environment, the parents still show the server.
        let sudo = ["sudo", "bash", "sshd-session", "sshd"];
        assert!(!local(facts(&sudo, Some((false, "login")), Some(false))));
        assert!(!local(facts(&["bash"], Some((true, "sshd")), Some(true))));
        let mut environment = facts(&["bash"], Some((false, "login")), Some(false));
        environment.ssh_environment = true;
        assert!(!local(environment));
        for (ancestors, session) in [
            (["bash", "tmux: server"], Some((false, "login"))),
            (["bash", "systemd"], Some((false, "systemd-run0"))),
            (["bash", "systemd"], None),
        ] {
            assert!(local(facts(&ancestors, session, Some(false))));
            assert!(!local(facts(&ancestors, session, Some(true))));
            assert!(!local(facts(&ancestors, session, None)));
        }
    }

    #[test]
    fn a_connected_viewer_and_the_servers_of_debian_count() {
        for name in SERVERS.iter().chain(&VIEWERS) {
            assert!(name.len() <= 15, "{name} is longer than /proc shows");
        }
        for server in SERVERS {
            let found = facts(&["bash", server], Some((false, "login")), Some(false));
            assert!(judge(&found).is_some(), "{server}");
        }
        for viewer in [Some(true), None] {
            let mut found = facts(&["bash"], Some((false, "login")), Some(false));
            found.viewer = viewer;
            assert!(judge(&found).is_some());
        }
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path();
        fs::create_dir_all(proc.join("net")).unwrap();
        assert_eq!(viewer(proc), None);
        let row = |state: &str| {
            format!(
                "header\n 0: 0100007F:170C 0100007F:9C40 {state} 00000000:00000000 00:00000000 00000000 1000 0 4242 1\n"
            )
        };
        fs::create_dir_all(proc.join("7/fd")).unwrap();
        fs::write(proc.join("7/comm"), "x11vnc\n").unwrap();
        std::os::unix::fs::symlink("socket:[4242]", proc.join("7/fd/3")).unwrap();
        fs::write(proc.join("net/tcp"), row("0A")).unwrap();
        assert_eq!(viewer(proc), Some(false));
        fs::write(proc.join("net/tcp"), row("01")).unwrap();
        assert_eq!(viewer(proc), Some(true));
        fs::write(proc.join("7/comm"), "firefox-esr\n").unwrap();
        assert_eq!(viewer(proc), Some(false));
    }

    #[test]
    fn parents_and_the_session_are_read_from_proc() {
        let dir = tempfile::tempdir().unwrap();
        for (pid, stat) in [(30, "30 (sudo) S 20 0"), (20, "20 (tmux: server) S 1 0")] {
            fs::create_dir(dir.path().join(pid.to_string())).unwrap();
            fs::write(dir.path().join(format!("{pid}/stat")), stat).unwrap();
        }
        assert_eq!(ancestors(dir.path(), 30), ["sudo", "tmux: server"]);
        let cgroup = "0::/user.slice/user-1000.slice/session-c2.scope\n";
        assert_eq!(session_id(cgroup), Some("c2"));
        assert_eq!(session_id("0::/system.slice/cron.service\n"), None);
    }
}
