// SPDX-License-Identifier: MPL-2.0
//! Root login and empty passwords of the SSH server: the effective settings, those inside
//! `Match` blocks and whether a running server has read the current files.

use super::Verdict;
use crate::diagnostics::command;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const SSHD: &str = "/usr/sbin/sshd";
const DIRECTORY: &str = "/etc/ssh";
const CONFIG: &str = "/etc/ssh/sshd_config";
const REQUIRED: [&str; 2] = ["permitrootlogin no", "permitemptypasswords no"];

#[derive(Default)]
struct Files {
    /// Every file and included directory that was read.
    read: Vec<PathBuf>,
    /// Lines inside a `Match` block that allow what the control forbids.
    conditional: Vec<String>,
}

fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => name.strip_prefix(head).is_some_and(|rest| {
            rest.char_indices()
                .map(|(i, _)| i)
                .chain([rest.len()])
                .any(|i| matches(tail, &rest[i..]))
        }),
    }
}

fn included(base: &Path, pattern: &str, read: &mut Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let path = base.join(pattern);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("Unsupported Include")?;
    let parent = path.parent().context("Unsupported Include")?;
    ensure!(
        !name.contains(['?', '[']) && !parent.to_string_lossy().contains(['*', '?', '[']),
        "Unsupported Include pattern: {pattern}"
    );
    if !name.contains('*') {
        return Ok(vec![path]);
    }
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    read.push(parent.to_owned());
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file = entry.file_name();
        let file = file.to_str().context("Unsupported file name")?;
        if matches(name, file) && (name.starts_with('.') || !file.starts_with('.')) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

fn scan(base: &Path, path: &Path, mut in_match: bool, depth: u8, files: &mut Files) -> Result<()> {
    ensure!(depth < 8, "Include nests too deeply");
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        // sshd skips an included file that is not there.
        Err(e) if depth > 0 && e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("Cannot read {}", path.display())),
    };
    files.read.push(path.to_owned());
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        let rest = rest.split_once('#').map_or(rest, |(value, _)| value).trim();
        match key.to_ascii_lowercase().as_str() {
            "match" => in_match = !rest.eq_ignore_ascii_case("all"),
            "include" => {
                for pattern in rest.split_whitespace() {
                    let pattern = pattern.trim_matches('"');
                    for file in included(base, pattern, &mut files.read)? {
                        scan(base, &file, in_match, depth + 1, files)?;
                    }
                }
            }
            key @ ("permitrootlogin" | "permitemptypasswords")
                if in_match && !rest.trim_matches('"').eq_ignore_ascii_case("no") =>
            {
                files
                    .conditional
                    .push(format!("{}: {key} {rest}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The `-f` and `-o` arguments of a listening server, from the title that it sets.
fn listener_options(title: &str) -> Vec<String> {
    let line = title.trim_start_matches("sshd: ");
    let line = line.split_once(" [listener]").map_or(line, |(a, _)| a);
    options(line.split([' ', '\0']).filter(|w| !w.is_empty()).skip(1))
}

fn options<'a>(mut words: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut options = Vec::new();
    while let Some(word) = words.next() {
        for flag in ["-f", "-o"] {
            if let Some(value) = word.strip_prefix(flag) {
                let value = if value.is_empty() {
                    words.next().unwrap_or_default()
                } else {
                    value
                };
                options.extend([flag.to_owned(), value.to_owned()]);
            }
        }
    }
    options
}

/// The arguments that the Debian units add at the next start, also for socket activation.
fn default_options(path: &Path) -> Result<Vec<String>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let value = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("SSHD_OPTS="))
        .next_back()
        .unwrap_or_default();
    Ok(options(value.trim_matches(['"', '\'']).split_whitespace()))
}

/// `sshd -T`. A server that never ran has no privilege separation directory, which a private
/// /run then provides.
fn sshd(args: &[&str]) -> Option<String> {
    if Path::new("/run/sshd").is_dir() {
        return command(SSHD, args);
    }
    let script = r#"mount -t tmpfs tmpfs /run && mkdir -m 0755 /run/sshd && exec "$0" "$@""#;
    let mut all = vec![
        "--mount",
        "--propagation",
        "private",
        "/bin/sh",
        "-c",
        script,
        SSHD,
    ];
    all.extend(args);
    command("/usr/bin/unshare", &all)
}

struct Server {
    options: Vec<String>,
    /// Seconds since the epoch at which it last read its configuration.
    loaded: Option<i64>,
}

/// Listening servers. None when the process list cannot be read.
fn servers() -> Option<Vec<Server>> {
    let boot: i64 = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())?;
    let ticks = i64::try_from(rustix::param::clock_ticks_per_second()).ok()?;
    // systemd records the reload, which keeps the process and its start time.
    let unit = command(
        "/usr/bin/systemctl",
        &[
            "show",
            "ssh.service",
            "--timestamp=unix",
            "-p",
            "MainPID,StateChangeTimestamp",
        ],
    )
    .unwrap_or_default();
    let property = |name: &str| unit.lines().find_map(|l| l.strip_prefix(name));
    let main = property("MainPID=");
    let changed: Option<i64> =
        property("StateChangeTimestamp=@").and_then(|value| value.parse().ok());
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .filter(|n| n.bytes().all(|c| c.is_ascii_digit()))
            .map(str::to_owned)
        else {
            continue;
        };
        // A process that ended since the listing is none.
        let Ok(title) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let title = String::from_utf8_lossy(&title);
        if !(title.starts_with("sshd: ") && title.contains("[listener]")) {
            continue;
        }
        let started = fs::read_to_string(entry.path().join("stat"))
            .ok()
            .and_then(|stat| {
                let fields = stat.rsplit_once(')')?.1;
                fields.split_whitespace().nth(19)?.parse::<i64>().ok()
            })
            .map(|start| boot + start / ticks.max(1));
        let reloaded = changed.filter(|_| main == Some(pid.as_str()));
        found.push(Server {
            options: listener_options(&title),
            loaded: started.map(|s| reloaded.map_or(s, |r| r.max(s))),
        });
    }
    Some(found)
}

/// An account that can log in, besides root.
fn account(passwd: &str) -> Option<&str> {
    passwd.lines().find_map(|line| {
        let fields: Vec<_> = line.split(':').collect();
        let uid: u32 = fields.get(2)?.parse().ok()?;
        let shell = fields.get(6)?;
        ((1000..65000).contains(&uid) && !shell.ends_with("nologin") && !shell.ends_with("false"))
            .then_some(fields[0])
    })
}

/// The two settings in the output of `sshd -T`, None when it did not run.
fn settings(output: Option<String>) -> Option<Vec<String>> {
    output.map(|text| {
        text.lines()
            .filter(|l| l.starts_with("permitrootlogin ") || l.starts_with("permitemptypasswords "))
            .map(String::from)
            .collect()
    })
}

/// `stale` is whether a listening server may still use an older configuration.
fn judge(
    probes: &[(String, Option<Vec<String>>)],
    conditional: Option<&[String]>,
    stale: Option<bool>,
) -> Verdict {
    let open = probes.iter().any(|(_, values)| {
        values.as_ref().is_some_and(|values| {
            !REQUIRED
                .iter()
                .all(|required| values.iter().any(|v| v == required))
        })
    });
    if open || conditional.is_some_and(|lines| !lines.is_empty()) {
        Verdict::Fail
    } else if probes.iter().any(|(_, values)| values.is_none())
        || conditional.is_none()
        || stale != Some(false)
    {
        Verdict::Unknown
    } else {
        Verdict::Pass
    }
}

pub fn check() -> (Verdict, Value) {
    if matches!(Path::new(SSHD).try_exists(), Ok(false)) {
        return (Verdict::NotApplicable, json!({"installed":false}));
    }
    let running = servers();
    let mut configurations: Vec<Vec<String>> = running
        .iter()
        .flatten()
        .map(|s| s.options.clone())
        .collect();
    // What a new start would read, besides what each listener was given.
    let next = default_options(Path::new("/etc/default/ssh"));
    let mut scanned = next.is_ok();
    configurations.push(next.unwrap_or_default());
    configurations.sort();
    configurations.dedup();
    let passwd = fs::read_to_string("/etc/passwd").ok();
    let mut users = vec!["root"];
    users.extend(passwd.as_deref().and_then(account));
    let mut probes = Vec::new();
    let mut files = Files::default();
    for options in &configurations {
        let mut base: Vec<&str> = vec!["-T"];
        base.extend(options.iter().map(String::as_str));
        let label = base.join(" ");
        probes.push((label.clone(), settings(sshd(&base))));
        for user in &users {
            let connection =
                format!("user={user},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22");
            let mut args = base.clone();
            args.extend(["-C", &connection]);
            probes.push((format!("{label} user={user}"), settings(sshd(&args))));
        }
        let config = options
            .windows(2)
            .find(|w| w[0] == "-f")
            .map_or(CONFIG, |w| w[1].as_str());
        scanned &= scan(
            Path::new(DIRECTORY),
            Path::new(config),
            false,
            0,
            &mut files,
        )
        .is_ok();
    }
    let changed = files
        .read
        .iter()
        .map(|path| fs::metadata(path).ok().map(|m| m.ctime()))
        .try_fold(0, |latest, time| time.map(|t| t.max(latest)));
    let stale = running.as_ref().and_then(|servers| {
        servers.iter().try_fold(false, |stale, server| {
            Some(stale || changed? > server.loaded?)
        })
    });
    let conditional = scanned.then_some(files.conditional.as_slice());
    let verdict = judge(&probes, conditional, stale);
    let effective: Vec<_> = probes
        .iter()
        .map(|(query, values)| json!({"query":query,"settings":values}))
        .collect();
    let evidence = json!({"effective":effective,"match_blocks":conditional,
        "listeners":running.as_ref().map(Vec::len),"configuration_newer_than_listener":stale});
    (verdict, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_blocks_are_read_through_includes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::create_dir(base.join("d")).unwrap();
        let config = base.join("sshd_config");
        fs::write(&config, "Include d/*.conf\nPermitRootLogin yes\n").unwrap();
        let found = || {
            let mut files = Files::default();
            scan(base, &config, false, 0, &mut files).map(|()| files.conditional)
        };
        // Outside a block sshd -T decides, which takes the first value.
        fs::write(base.join("d/a.conf"), "PermitRootLogin no\n").unwrap();
        assert!(found().unwrap().is_empty());
        for text in [
            "Match Address 10.0.0.0/8\n PermitRootLogin prohibit-password\n",
            "match user x\nPERMITEMPTYPASSWORDS=yes # note\n",
        ] {
            fs::write(base.join("d/a.conf"), text).unwrap();
            assert_eq!(found().unwrap().len(), 1, "{text}");
        }
        fs::write(base.join("d/a.conf"), "Match user x\nPermitRootLogin no\n").unwrap();
        assert!(found().unwrap().is_empty());
        fs::write(&config, "Match user x\nInclude d/?.conf\n").unwrap();
        assert!(found().is_err());
        fs::remove_file(&config).unwrap();
        assert!(found().is_err());
    }

    #[test]
    fn every_reading_is_needed_to_pass() {
        let good = || Some(REQUIRED.map(String::from).to_vec());
        let probe = |values| ("-T".to_owned(), values);
        let none: &[String] = &[];
        let line = ["x: permitrootlogin yes".to_owned()];
        let pass = judge(&[probe(good())], Some(none), Some(false));
        assert_eq!(pass, Verdict::Pass);
        let open = Some(vec!["permitrootlogin yes".to_owned()]);
        let mixed = [probe(good()), probe(open), probe(None)];
        assert_eq!(judge(&mixed, Some(none), Some(false)), Verdict::Fail);
        let block = judge(&[probe(good())], Some(&line), Some(false));
        assert_eq!(block, Verdict::Fail);
        for (probes, conditional, stale) in [
            ([probe(None)], Some(none), Some(false)),
            ([probe(good())], None, Some(false)),
            ([probe(good())], Some(none), Some(true)),
            ([probe(good())], Some(none), None),
        ] {
            assert_eq!(judge(&probes, conditional, stale), Verdict::Unknown);
        }
    }

    #[test]
    fn listener_arguments_and_accounts() {
        let title = "sshd: /usr/sbin/sshd -D -f /etc/ssh/other -oPermitRootLogin=yes [listener] 0 of 10-100 startups";
        assert_eq!(
            listener_options(title),
            ["-f", "/etc/ssh/other", "-o", "PermitRootLogin=yes"]
        );
        assert!(listener_options("sshd: /usr/sbin/sshd -D [listener] 0").is_empty());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ssh");
        assert!(default_options(&file).unwrap().is_empty());
        fs::write(
            &file,
            "# SSHD_OPTS=-x\nSSHD_OPTS=\"-o PermitRootLogin=yes\"\n",
        )
        .unwrap();
        assert_eq!(
            default_options(&file).unwrap(),
            ["-o", "PermitRootLogin=yes"]
        );
        assert!(default_options(dir.path()).is_err());
        let passwd = "root:x:0:0::/root:/bin/sh\nd:x:1:1::/:/usr/sbin/nologin\na:x:1000:1000::/home/a:/bin/bash\n";
        assert_eq!(account(passwd), Some("a"));
        assert!(matches("*.conf", "a.conf") && !matches("*.conf", "a.cfg"));
    }
}
