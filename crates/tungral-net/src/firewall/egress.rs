// SPDX-License-Identifier: MPL-2.0
//! An additional output hook. It cannot accept a packet refused by the base firewall.
use super::{listing, nft, trial};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{fs, net::IpAddr, os::unix::fs::MetadataExt, path::Path, process::Command};
use tungral_kernel::deployment::history;

const SLICE: &str = "tungralnet.slice";
const GROUP: &str = "/sys/fs/cgroup/tungralnet.slice";
const TABLE: &str = "tungral_egress";
pub(super) const REMOVE: &str = "destroy table inet tungral_egress\n";

fn resolver(text: &str) -> Result<IpAddr> {
    let mut found = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let address: IpAddr = fields.next().context("Missing nameserver")?.parse()?;
        ensure!(
            address.is_loopback(),
            "Configure a local DNS stub such as Unbound or systemd-resolved first"
        );
        ensure!(
            found.is_none_or(|v| v == address),
            "Use a single local DNS stub"
        );
        found = Some(address);
    }
    found.context("No resolver. Configure a loopback nameserver first")
}

fn account(uid: u32) -> Result<()> {
    ensure!(
        uid >= 1000
            && uid != 65534
            && fs::read_to_string("/etc/passwd")?.lines().any(|line| {
                let f: Vec<_> = line.split(':').collect();
                f.len() == 7 && f[2].parse::<u32>() == Ok(uid) && f[5].starts_with("/home/")
            }),
        "Select a local desktop UID"
    );
    Ok(())
}

fn slice() -> Result<u64> {
    let meta = fs::metadata(GROUP)?;
    let procs = fs::metadata(format!("{GROUP}/cgroup.procs"))?;
    ensure!(
        meta.is_dir()
            && meta.uid() == 0
            && procs.uid() == 0
            && (meta.mode() | procs.mode()) & 0o022 == 0,
        "Unsafe network slice"
    );
    Ok(meta.ino())
}

fn start_slice() -> Result<()> {
    ensure!(
        Command::new("/usr/bin/systemctl")
            .args(["start", SLICE])
            .status()?
            .success(),
        "Cannot start the system network slice"
    );
    slice()?;
    Ok(())
}

fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

fn rules(uid: u32, ino: u64, ip: IpAddr) -> String {
    let family = family(ip);
    format!(
        r#"table inet tungral_egress {{
    chain uid_{uid}_{ino} {{
        type filter hook output priority filter + 10; policy accept;
        meta skuid {uid} {family} daddr {ip} udp dport 53 accept
        meta skuid {uid} {family} daddr {ip} tcp dport 53 accept
        meta skuid {uid} socket cgroupv2 level 1 "tungralnet.slice" tcp dport {{ 80, 443 }} accept
        meta skuid {uid} counter drop
    }}
}}
"#
    )
}

fn expected(uid: u32, ip: IpAddr) -> Vec<Value> {
    let user = json!({"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":uid}});
    let dns = json!({"match":{"op":"==","left":{"payload":{"protocol":family(ip),"field":"daddr"}},"right":ip}});
    let port = |proto: &str, n: Value| json!({"match":{"op":"==","left":{"payload":{"protocol":proto,"field":"dport"}},"right":n}});
    let group = json!({"match":{"op":"==","left":{"socket":{"key":"cgroupv2"}},"right":SLICE}});
    vec![
        json!([user,dns,port("udp",json!(53)),{"accept":null}]),
        json!([user,dns,port("tcp",json!(53)),{"accept":null}]),
        json!([user,group,port("tcp",json!({"set":[80,443]})),{"accept":null}]),
        json!([user,{"counter":null},{"drop":null}]),
    ]
}

fn exists() -> Result<bool> {
    let all = listing(&["list", "tables"])?;
    Ok(all["nftables"]
        .as_array()
        .context("No nftables listing")?
        .iter()
        .any(|t| t["table"]["family"] == "inet" && t["table"]["name"] == TABLE))
}

fn inspect() -> Result<(u32, u64, bool)> {
    let table = listing(&["list", "table", "inet", TABLE])?;
    let rows = table["nftables"].as_array().context("No nftables data")?;
    let chain = rows
        .iter()
        .find_map(|v| v.get("chain"))
        .context("Missing egress chain")?;
    let (owner, id) = chain["name"]
        .as_str()
        .and_then(|s| s.strip_prefix("uid_"))
        .and_then(|s| s.split_once('_'))
        .context("Foreign egress table")?;
    let uid = owner.parse::<u32>()?;
    let ino = id.parse::<u64>()?;
    ensure!(
        rows.len() == 7
            && chain["hook"] == "output"
            && chain["prio"] == 10
            && chain["policy"] == "accept",
        "Changed egress table"
    );
    let mut expr: Vec<_> = rows
        .iter()
        .filter_map(|r| r.get("rule").map(|v| v["expr"].clone()))
        .collect();
    ensure!(
        expr.len() == 4 && expr[3][1]["counter"]["packets"].is_u64(),
        "Missing egress drop counter"
    );
    expr[3][1]["counter"] = Value::Null;
    let ip: IpAddr = expr[0][1]["match"]["right"]
        .as_str()
        .context("Missing resolver")?
        .parse()?;
    let stale = slice().ok() != Some(ino);
    // nft cannot always print the old cgroup name once the slice has gone.
    if stale && expr[2][1]["match"]["left"]["socket"]["key"] == "cgroupv2" {
        expr[2][1]["match"]["right"] = json!(SLICE);
    }
    ensure!(
        ip.is_loopback() && expr == expected(uid, ip),
        "Changed egress rules. Refusing to edit"
    );
    Ok((
        uid,
        ino,
        !stale
            && resolver(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default()).ok()
                == Some(ip),
    ))
}

pub fn status() -> Value {
    if matches!(exists(), Ok(false)) {
        return json!({"state":"off"});
    }
    match inspect() {
        Ok((uid, id, ok)) => {
            json!({"state":if ok{"loaded"}else{"degraded"},"uid":uid,"slice_inode":id,"scope":"host sockets of one UID"})
        }
        Err(_) => json!({"state":"unknown"}),
    }
}

pub(super) fn verified(uid: u32) -> Option<bool> {
    inspect()
        .ok()
        .map(|(owner, _, ready)| uid == owner && ready)
}

pub(super) fn prepare(uid: u32) -> Result<()> {
    account(uid)?;
    ensure!(
        !exists()?,
        "An egress policy already exists. Review it before changing"
    );
    resolver(&fs::read_to_string("/etc/resolv.conf")?)?;
    ensure!(
        super::table_loaded().map_err(anyhow::Error::msg)?,
        "Load and verify the base Tungral firewall first"
    );
    ensure!(
        super::remote::caller().is_none(),
        "Start an egress trial at a local console"
    );
    Ok(())
}

pub(super) fn apply(uid: u32, replace: bool) -> Result<()> {
    let ip = resolver(&fs::read_to_string("/etc/resolv.conf")?)?;
    start_slice()?;
    let mut input = if replace {
        REMOVE.to_owned()
    } else {
        String::new()
    };
    input.push_str(&rules(uid, slice()?, ip));
    nft(&input, true)?;
    nft(&input, false)?;
    ensure!(
        verified(uid) == Some(true),
        "Cannot verify egress rule. Review the active table"
    );
    Ok(())
}

pub(super) fn remove() -> Result<()> {
    if exists()? {
        inspect()?;
        nft(REMOVE, false)?;
    }
    Ok(())
}

pub fn preview(uid: u32) -> Result<()> {
    account(uid)?;
    let ip = resolver(&fs::read_to_string("/etc/resolv.conf")?)?;
    println!(
        "Preview for one user. Only a privileged browser service may use web ports. Local DNS stays available. A zero inode means the slice has not started.\n{}",
        rules(uid, slice().unwrap_or(0), ip)
    );
    Ok(())
}

pub fn start(uid: u32, minutes: u8) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root() && (1..=60).contains(&minutes),
        "A privileged, timed trial is required"
    );
    trial::program(uid, minutes)
}

pub fn manage(action: &str, commit: bool) -> Result<()> {
    if action == "status" {
        ensure!(!commit, "Status is read only");
        println!("{}", status());
        return Ok(());
    }
    if !commit {
        println!(
            "Preview. Use --commit to {action} under the active egress policy. {}",
            status()
        );
        return Ok(());
    }
    ensure!(
        rustix::process::geteuid().is_root(),
        "Administrator privileges required"
    );
    history::recorded(
        "egress",
        &[action.to_owned()],
        || {
            let _lock = trial::exclude().context("A firewall change is in progress")?;
            ensure!(!trial::pending()?, "End the firewall trial first");
            let (uid, _, ready) = inspect()?;
            match action {
                "rollback" => remove(),
                "refresh" => apply(uid, true),
                "firefox" | "chromium" if ready => launch(uid, action),
                _ => bail!("Review the egress policy and refresh its cgroup binding first"),
            }
        },
        || {
            if action == "rollback" {
                exists().ok().map(|b| !b)
            } else {
                Some(status()["state"] == "loaded")
            }
        },
    )
}

fn launch(uid: u32, choice: &str) -> Result<()> {
    account(uid)?;
    let path = match choice {
        "firefox" => "/usr/lib/firefox-esr/firefox-esr",
        "chromium" => "/usr/lib/chromium/chromium",
        _ => bail!("Unsupported program"),
    };
    let binary = Path::new(path);
    for p in binary.ancestors() {
        let m = p.symlink_metadata()?;
        ensure!(
            m.uid() == 0
                && m.mode() & 0o022 == 0
                && if p == binary {
                    m.is_file() && m.mode() & 0o111 != 0
                } else {
                    m.is_dir()
                },
            "Untrusted browser path"
        );
    }
    let status = Command::new("/usr/bin/systemd-run")
        .args([
            "--system",
            "--collect",
            "--service-type=exec",
            "--expand-environment=no",
            "--slice=tungralnet.slice",
            "-p",
            "Delegate=no",
            "-p",
            "LimitCORE=0",
            "-p",
            "PrivateTmp=yes",
        ])
        .arg(format!("--uid={uid}"))
        .arg(format!("--setenv=XDG_RUNTIME_DIR=/run/user/{uid}"))
        .args([
            "--setenv=WAYLAND_DISPLAY=wayland-0",
            "--setenv=MOZ_ENABLE_WAYLAND=1",
            "--",
            path,
        ])
        .arg(if choice == "firefox" {
            "--no-remote"
        } else {
            "--ozone-platform=wayland"
        })
        .status()?;
    ensure!(status.success(), "Browser service failed to start");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_local_stub_is_accepted() {
        assert!(resolver("nameserver 127.0.0.53\nnameserver 192.0.2.1").is_err());
        assert!(resolver("").is_err());
        let ip = resolver("nameserver ::1").unwrap();
        let text = rules(1053, 39, ip);
        assert!(
            text.contains("ip6 daddr ::1")
                && text.contains("level 1")
                && text.contains("meta skuid 1053 counter drop")
        );
        assert!(launch(0, "/bin/sh").is_err());
    }
}
