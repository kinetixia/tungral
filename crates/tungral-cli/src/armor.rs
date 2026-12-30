// SPDX-License-Identifier: MPL-2.0
//! Opt-in runtime labels. Never restart a user manager from its own session.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{fs, io::Write, os::unix::process::CommandExt, path::Path, process::Command};
use tungral_kernel::{
    apparmor::{PROFILES, mode},
    deployment::managed,
    selected,
};

const NAMES: [&str; 3] = ["tungral-manager", "tungral-desktop", "tungral-builder"];
const UNIT: &str = "/run/systemd/system/user@.service.d/65-tungral-armor.conf";
const MODE: &str = "/run/tungral-session-mode";
const LOCK: &str = "/run/tungral-session-enforce";
const DROP: &str = "[Service]\nAppArmorProfile=tungral-manager\n";

#[derive(clap::Args)]
pub struct Args {
    #[arg(value_parser=["complain","enforce","status","rollback","desktop"])]
    action: String,
    #[arg(long)]
    commit: bool,
    /// Desktop command after --, launched by the login account.
    #[arg(last = true)]
    command: Vec<String>,
}

const GENERAL: &str = r#"
    /** mrwklpix,
    capability,
    ptrace,
"#;

const STRICT: &str = r#"
    include <abstractions/base>
    / r,
    /{usr,etc,sys,proc,opt,boot}/** mr,
    /usr/{bin,sbin,lib,libexec,local/bin,local/libexec}/** pix,
    /{dev,run,var,tmp,home}/ r,
    /dev/{dri/**,snd/**,tty*,pts/*,shm/**,null,zero,urandom,random} rw,
    /run/** r,
    /run/user/[0-9]*/** rwkl,
    /sys/fs/cgroup/user.slice/** rw,
    owner /home/*/** mrwkl,
    owner /{tmp,var/tmp}/** mrwkl,
    ptrace (read, readby, tracedby),
    capability setuid,
    capability setgid,
    capability sys_resource,
"#;

fn source(strict: bool, enforce: bool) -> String {
    let mut text = String::from("abi <abi/4.0>,\ninclude <tunables/global>\n");
    for name in NAMES {
        let flags = if enforce {
            "attach_disconnected"
        } else {
            "attach_disconnected,complain"
        };
        text.push_str(&format!("profile {name} flags=({flags}) {{\n"));
        text.push_str(if strict { STRICT } else { GENERAL });
        text.push_str(
            r#"
    network,
    dbus,
    signal,
    unix,
    userns,
    priority=10 /usr/bin/{sudo,pkexec} rPUx,
"#,
        );
        if name == "tungral-builder" {
            text.push_str("    mount,\n    umount,\n");
        } else {
            text.push_str("    priority=10 /usr/bin/bwrap rPx -> tungral-builder,\n");
            if enforce {
                text.push_str("    audit deny mount,\n    audit deny umount,\n");
            } else {
                text.push_str("    audit mount,\n    audit umount,\n");
            }
        }
        // Explicit deny rules still deny in complain mode. Audit instead.
        for rule in [
            "/{etc,usr,boot,opt,sys/kernel,proc/sys}/** wkl",
            "/var/lib/tungral{,/**} wkl",
            "/dev/tpm* rw",
            "/{tmp,var/tmp,dev/shm,home/*/Downloads}/** x",
            "ptrace (trace)",
        ] {
            if enforce {
                text.push_str(&format!("    audit deny {rule},\n"));
            } else {
                let allow = rule.replace(" x", " pix");
                text.push_str(&format!("    priority=5 audit {allow},\n"));
            }
        }
        text.push_str("}\n");
    }
    text
}

fn live() -> Result<String> {
    let list = fs::read_to_string(PROFILES)?;
    let modes = NAMES.map(|n| mode(&list, n));
    ensure!(
        modes.iter().all(|m| *m == modes[0]),
        "Partial or conflicting AppArmor session profiles"
    );
    Ok(modes[0].unwrap_or("absent").to_owned())
}

fn parser(data: &str, flag: &str) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in("/run")?;
    file.write_all(data.as_bytes())?;
    ensure!(
        Command::new("/usr/sbin/apparmor_parser")
            .args(["-T", flag])
            .arg(file.path())
            .status()?
            .success(),
        "AppArmor parser failed"
    );
    Ok(())
}

fn reload() -> Result<()> {
    let removing = !Path::new(UNIT).try_exists()?;
    let enforce = Path::new(LOCK).try_exists()?;
    let strict = !removing && fs::read_to_string(MODE)? == "strict";
    if removing {
        if live()? != "absent" {
            parser(&source(false, false), "-R")?;
        }
    } else {
        parser(&source(strict, enforce), "-r")?;
    }
    ensure!(
        Command::new("/usr/bin/systemctl")
            .arg("daemon-reload")
            .status()?
            .success(),
        "Cannot reload systemd"
    );
    let expected = if removing {
        "absent"
    } else if enforce {
        "enforce"
    } else {
        "complain"
    };
    ensure!(live()? == expected, "Unexpected kernel profile mode");
    Ok(())
}

pub fn status() -> Value {
    let mut labelled = Vec::new();
    let mut uncovered = Vec::new();
    let mut unknown = 0;
    if let Ok(proc) = fs::read_dir("/proc") {
        for entry in proc.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|v| v.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(group) = fs::read_to_string(entry.path().join("cgroup")) else {
                unknown += 1;
                continue;
            };
            if !group.contains("/user.slice/user-") {
                continue;
            }
            let Ok(label) = fs::read_to_string(entry.path().join("attr/apparmor/current")) else {
                unknown += 1;
                continue;
            };
            if NAMES
                .iter()
                .any(|name| label.split_whitespace().next() == Some(name))
            {
                if labelled.len() < 64 {
                    labelled.push(pid);
                }
            } else if uncovered.len() < 64 {
                uncovered.push(pid);
            }
        }
    } else {
        unknown += 1;
    }
    json!({"kernel":live().unwrap_or_else(|_|"unknown".into()),"labelled_sample":labelled,"other_labels_sample":uncovered,"unreadable":unknown})
}

pub fn run(args: Args) -> Result<()> {
    if args.action == "desktop" {
        ensure!(
            !args.commit && !rustix::process::geteuid().is_root(),
            "Start a desktop as the login account"
        );
        let binary = args
            .command
            .first()
            .context("Specify an absolute desktop command after --")?;
        ensure!(Path::new(binary).is_absolute(), "Use an absolute command");
        return Err(Command::new("/usr/bin/aa-exec")
            .args(["-i", "-p", NAMES[1], "--"])
            .args(args.command)
            .exec()
            .into());
    }
    ensure!(args.command.is_empty(), "Only desktop accepts a command");
    if args.action == "status" {
        ensure!(!args.commit, "Status is read only");
    } else if !args.commit {
        println!(
            "Preview. {} the runtime AppArmor session policy with --commit. Existing managers are never restarted.",
            args.action
        );
    } else {
        crate::local::admin()?;
        let current = live()?;
        let strict = args.action != "rollback" && selected(None)?.name == "tinfoil-max";
        let preset = if strict { "strict" } else { "general" };
        let mut files = vec![(UNIT.into(), DROP.into()), (MODE.into(), preset.into())];
        let flag = (LOCK.into(), "enforce".into());
        match args.action.as_str() {
            "complain" => {
                ensure!(
                    current == "absent"
                        && !Path::new(UNIT).try_exists()?
                        && !Path::new(LOCK).try_exists()?
                        && !Path::new(MODE).try_exists()?,
                    "Existing session labels or configuration. Review before changing"
                );
                parser(&source(strict, false), "-Q")?;
            }
            "enforce" => {
                ensure!(
                    current == "complain"
                        && fs::read_to_string(UNIT)? == DROP
                        && fs::read_to_string(MODE)? == preset
                        && !Path::new(LOCK).try_exists()?,
                    "Run the complain trial under the same preset first"
                );
                parser(&source(strict, true), "-Q")?;
                files = vec![flag];
            }
            "rollback" => {
                let saved = fs::read_to_string(MODE)?;
                ensure!(
                    matches!(saved.as_str(), "general" | "strict")
                        && fs::read_to_string(UNIT)? == DROP,
                    "Unexpected session policy"
                );
                files[1].1 = saved;
                files.push(flag);
            }
            _ => bail!("Invalid operation"),
        }
        managed::exact("session-armor", &files, args.action != "rollback", reload)?;
    }
    println!("{}", status());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trial_has_no_explicit_denials() {
        for strict in [true, false] {
            let trial = source(strict, false);
            assert!(!trial.contains(" deny "));
            let enforce = source(strict, true);
            assert!(enforce.contains("deny mount,") && enforce.contains("deny ptrace"));
            assert_eq!(enforce.contains("/** mrwklpix"), !strict);
        }
    }
}
