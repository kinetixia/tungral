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

const NAMES: [&str; 4] = [
    "tungral-manager",
    "tungral-desktop",
    "tungral-builder",
    "tungral-sandbox",
];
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
    / r,
    /** mrwklpix,
    capability,
    ptrace (read, readby, tracedby),
"#;

const STRICT: &str = r#"
    include <abstractions/base>
    / r,
    /{usr,etc,sys,proc,opt,boot}/** mr,
    /usr/{bin,sbin,lib,libexec,local/bin,local/libexec}/** pix,
    /{dev,run,var,tmp,home}/ r,
    /dev/{dri/**,snd/**,tty*,pts/*,shm/**,null,zero,urandom,random,fuse,kvm} rw,
    /run/** r,
    /run/user/[0-9]*/** rwkl,
    /sys/fs/cgroup/user.slice/** rw,
    owner /home/*/ r,
    owner /home/*/** mrwkl,
    owner /run/user/[0-9]*/ r,
    owner /proc/*/{oom_score_adj,comm,task/*/comm} rw,
    owner /{tmp,var/tmp}/** mrwkl,
    ptrace (read, readby, tracedby),
    capability setuid,
    capability setgid,
    capability sys_resource,
"#;

// Namespace setup under the file allowlist. The capabilities count only inside
// the user namespace, because the account holds none outside it.
const NAMESPACE: &str = r#"
    capability sys_admin,
    capability sys_chroot,
    capability setpcap,
    capability setfcap,
    capability net_admin,
    capability sys_ptrace,
    owner /proc/*/{uid_map,gid_map,setgroups} rw,
    /{newroot,oldroot}/{,**} rwkl,
    /* rwl,
    /*/ rw,
    /dev/{pts/,shm/,stdin,stdout,stderr,fd,core,ptmx,console,full} rwl,
"#;

// The program and the project of the native backend, and the root directory
// that runsc builds. File permissions still protect the root account's own /root.
const RUNTIME: &str = r#"
    /runner rix,
    /work/ r,
    /work/** rwkl,
    /work/** ix,
    /proc/fs/{,**} rwkl,
    /root/{,**} mrwkl,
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
    priority=10 /usr/bin/{sudo,pkexec,su,passwd,chsh,crontab,fusermount3} rPUx,
"#,
        );
        if name == "tungral-manager" {
            // The session bus writes a permission query here before forwarding
            // messages on kernels with AppArmor D-Bus mediation. This interface
            // cannot load, replace or remove profiles.
            text.push_str("    priority=10 /sys/kernel/security/apparmor/.access rw,\n");
        }
        // A service with NoNewPrivileges can add a label, but cannot
        // discard its existing one. Keep PipeWire enforcing during trials.
        text.push_str(&format!(
            "    priority=10 /usr/bin/pipewire rPix -> \"{name}//&tungral-pipewire\",\n"
        ));
        if matches!(name, "tungral-builder" | "tungral-sandbox") {
            text.push_str("    mount,\n    umount,\n    pivot_root,\n");
            if strict {
                text.push_str(NAMESPACE);
            }
            if name == "tungral-sandbox" {
                // bubblewrap --disable-userns lowers this namespace-local limit.
                text.push_str("    priority=20 /proc/sys/user/max_user_namespaces w,\n");
                if strict {
                    text.push_str(RUNTIME);
                }
            }
            text.push_str("    priority=10 /usr/bin/{bwrap,unshare} rix,\n");
            text.push_str("    priority=10 /usr/local/bin/{tungral-sandbox,runsc} rix,\n");
        } else {
            text.push_str("    priority=10 /usr/bin/bwrap rPx -> tungral-builder,\n");
            text.push_str(
                "    priority=10 /usr/local/bin/tungral-sandbox rPx -> tungral-sandbox,\n",
            );
            if enforce {
                // libfuse first tries mount(2) itself. The kernel's capability
                // check must be able to return EPERM so it can invoke fusermount3.
                // Other mounts stay denied by default.
                text.push_str("    audit mount fstype=fuse options=(rw,nosuid,nodev) -> /{home/*,run/user/[0-9]*}/**,\n    audit deny umount,\n");
            } else {
                text.push_str("    audit mount,\n    audit umount,\n");
            }
        }
        // systrap inspects only its own sandbox peers. The system BPF LSM
        // independently controls attach and can still require KVM.
        if name == "tungral-sandbox" {
            text.push_str("    ptrace (trace) peer=tungral-sandbox,\n");
        } else if enforce {
            text.push_str("    audit deny ptrace (trace),\n");
        } else {
            text.push_str("    audit ptrace (trace),\n");
        }
        // Explicit deny rules still deny in complain mode. Audit instead.
        for rule in [
            "/{etc,usr,boot,opt,sys/kernel,proc/sys}/** wkl",
            "/var/lib/tungral{,/**} wkl",
            "/dev/tpm* rw",
            "/{tmp,var/tmp,dev/shm,home/*/Downloads}/** x",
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
    if modes.iter().any(|m| *m != modes[0]) {
        return Ok("partial".into());
    }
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
        // A profile cleanup may already have removed part of the set.
        let list = fs::read_to_string(PROFILES)?;
        for name in NAMES {
            if mode(&list, name).is_some() {
                parser(&format!("profile {name} {{\n}}\n"), "-R")?;
            }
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

fn state(kernel: &str, drop_in: bool, enforcing: bool, files_ok: bool) -> &str {
    let expected = if !drop_in {
        "absent"
    } else if enforcing {
        "enforce"
    } else {
        "complain"
    };
    if files_ok && kernel == expected {
        kernel
    } else if !drop_in && kernel == "unknown" && files_ok {
        "unknown"
    } else {
        "degraded"
    }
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
            if NAMES.iter().any(|name| {
                label
                    .split("//&")
                    .any(|part| part.split_whitespace().next() == Some(name))
            }) {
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
    let kernel = live().unwrap_or_else(|_| "unknown".into());
    let drop_in = Path::new(UNIT).try_exists().unwrap_or(true);
    let enforcing = Path::new(LOCK).try_exists().unwrap_or(true);
    let files_ok = if drop_in {
        fs::read_to_string(UNIT).is_ok_and(|s| s == DROP)
            && fs::read_to_string(MODE).is_ok_and(|s| matches!(s.as_str(), "general" | "strict"))
    } else {
        !enforcing && !Path::new(MODE).exists()
    };
    json!({"state":state(&kernel, drop_in, enforcing, files_ok), "kernel":kernel,
           "user_manager_drop_in":drop_in,"labelled_sample":labelled,"other_labels_sample":uncovered,"unreadable":unknown})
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
    if matches!(args.action.as_str(), "complain" | "enforce") {
        eprintln!(
            "This affects every new user manager. Keep a separate console. Inherited NoNewPrivileges can prevent profile transitions and privileged tools such as sudo, su and fusermount3."
        );
    }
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
    fn missing_profiles_with_a_drop_in_are_degraded() {
        for kernel in ["absent", "partial", "unknown", "complain"] {
            assert_eq!(state(kernel, true, true, true), "degraded");
        }
        assert_eq!(state("absent", false, false, true), "absent");
        assert_eq!(state("enforce", true, true, true), "enforce");
        assert_eq!(state("complain", true, false, true), "complain");
    }
    #[test]
    fn only_the_manager_gets_the_session_bus_query_exception() {
        for strict in [false, true] {
            let policy = source(strict, true);
            let (manager, others) = policy.split_once("profile tungral-desktop").unwrap();
            let query = "priority=10 /sys/kernel/security/apparmor/.access rw,";
            assert!(manager.contains(query));
            assert!(!others.contains("/sys/kernel/security/apparmor/"));
            assert_eq!(
                policy
                    .matches("audit deny /{etc,usr,boot,opt,sys/kernel,proc/sys}/** wkl,")
                    .count(),
                NAMES.len()
            );
        }
    }

    #[test]
    fn trial_has_no_explicit_denials() {
        for strict in [true, false] {
            let trial = source(strict, false);
            assert!(!trial.contains(" deny "));
            let enforce = source(strict, true);
            let manager = enforce.split("profile tungral-desktop").next().unwrap();
            assert!(
                manager.contains(
                    "mount fstype=fuse options=(rw,nosuid,nodev) -> /{home/*,run/user/[0-9]*}/**,"
                ) && !manager.contains("    mount,")
            );
            assert!(
                manager.contains("deny ptrace")
                    && manager.contains("tungral-manager//&tungral-pipewire")
            );
            assert_eq!(enforce.matches("pivot_root,").count(), 2);
            assert_eq!(enforce.contains("/** mrwklpix"), !strict);
        }
    }
}
