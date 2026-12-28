// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("Linux x86_64 is required");

use anyhow::{Context, Result, ensure};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};
use tungral_kernel::{Backend, Profile, selected};

#[derive(clap::Args)]
pub struct Run {
    #[arg(long)]
    profile: Option<String>,
    /// Mount a read-only directory at /work.
    #[arg(long)]
    project: Option<PathBuf>,
    #[arg(last=true,required=true,num_args=1..)]
    command: Vec<String>,
}

fn allow_tcp(family: i32) -> Result<SeccompRule> {
    use SeccompCmpArgLen::Dword;
    use SeccompCmpOp::{Eq, MaskedEq};
    Ok(SeccompRule::new(vec![
        SeccompCondition::new(0, Dword, Eq, family as u64)?,
        SeccompCondition::new(1, Dword, MaskedEq(15), libc::SOCK_STREAM as u64)?,
        SeccompCondition::new(2, Dword, Eq, 0)?,
    ])?)
}

pub fn filter(tcp: bool) -> Result<BpfProgram> {
    use libc::*;
    let calls = [
        SYS_read,
        SYS_write,
        SYS_readv,
        SYS_writev,
        SYS_pread64,
        SYS_pwrite64,
        SYS_close,
        SYS_close_range,
        SYS_fcntl,
        SYS_dup,
        SYS_dup2,
        SYS_dup3,
        SYS_lseek,
        SYS_stat,
        SYS_lstat,
        SYS_newfstatat,
        SYS_fstat,
        SYS_statx,
        SYS_access,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_open,
        SYS_openat,
        SYS_getdents64,
        SYS_readlink,
        SYS_readlinkat,
        SYS_chdir,
        SYS_getcwd,
        SYS_mkdir,
        SYS_mkdirat,
        SYS_rmdir,
        SYS_unlink,
        SYS_unlinkat,
        SYS_rename,
        SYS_renameat,
        SYS_renameat2,
        SYS_ftruncate,
        SYS_fsync,
        SYS_umask,
        SYS_mmap,
        SYS_mremap,
        SYS_mprotect,
        SYS_munmap,
        SYS_madvise,
        SYS_brk,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_futex,
        SYS_arch_prctl,
        SYS_set_tid_address,
        SYS_set_robust_list,
        SYS_rseq,
        SYS_prlimit64,
        SYS_clock_gettime,
        SYS_clock_nanosleep,
        SYS_nanosleep,
        SYS_gettimeofday,
        SYS_times,
        SYS_getpid,
        SYS_getppid,
        SYS_gettid,
        SYS_getuid,
        SYS_getgid,
        SYS_geteuid,
        SYS_getegid,
        SYS_getgroups,
        SYS_getpgrp,
        SYS_getrandom,
        SYS_uname,
        SYS_sched_getaffinity,
        SYS_poll,
        SYS_ppoll,
        SYS_pipe2,
        SYS_execve,
        SYS_exit,
        SYS_exit_group,
    ];
    let mut rules: BTreeMap<_, _> = calls.into_iter().map(|n| (n, vec![])).collect();
    if tcp {
        rules.insert(SYS_socket, vec![allow_tcp(AF_INET)?, allow_tcp(AF_INET6)?]);
        rules.insert(SYS_connect, vec![]);
    }
    Ok(SeccompFilter::new(
        rules,
        SeccompAction::Errno(EPERM as u32),
        SeccompAction::Allow,
        "x86_64".try_into()?,
    )?
    .try_into()?)
}

pub fn confine(profile: &Profile, cmd: &[String]) -> Result<()> {
    ensure!(!cmd.is_empty(), "Missing program");
    let abi = ABI::V6;
    let fs = AccessFs::from_all(abi);
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs)?
        .handle_access(AccessNet::from_all(abi))?
        .scope(Scope::AbstractUnixSocket | Scope::Signal)?
        .create()?;
    for dir in ["/usr", "/work"] {
        rules = rules.add_rule(PathBeneath::new(
            PathFd::new(dir)?,
            AccessFs::from_read(abi),
        ))?;
    }
    rules = rules.add_rule(PathBeneath::new(
        PathFd::new("/tmp")?,
        fs & !AccessFs::Execute,
    ))?;
    rules = rules.add_rule(PathBeneath::new(
        PathFd::new("/dev/null")?,
        AccessFs::ReadFile | AccessFs::WriteFile,
    ))?;
    for port in &profile.tcp_connect {
        rules = rules.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
    }
    let bpf = filter(!profile.tcp_connect.is_empty())?;
    let status = rules.restrict_self()?;
    ensure!(
        status.ruleset == RulesetStatus::FullyEnforced && status.no_new_privs,
        "Full Landlock ABI 6 support is required"
    );
    seccompiler::apply_filter(&bpf)?;
    Err(Command::new(&cmd[0]).args(&cmd[1..]).exec().into())
}

fn scope(p: &Profile) -> Command {
    let mut c = Command::new("/usr/bin/systemd-run");
    c.args([
        "--user",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        "--expand-environment=no",
        "-p",
        "NoNewPrivileges=yes",
        "-p",
        "MemorySwapMax=0",
        "-p",
        "LimitCORE=0",
        "-p",
        "LockPersonality=yes",
        "-p",
        &format!("MemoryMax={}M", p.memory_mib),
        "-p",
        &format!("TasksMax={}", p.tasks),
        "--",
    ]);
    c
}

fn native(p: &Profile, project: Option<&Path>, cmd: &[String]) -> Result<Command> {
    let runner = std::env::current_exe()?.with_file_name("tungral-sandbox");
    let mut c = scope(p);
    c.args([
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
    ])
    .arg(runner)
    .arg("/runner");
    if let Some(dir) = project {
        c.arg("--ro-bind").arg(dir).arg("/work");
    } else {
        c.args(["--dir", "/work"]);
    }
    c.args([
        "--chdir", "/work", "--", "/runner", "confine", &p.name, "--",
    ])
    .args(cmd);
    Ok(c)
}

fn gvisor(p: &Profile, project: Option<&Path>, cmd: &[String], bundle: &Path) -> Result<Command> {
    use serde_json::json;
    let root = bundle.join("rootfs");
    for dir in ["usr", "dev", "tmp", "proc", "work"] {
        fs::create_dir_all(root.join(dir))?;
    }
    for dir in ["bin", "lib", "lib64"] {
        std::os::unix::fs::symlink(format!("usr/{dir}"), root.join(dir))?;
    }
    let mut mounts = vec![
        json!({"destination":"/usr","source":"/usr","type":"bind","options":["bind","ro","nodev","nosuid"]}),
        json!({"destination":"/proc","type":"proc","source":"proc"}),
        json!({"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","noexec","mode=1777"]}),
    ];
    if let Some(path) = project {
        mounts.push(json!({"destination":"/work","type":"bind","source":path,"options":["bind","ro","nosuid","nodev"]}));
    }
    let config = json!({
        "ociVersion":"1.0.2","root":{"path":"rootfs","readonly":true},"mounts":mounts,
        "process":{"args":cmd,"cwd":"/work","env":["PATH=/usr/bin","HOME=/tmp"],
        "user":{"uid":65534,"gid":65534},"noNewPrivileges":true,"capabilities":{}},
        "linux":{"resources":{"memory":{"limit":u64::from(p.memory_mib)*1024*1024},"pids":{"limit":p.tasks}},
        "namespaces":[{"type":"pid"},{"type":"mount"},{"type":"ipc"},{"type":"uts"},{"type":"network"}]}
    });
    fs::write(bundle.join("config.json"), serde_json::to_vec(&config)?)?;
    let mut c = scope(p);
    c.arg("/usr/local/bin/runsc")
        .arg("--root")
        .arg(bundle.join("state"))
        .args([
            "--rootless",
            "--network=none",
            "--platform=systrap",
            "run",
            "--bundle",
        ])
        .arg(bundle)
        .arg("tungral");
    Ok(c)
}

pub fn run(args: Run) -> Result<()> {
    ensure!(
        Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        "cgroup v2 is required"
    );
    let p = selected(args.profile.as_deref())?;
    let dir = args.project.map(fs::canonicalize).transpose()?;
    if let Some(path) = &dir {
        ensure!(
            path.is_dir() && path.parent().is_some(),
            "Invalid project directory"
        );
    }
    let bundle = tempfile::tempdir()?;
    let mut command = match p.backend {
        Backend::Native => native(&p, dir.as_deref(), &args.command)?,
        Backend::Gvisor => gvisor(&p, dir.as_deref(), &args.command, bundle.path())?,
    };
    let status = command.status().context("Cannot launch the sandbox")?;
    ensure!(
        status.success(),
        "Sandbox or child process failed ({status})"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_is_data() {
        let p = selected(Some("balanced")).unwrap();
        let c = native(&p, None, &["--share-net".into()]).unwrap();
        let a: Vec<_> = c.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(a.contains(&"--unshare-all") && a.contains(&"--disable-userns"));
        assert!(a.ends_with(&["confine", "balanced", "--", "--share-net"]));
        assert!(filter(true).unwrap().len() > filter(false).unwrap().len());
    }
    #[test]
    #[ignore = "Requires runsc and user namespaces"]
    fn runsc_smoke() {
        let dir = tempfile::tempdir().unwrap();
        let p = selected(Some("developer")).unwrap();
        let c = gvisor(&p, None, &["/usr/bin/echo".into(), "ok".into()], dir.path()).unwrap();
        let runsc = std::env::var("RUNSC").unwrap_or_else(|_| "/usr/local/bin/runsc".into());
        let out = Command::new(runsc)
            .args(c.get_args().skip_while(|a| *a != "--root"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"ok\n");
    }

    #[test]
    fn isolated_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let p = selected(Some("tinfoil-max")).unwrap();
        let c = gvisor(&p, None, &["/bin/true".into()], dir.path()).unwrap();
        assert!(c.get_args().any(|a| a == "--network=none"));
        let spec: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("config.json")).unwrap()).unwrap();
        assert_eq!(spec["root"]["readonly"], true);
        assert_eq!(spec["process"]["noNewPrivileges"], true);
    }
}
