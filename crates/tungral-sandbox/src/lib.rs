// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("Linux x86_64 is required");

mod bundle;
mod check;
mod outcome;
mod project;
mod relay;
mod runsc;
mod supervise;
pub use check::check;
pub use supervise::{Supervise, supervise};

use anyhow::{Context, Result, bail, ensure};
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};
use signal_hook::{
    consts::signal::{SIGCHLD, SIGPIPE},
    flag, low_level,
};
use std::{
    collections::BTreeMap,
    fs, io,
    os::{
        fd::AsFd,
        unix::{
            ffi::OsStrExt,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    sync::{Arc, atomic::AtomicBool},
};
use tungral_kernel::{Backend, Profile, probe, selected};

/// A caller can leave SIGCHLD ignored. The kernel then discards the exit status of every helper,
/// and each check and change that waits for one reads as failed.
pub fn keep_child_status() -> Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let ignored = status
        .lines()
        .find_map(|line| u64::from_str_radix(line.strip_prefix("SigIgn:")?.trim(), 16).ok())
        .context("Cannot read the ignored signals")?;
    if ignored & 1 << (SIGCHLD - 1) != 0 {
        flag::register(SIGCHLD, Arc::new(AtomicBool::new(false)))?;
    }
    Ok(())
}

#[derive(Clone, Copy, clap::ValueEnum, Debug)]
enum Vm {
    Auto,
    Gvisor,
}

fn runtime(name: &str) -> Option<(PathBuf, String)> {
    // Never invoke a runtime from an untrusted working directory.
    runsc::DIRS.iter().find_map(|dir| {
        let path = Path::new(dir).join(name);
        let mut command = Command::new(&path);
        let out = probe::bounded(command.arg("--version"), probe::HELPER).ok()?;
        let version = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()?
            .trim()
            .to_owned();
        (out.status.success() && !version.is_empty()).then_some((path, version))
    })
}

fn kvm_available() -> bool {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok()
}

fn platform(kvm: bool) -> &'static str {
    if kvm {
        "--platform=kvm"
    } else {
        "--platform=systrap"
    }
}

pub fn runtimes() -> serde_json::Value {
    let kvm = kvm_available();
    let gvisor = runsc::find(&runsc::DIRS).map(|found| {
        serde_json::json!({"path":found.path,"version":found.version,
            "supported":found.problem.is_none(),"required":runsc::required(),"problem":found.problem})
    });
    let firecracker = runtime("firecracker")
        .map(|(path, version)| serde_json::json!({"path":path,"version":version}));
    let device = fs::symlink_metadata("/dev/kvm").is_ok();
    serde_json::json!({"gvisor":gvisor,"firecracker":firecracker,
        "kvm_device":{"present":device,"read_write":kvm},"kvm_read_write":kvm,"platform":platform(kvm).trim_start_matches("--platform="),
        "firecracker_backend":false})
}

#[derive(clap::Args)]
pub struct Run {
    /// Override the selected profile for this launch only.
    #[arg(long)]
    profile: Option<String>,
    /// Require gVisor even on a native profile. Auto fails closed if runsc is absent.
    #[arg(long, value_enum)]
    vm: Option<Vm>,
    /// Expose the entire directory read-only at /work. Remove secrets first. Links in the
    /// path, home directories, key directories and system trees are refused.
    #[arg(long)]
    project: Option<PathBuf>,
    /// Use this task limit instead of the profile's, for example for a browser.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=512))]
    tasks: Option<u32>,
    /// Hand the standard descriptors to the program itself. It can then read the terminal, also
    /// after it was meant to have ended, write any control sequence to it, and truncate or
    /// reread redirected files. Only for trusted programs.
    #[arg(long)]
    raw_terminal: bool,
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
        // The kernel resumes an interrupted sleep or wait through this after a freeze or stop.
        SYS_restart_syscall,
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

struct Unit<'a> {
    name: &'a str,
    seconds: Option<u32>,
}

// The session manager cannot enter an independent mount profile once
// NoNewPrivileges is set. Only this fixed helper runs before the filter.
pub fn enter_namespace() -> Result<()> {
    let program: BpfProgram = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_personality, vec![])]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        "x86_64".try_into()?,
    )?
    .try_into()?;
    // apply_filter sets PR_SET_NO_NEW_PRIVS before installing seccomp.
    seccompiler::apply_filter(&program)?;
    Err(private_namespace(std::env::current_exe()?)
        .args(std::env::args_os().skip(2))
        .exec()
        .into())
}

fn private_namespace(helper: PathBuf) -> Command {
    // Prevent later host mounts from propagating into the sandbox.
    let mut command = Command::new("/usr/bin/unshare");
    command
        .args([
            "--user",
            "--map-current-user",
            "--mount",
            "--propagation",
            "private",
            "--",
        ])
        .arg(helper)
        .arg("supervise");
    command
}

// The arguments of `tungral-sandbox supervise` that both backends share.
fn unit_command(
    p: &Profile,
    unit: &Unit,
    project: Option<&project::Project>,
    tasks: u32,
) -> Result<Command> {
    let mut c = Command::new("/usr/bin/systemd-run");
    c.args([
        "--user",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        "--expand-environment=no",
        "--unit",
        unit.name,
        "-p",
        "MemorySwapMax=0",
        // The supervisor outlives an out of memory kill, ends the sandbox and says why.
        "-p",
        "OOMPolicy=continue",
        "-p",
        "LimitCORE=0",
        // A program that ignores SIGTERM is killed shortly after the unit stops.
        "-p",
        "TimeoutStopSec=2s",
        "-p",
        &format!("MemoryMax={}M", p.memory_mib),
        "-p",
        &format!("TasksMax={tasks}"),
    ]);
    if let Some(seconds) = unit.seconds {
        c.args(["-p", &format!("RuntimeMaxSec={seconds}s")]);
    }
    if !Path::new("/run/systemd/system/user@.service.d/65-tungral-armor.conf").try_exists()? {
        c.args([
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "SystemCallFilter=~personality",
        ]);
    }
    c.arg("--")
        .arg(std::env::current_exe()?.with_file_name("tungral-sandbox"))
        .args(["enter-namespace", &p.name, "--tasks", &p.tasks.to_string()])
        .arg("--launcher")
        .arg(supervise::Process::current()?.to_string());
    if let Some(project) = project {
        c.arg("--project")
            .arg(&project.path)
            .arg("--identity")
            .arg(project.identity.to_string());
    }
    Ok(c)
}

fn native(
    p: &Profile,
    unit: &Unit,
    project: Option<&project::Project>,
    cmd: &[String],
    dir: &Path,
) -> Result<Command> {
    let mut c = unit_command(p, unit, project, p.tasks)?;
    c.arg("--bundle").arg(dir).arg("--").args(cmd);
    Ok(c)
}

fn gvisor(
    p: &Profile,
    unit: &Unit,
    project: Option<&project::Project>,
    cmd: &[String],
    bundle: &Path,
    runsc: &Path,
) -> Result<Command> {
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
        json!({"destination":"/proc/sys/kernel","type":"tmpfs","source":"tmpfs","options":["ro","nosuid","nodev","noexec","mode=000"]}),
        json!({"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","noexec","mode=1777"]}),
    ];
    if project.is_some() {
        // The supervisor binds the checked descriptor here. runsc only accepts paths.
        let pinned = bundle.join(supervise::PINNED);
        fs::create_dir(&pinned)?;
        mounts.push(json!({"destination":"/work","type":"bind","source":pinned,"options":["bind","ro","nosuid","nodev"]}));
    }
    let config = json!({
        "ociVersion":"1.0.2","root":{"path":"rootfs","readonly":true},"mounts":mounts,
        "process":{"args":cmd,"cwd":"/work","env":["PATH=/usr/bin","HOME=/tmp"],
        "user":{"uid":65534,"gid":65534},"noNewPrivileges":true,"capabilities":{},
        // Guest threads are not host tasks. The sentry holds them to the profile's number.
        "rlimits":[{"type":"RLIMIT_NPROC","hard":p.tasks,"soft":p.tasks}]},
        "linux":{"maskedPaths":["/proc/sys/kernel","/proc/kcore","/proc/keys"],"resources":{"memory":{"limit":u64::from(p.memory_mib)*1024*1024},"pids":{"limit":p.tasks}},
        "namespaces":[{"type":"pid"},{"type":"mount"},{"type":"ipc"},{"type":"uts"},{"type":"network"}]}
    });
    fs::write(bundle.join("config.json"), serde_json::to_vec(&config)?)?;
    let mut c = unit_command(p, unit, project, supervise::gvisor_tasks(p))?;
    c.arg("--runsc")
        .arg(runsc)
        .arg("--bundle")
        .arg(bundle)
        .arg("--")
        .arg("--root")
        .arg(bundle.join("state"))
        .args([
            "--rootless",
            "--network=none",
            platform(kvm_available()),
            "run",
            "--bundle",
        ])
        .arg(bundle)
        .arg("tungral");
    Ok(c)
}

fn unit_name() -> Result<String> {
    let random = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    Ok(format!(
        "tungral-sandbox-{}.service",
        random.trim().replace('-', "")
    ))
}

fn launch(
    mut command: Command,
    raw: bool,
    signals: &relay::Signals,
    unit: &str,
) -> Result<relay::End> {
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    let mut input = None;
    let mut outputs = Vec::new();
    if !raw {
        let kind = relay::classify(stdin.as_fd())?;
        if kind != relay::Stream::Direct {
            let (relayed, source) = relay::Input::new(stdin.as_fd(), kind)?;
            command.stdin(source);
            input = Some(relayed);
        }
        let (first, second) = (
            relay::classify(stdout.as_fd())?,
            relay::classify(stderr.as_fd())?,
        );
        // One pipe for both streams of the same place keeps their order.
        let shared = first != relay::Stream::Direct && relay::same(stdout.as_fd(), stderr.as_fd())?;
        if first != relay::Stream::Direct {
            let (source, sink) = io::pipe()?;
            if shared {
                command.stderr(sink.try_clone()?);
            }
            command.stdout(sink);
            outputs.push(relay::Output::new(source, stdout.as_fd(), first));
        }
        if second != relay::Stream::Direct && !shared {
            let (source, sink) = io::pipe()?;
            command.stderr(sink);
            outputs.push(relay::Output::new(source, stderr.as_fd(), second));
        }
    }
    // Terminal signals reach the launcher alone, which then stops the unit.
    let mut child = command
        .process_group(0)
        .spawn()
        .context("Cannot launch the sandbox")?;
    // The command holds the write ends of the pipes.
    drop(command);
    let end = relay::relay(&mut child, input, outputs, signals);
    if !matches!(end, Ok(relay::End::Exited(_))) {
        relay::stop(unit, &mut child);
    }
    end
}

// Says whether the sandbox failed or the program ran and ended on its own.
fn report(outcome: Option<outcome::Outcome>, status: ExitStatus, systrap: bool) {
    match outcome {
        Some(outcome::Outcome {
            failure: Some(failure),
            ..
        }) => {
            let detail = tungral_kernel::visible::line(failure.detail.as_bytes());
            if failure.stage == outcome::Stage::Runtime {
                eprintln!("The sandbox stopped without a status of the program: {detail}");
            } else {
                eprintln!("The sandbox failed to start, the program did not run: {detail}");
            }
            let cause = check::cause(&failure, systrap, check::ptrace_attach_restricted());
            eprintln!("{} No native retry.", cause.advice());
        }
        Some(outcome) => eprintln!(
            "The program ran in the sandbox and ended with status {}",
            outcome.status
        ),
        None if !check::user_manager() => eprintln!(
            "The sandbox failed to start. {}",
            check::Cause::NoUserManager.advice()
        ),
        None => eprintln!("The sandbox did not report whether the program ran ({status})"),
    }
}

pub fn run(args: Run) -> Result<()> {
    ensure!(
        Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
        "cgroup v2 is required"
    );
    let mut p = selected(args.profile.as_deref())?;
    p.tasks = args.tasks.unwrap_or(p.tasks);
    let project = match &args.project {
        Some(dir) => {
            let project = project::open(dir, false)?;
            project::check(&project, &project::homes()?)?;
            eprintln!(
                "Project directory: {}",
                tungral_kernel::visible::line(project.path.as_os_str().as_bytes())
            );
            Some(project)
        }
        None => None,
    };
    let signals = relay::Signals::register()?;
    let unit = unit_name()?;
    let unit_spec = Unit {
        name: &unit,
        seconds: None,
    };
    let backend = if args.vm.is_some() {
        &Backend::Gvisor
    } else {
        &p.backend
    };
    // Without a user manager there is often no runtime directory either.
    let runtime_dir = || {
        bundle::create().map_err(|e| {
            if check::user_manager() {
                e
            } else {
                e.context(check::Cause::NoUserManager.advice())
            }
        })
    };
    let (command, bundle) = match backend {
        Backend::Native => {
            let dir = runtime_dir()?;
            let command = native(&p, &unit_spec, project.as_ref(), &args.command, dir.path())?;
            (command, dir)
        }
        Backend::Gvisor => {
            let Some(found) = runsc::find(&runsc::DIRS) else {
                bail!(
                    "gVisor requires runsc {} or later under /usr/local/bin or /usr/bin. Native fallback is disabled",
                    runsc::required()
                );
            };
            if let Some(problem) = found.problem {
                bail!("{problem}. Native fallback is disabled");
            }
            let dir = runtime_dir()?;
            let command = gvisor(
                &p,
                &unit_spec,
                project.as_ref(),
                &args.command,
                dir.path(),
                &found.path,
            )?;
            (command, dir)
        }
    };
    let systrap = command.get_args().any(|arg| arg == "--platform=systrap");
    let status = match launch(command, args.raw_terminal, &signals, &unit)? {
        relay::End::Exited(status) => status,
        end => {
            // Ending by the signal skips destructors.
            drop(bundle);
            let signal = match end {
                relay::End::Signal(signal) => signal,
                _ => SIGPIPE,
            };
            low_level::emulate_default_handler(signal)?;
            bail!("Interrupted");
        }
    };
    if !status.success() {
        report(outcome::Outcome::read(bundle.path()), status, systrap);
        drop(bundle);
        std::process::exit(
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST_UNIT: Unit = Unit {
        name: "test.service",
        seconds: None,
    };
    #[test]
    fn both_backends_start_through_the_supervisor() {
        let p = selected(Some("balanced")).unwrap();
        let unit = unit_name().unwrap();
        assert!(unit.starts_with("tungral-sandbox-") && unit.ends_with(".service"));
        assert_ne!(unit, unit_name().unwrap());
        let spec = Unit {
            name: &unit,
            seconds: None,
        };
        let c = native(
            &p,
            &spec,
            None,
            &["--share-net".into()],
            Path::new("/run/b"),
        )
        .unwrap();
        let a: Vec<_> = c.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(a.windows(2).any(|w| w == ["--unit", &unit]));
        assert!(a.windows(2).any(|w| w == ["enter-namespace", "balanced"]));
        let private = private_namespace("/usr/local/bin/tungral-sandbox".into());
        assert_eq!(private.get_program(), "/usr/bin/unshare");
        assert!(private.get_args().eq([
            "--user",
            "--map-current-user",
            "--mount",
            "--propagation",
            "private",
            "--",
            "/usr/local/bin/tungral-sandbox",
            "supervise"
        ]));
        assert!(a.ends_with(&["--", "--share-net"]));
        assert!(filter(true).unwrap().len() > filter(false).unwrap().len());
    }
    #[test]
    #[ignore = "Requires runsc and user namespaces"]
    fn runsc_smoke() {
        let dir = tempfile::tempdir().unwrap();
        let p = selected(Some("developer")).unwrap();
        let c = gvisor(
            &p,
            &TEST_UNIT,
            None,
            &["/usr/bin/echo".into(), "ok".into()],
            dir.path(),
            Path::new("/usr/bin/runsc"),
        )
        .unwrap();
        let runsc = std::env::var("RUNSC").unwrap_or_else(|_| "/usr/local/bin/runsc".into());
        let out = Command::new(runsc)
            // The test process has no delegated cgroup.
            .arg("--ignore-cgroups")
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
    fn platform_selection() {
        assert_eq!(platform(true), "--platform=kvm");
        assert_eq!(platform(false), "--platform=systrap");
    }
    #[test]
    fn isolated_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = selected(Some("tinfoil-max")).unwrap();
        p.tasks = 256;
        let c = gvisor(
            &p,
            &TEST_UNIT,
            None,
            &["/bin/true".into()],
            dir.path(),
            Path::new("/usr/bin/runsc"),
        )
        .unwrap();
        assert!(c.get_args().any(|a| a == "--network=none"));
        let spec: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.path().join("config.json")).unwrap()).unwrap();
        assert_eq!(spec["linux"]["maskedPaths"][0], "/proc/sys/kernel");
        assert_eq!(spec["root"]["readonly"], true);
        assert_eq!(spec["process"]["noNewPrivileges"], true);
        assert_eq!(spec["process"]["rlimits"][0]["hard"], 256);
        // The supervisor checks the same number, with the tasks of runsc itself on top.
        let a: Vec<_> = c.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(a.windows(2).any(|w| w == ["--tasks", "256"]));
        assert!(a.contains(&"TasksMax=384"));
    }
}
