// SPDX-License-Identifier: MPL-2.0
//! The main process of the transient unit. It ends with the sandbox or with the launcher,
//! and systemd then kills whatever is left in the unit.

use crate::outcome::{self, Failure, Outcome, Stage};
use crate::project::{self, Identity};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::OwnedFd,
    io::{Errno, FdFlags, fcntl_setfd},
    process::{Pid, PidfdFlags, pidfd_open},
};
use std::{
    ffi::OsString,
    fmt, fs,
    os::{
        fd::{AsRawFd, RawFd},
        unix::process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    str::FromStr,
    time::Duration,
};
use tungral_kernel::Profile;

/// A process named by pid and start time, so that a reused pid does not match.
#[derive(Clone, Copy, Debug)]
pub struct Process {
    pub pid: Pid,
    pub start: u64,
}

/// State letter and start time of a process.
pub fn stat(pid: Pid) -> Result<(u8, u64)> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero()))?;
    // The command name is in parentheses and may contain spaces.
    let mut fields = stat
        .rsplit_once(')')
        .context("Unexpected /proc stat format")?
        .1
        .split_whitespace();
    let state = fields.next().and_then(|state| state.bytes().next());
    let start = fields.nth(18).and_then(|start| start.parse().ok());
    state.zip(start).context("Unexpected /proc stat format")
}

// Job control stops the launcher. The sandbox must not run on meanwhile.
fn stopped(pid: Pid) -> bool {
    matches!(stat(pid), Ok((b'T' | b't', _)))
}

impl Process {
    pub fn current() -> Result<Self> {
        let pid = rustix::process::getpid();
        Ok(Self {
            pid,
            start: stat(pid)?.1,
        })
    }

    fn watch(self) -> Result<OwnedFd> {
        let pidfd = pidfd_open(self.pid, PidfdFlags::empty()).context("The launcher has ended")?;
        // Checked after opening, so the descriptor cannot refer to a later process.
        ensure!(stat(self.pid)?.1 == self.start, "The launcher has ended");
        Ok(pidfd)
    }
}
impl fmt::Display for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.pid.as_raw_nonzero(), self.start)
    }
}
impl FromStr for Process {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let (pid, start) = text.split_once(':').context("Expected pid:start")?;
        Ok(Self {
            pid: Pid::from_raw(pid.parse()?).context("Invalid pid")?,
            start: start.parse()?,
        })
    }
}

/// Where the project is bound inside the runtime directory for gVisor.
pub const PINNED: &str = "project";

#[derive(clap::Args)]
pub struct Supervise {
    profile: String,
    #[arg(long)]
    launcher: Process,
    #[arg(long, requires = "identity")]
    project: Option<PathBuf>,
    #[arg(long, requires = "project")]
    identity: Option<Identity>,
    /// Selects gVisor. The arguments after `--` then belong to it.
    #[arg(long)]
    runsc: Option<PathBuf>,
    /// The launcher's runtime directory, removed here if the launcher cannot.
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(last = true, required = true)]
    args: Vec<OsString>,
}

// Host tasks of runsc itself, gofer and the mount helper. About 45 were measured with 8 CPUs,
// growing by less than one per CPU.
const RUNTIME_TASKS: u32 = 128;

/// The task limit of a gVisor unit.
pub fn gvisor_tasks(p: &Profile) -> u32 {
    p.tasks.saturating_add(RUNTIME_TASKS)
}

fn verify_limits(group: &Path, p: &Profile) -> Result<()> {
    for (file, maximum) in [
        ("memory.max", u64::from(p.memory_mib) * 1024 * 1024),
        ("pids.max", u64::from(p.tasks)),
        ("memory.swap.max", 0),
    ] {
        let path = group.join(file);
        if file == "memory.swap.max"
            && !path.try_exists()?
            && fs::read_to_string("/proc/swaps")?.lines().count() == 1
        {
            continue;
        }
        let value = fs::read_to_string(&path).with_context(|| format!("Missing {file}"))?;
        ensure!(
            value.trim().parse::<u64>().is_ok_and(|v| v <= maximum),
            "Required {file} limit is absent or too high"
        );
    }
    Ok(())
}

fn own_cgroup() -> Result<PathBuf> {
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    let relative = membership
        .lines()
        .find_map(|s| s.strip_prefix("0::/"))
        .context("Missing cgroup v2 membership")?;
    ensure!(
        !relative.is_empty()
            && Path::new(relative)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
        "Invalid cgroup path"
    );
    Ok(Path::new("/sys/fs/cgroup").join(relative))
}

pub fn bwrap(
    p: &Profile,
    runner: &Path,
    project: Option<RawFd>,
    report: Option<(&Path, RawFd)>,
    cmd: &[OsString],
) -> Command {
    let mut c = Command::new("/usr/bin/bwrap");
    c.args([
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
    if let Some(fd) = project {
        c.arg("--ro-bind-fd").arg(fd.to_string()).arg("/work");
    } else {
        c.args(["--dir", "/work"]);
    }
    if let Some((dir, status)) = report {
        c.arg("--bind")
            .arg(dir.join(outcome::CONFINE_REPORT))
            .arg("/report")
            .arg("--json-status-fd")
            .arg(status.to_string());
    }
    c.args([
        "--chdir", "/work", "--", "/runner", "confine", &p.name, "--",
    ])
    .args(cmd);
    c
}

// runsc takes mount sources as paths. A private mount namespace binds the checked
// descriptor to a fixed path first, so renaming the original has no effect.
fn gvisor(
    runsc: &Path,
    pin: Option<(RawFd, PathBuf)>,
    bundle: Option<&Path>,
    args: &[OsString],
) -> Command {
    let mut c = match pin {
        Some((fd, target)) => {
            let mut c = Command::new("/usr/bin/bwrap");
            c.args(["--dev-bind", "/", "/", "--die-with-parent", "--ro-bind-fd"])
                .arg(fd.to_string())
                .arg(target)
                .arg("--")
                .arg(runsc);
            c
        }
        None => Command::new(runsc),
    };
    // The unprivileged runtime cannot modify the root cgroup. The limits of the
    // enclosing unit were verified instead.
    c.arg("--ignore-cgroups");
    if let Some(bundle) = bundle {
        c.arg("--log")
            .arg(bundle.join(outcome::RUNSC_LOG))
            .arg("--log-format=json");
    }
    c.args(args);
    c
}

fn remove(bundle: Option<&Path>) -> Result<()> {
    bundle.map_or(Ok(()), |bundle| {
        fs::remove_dir_all(bundle).context("Cannot remove the runtime directory")
    })
}

fn code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Run the sandbox, record what happened and return its exit status.
pub fn supervise(args: Supervise) -> Result<i32> {
    let mut stage = Stage::Setup;
    let result = confined(&args, &mut stage);
    // The directory is gone if the launcher ended.
    if let Some(dir) = args.bundle.as_deref().filter(|dir| dir.is_dir()) {
        match &result {
            Ok(outcome) => outcome.write(dir)?,
            Err(e) => Outcome {
                status: 1,
                failure: Some(Failure {
                    stage,
                    detail: format!("{e:#}"),
                }),
            }
            .write(dir)?,
        }
    }
    Ok(result?.status)
}

fn confined(args: &Supervise, stage: &mut Stage) -> Result<Outcome> {
    let mut p = tungral_kernel::profile(&args.profile)?;
    if args.runsc.is_some() {
        p.tasks = gvisor_tasks(&p);
    }
    *stage = Stage::Cgroup;
    let group = own_cgroup()?;
    *stage = Stage::Limits;
    verify_limits(&group, &p)?;
    *stage = Stage::Setup;
    let launcher = match args.launcher.watch() {
        Ok(launcher) => launcher,
        Err(e) => {
            remove(args.bundle.as_deref())?;
            return Err(e);
        }
    };
    let project = match (&args.project, args.identity) {
        (Some(path), Some(identity)) => Some(project::reopen(path, identity)?),
        _ => None,
    };
    let fd = project.as_ref().map(|p| p.dir.as_raw_fd());
    let mut status_file = None;
    let mut command = match &args.runsc {
        Some(runsc) => {
            ensure!(
                crate::runsc::DIRS
                    .iter()
                    .any(|dir| Path::new(dir).join("runsc") == *runsc),
                "Unknown runsc installation"
            );
            let pin = match (fd, &args.bundle) {
                (Some(fd), Some(bundle)) => Some((fd, bundle.join(PINNED))),
                (Some(_), None) => bail!("Missing runtime directory"),
                (None, _) => None,
            };
            gvisor(runsc, pin, args.bundle.as_deref(), &args.args)
        }
        None => {
            let report = match &args.bundle {
                Some(dir) => {
                    fs::write(dir.join(outcome::CONFINE_REPORT), "")?;
                    let file = fs::File::create(dir.join(outcome::BWRAP_STATUS))?;
                    fcntl_setfd(&file, FdFlags::empty())?;
                    Some((dir.as_path(), status_file.insert(file).as_raw_fd()))
                }
                None => None,
            };
            bwrap(&p, &std::env::current_exe()?, fd, report, &args.args)
        }
    };
    // The sandbox gets a cgroup of its own, which can be frozen while this process runs on.
    // It inherits the group of its parent, so the supervisor enters it for the spawn.
    *stage = Stage::Cgroup;
    let inner = group.join("sandbox");
    fs::create_dir(&inner).context("Cannot create the sandbox cgroup")?;
    fs::write(inner.join("cgroup.procs"), "0").context("Cannot enter the sandbox cgroup")?;
    let spawned = command.spawn();
    fs::write(group.join("cgroup.procs"), "0").context("Cannot leave the sandbox cgroup")?;
    *stage = Stage::Setup;
    let mut child = spawned.context("Cannot launch the sandbox")?;
    let sandbox = pidfd_open(Pid::from_child(&child), PidfdFlags::empty())?;
    let mut fds = [
        PollFd::new(&sandbox, PollFlags::IN),
        PollFd::new(&launcher, PollFlags::IN),
    ];
    let interval = Timespec::try_from(Duration::from_millis(100))?;
    let mut frozen = false;
    loop {
        match poll(&mut fds, Some(&interval)) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => bail!("Cannot watch the sandbox: {e}"),
        }
        if !fds[0].revents().is_empty() {
            let status = child.wait()?;
            let failure = args.bundle.as_deref().and_then(|dir| match args.runsc {
                Some(_) => outcome::runsc_failure(dir, status),
                None => outcome::bwrap_failure(dir, status),
            });
            return Ok(Outcome {
                status: code(status),
                failure,
            });
        }
        if !fds[1].revents().is_empty() {
            child.kill()?;
            child.wait()?;
            remove(args.bundle.as_deref())?;
            bail!("The launcher has ended");
        }
        let stop = stopped(args.launcher.pid);
        if stop != frozen {
            fs::write(inner.join("cgroup.freeze"), if stop { "1" } else { "0" })
                .context("Cannot freeze the sandbox")?;
            frozen = stop;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tungral_kernel::selected;

    #[test]
    fn command_is_data() {
        let p = selected(Some("balanced")).unwrap();
        let report = Some((Path::new("/run/b"), 9));
        let c = bwrap(
            &p,
            Path::new("/runner"),
            Some(7),
            report,
            &["--share-net".into()],
        );
        let a: Vec<_> = c.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(a.contains(&"--unshare-all") && a.contains(&"--disable-userns"));
        assert!(a.windows(3).any(|w| w == ["--ro-bind-fd", "7", "/work"]));
        assert!(
            a.windows(3)
                .any(|w| w == ["--bind", "/run/b/report", "/report"])
        );
        assert!(a.windows(2).any(|w| w == ["--json-status-fd", "9"]));
        assert!(a.ends_with(&["confine", "balanced", "--", "--share-net"]));
    }

    #[test]
    fn gvisor_mounts_the_checked_descriptor() {
        let c = gvisor(
            Path::new("/usr/bin/runsc"),
            Some((7, "/tmp/b/project".into())),
            Some(Path::new("/tmp/b")),
            &["run".into()],
        );
        let a: Vec<_> = c.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(c.get_program(), "/usr/bin/bwrap");
        assert!(
            a.windows(3)
                .any(|w| w == ["--ro-bind-fd", "7", "/tmp/b/project"])
        );
        assert!(a.ends_with(&[
            "--",
            "/usr/bin/runsc",
            "--ignore-cgroups",
            "--log",
            "/tmp/b/runsc.log",
            "--log-format=json",
            "run"
        ]));
    }

    #[test]
    fn refuses_missing_or_weak_limits() {
        let dir = tempfile::tempdir().unwrap();
        let p = selected(Some("tinfoil-max")).unwrap();
        assert!(verify_limits(dir.path(), &p).is_err());
        for (f, v) in [
            ("memory.max", "67108864"),
            ("pids.max", "64"),
            ("memory.swap.max", "0"),
        ] {
            fs::write(dir.path().join(f), v).unwrap();
        }
        verify_limits(dir.path(), &p).unwrap();
        fs::write(dir.path().join("memory.max"), "max").unwrap();
        assert!(verify_limits(dir.path(), &p).is_err());
    }

    #[test]
    fn a_stopped_process_is_seen() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = Pid::from_child(&child);
        assert!(!stopped(pid));
        rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
        let mut seen = false;
        for _ in 0..200 {
            seen = stopped(pid);
            if seen {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(seen);
    }

    #[test]
    fn the_launcher_is_matched_by_start_time() {
        let mut launcher = Process::current().unwrap();
        assert_eq!(
            launcher.to_string().parse::<Process>().unwrap().start,
            launcher.start
        );
        launcher.watch().unwrap();
        launcher.start += 1;
        assert!(launcher.watch().is_err());
    }
}
