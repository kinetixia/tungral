// SPDX-License-Identifier: MPL-2.0
//! Temporary mount restrictions and read-only inventory of login entry points.
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};
use tungral_kernel::deployment::history::recorded;

#[derive(clap::Args)]
pub struct Switch {
    #[arg(long,conflicts_with_all=["rollback","status"])]
    pub commit: bool,
    #[arg(long, conflicts_with = "status")]
    pub rollback: bool,
    #[arg(long)]
    pub status: bool,
}

pub fn admin() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "Administrator privileges required"
    );
    Ok(())
}

pub fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("Missing parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

const DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];
const JOURNAL: &str = "/run/tungral-mounts.json";
type Layers = BTreeMap<String, u64>;

fn mount(path: &str) -> Result<(u64, bool)> {
    let dir = File::open(path)?;
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", dir.as_raw_fd()))?;
    let id = info
        .lines()
        .find_map(|s| s.strip_prefix("mnt_id:"))
        .context("Missing mount ID")?
        .trim();
    let table = fs::read_to_string("/proc/self/mountinfo")?;
    let flags = table
        .lines()
        .find(|line| line.split_whitespace().next() == Some(id))
        .and_then(|line| line.split_whitespace().nth(5))
        .context("Unreadable mount flags")?;
    Ok((
        id.parse()?,
        ["noexec", "nodev", "nosuid"]
            .iter()
            .all(|f| flags.split(',').any(|v| v == *f)),
    ))
}

pub fn mounts() -> Value {
    let mut paths = BTreeMap::new();
    for dir in DIRS {
        paths.insert(dir, mount(dir).ok().map(|(_, secure)| secure));
    }
    let state = mount_state(&paths.values().copied().collect::<Vec<_>>());
    json!({"state":state,"protected":paths,"scope":"current mount namespace"})
}

fn mount_state(protected: &[Option<bool>]) -> &'static str {
    if protected.contains(&None) {
        "unknown"
    } else if !protected.contains(&Some(false)) {
        "active"
    } else if protected.contains(&Some(true)) {
        "incomplete"
    } else {
        "off"
    }
}

fn undo(layers: &mut Layers, path: &Path) -> Result<()> {
    for (name, id) in layers.iter() {
        ensure!(
            DIRS.contains(&name.as_str()) && mount(name)?.0 == *id,
            "Mount changed. Refusing to unmount a replacement"
        );
    }
    for dir in DIRS
        .into_iter()
        .rev()
        .filter(|d| layers.contains_key(*d))
        .collect::<Vec<_>>()
    {
        ensure!(mount(dir)?.0 == layers[dir], "Mount changed");
        rustix::mount::unmount(dir, rustix::mount::UnmountFlags::empty())?;
        layers.remove(dir);
        atomic(path, &serde_json::to_vec(layers)?)?;
    }
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn apply_mounts(path: &Path) -> Result<()> {
    ensure!(
        !path.try_exists()?,
        "Existing mount policy. Roll it back before applying again"
    );
    let table = fs::read_to_string("/proc/self/mountinfo")?;
    for dir in DIRS {
        ensure!(
            fs::canonicalize(dir)? == Path::new(dir) && fs::metadata(dir)?.is_dir(),
            "Invalid mount target"
        );
        ensure!(
            !table
                .lines()
                .filter_map(|s| s.split_whitespace().nth(4))
                .any(|p| p.starts_with(&format!("{dir}/"))),
            "Nested mounts under {dir} require review"
        );
    }
    let mut layers = Layers::new();
    let result = (|| -> Result<()> {
        for dir in DIRS {
            let (original, protected) = mount(dir)?;
            if protected {
                continue;
            }
            rustix::mount::mount_bind(dir, dir)?;
            let id = match mount(dir) {
                Ok((id, _)) if id != original => id,
                Ok(_) => bail!("Mount did not change"),
                Err(error) => {
                    rustix::mount::unmount(dir, rustix::mount::UnmountFlags::empty())
                        .context("Cannot undo unverified bind mount")?;
                    return Err(error);
                }
            };
            layers.insert(dir.into(), id);
            atomic(path, &serde_json::to_vec(&layers)?)?;
            ensure!(
                Command::new("/usr/bin/mount")
                    .args(["-i", "-o", "remount,bind,noexec,nosuid,nodev", dir])
                    .status()?
                    .success()
                    && mount(dir)? == (id, true),
                "Cannot restrict {dir}"
            );
        }
        ensure!(
            mounts()["state"] == "active",
            "Mount policy readback failed"
        );
        Ok(())
    })();
    if result.is_err() {
        undo(&mut layers, path).context("Mount rollback incomplete")?;
    }
    result
}
pub fn mount_policy(s: Switch) -> Result<()> {
    let path = Path::new(JOURNAL);
    if s.commit || s.rollback {
        admin()?;
        recorded(
            "mount-policy",
            &DIRS.map(String::from),
            || {
                if s.commit {
                    apply_mounts(path)
                } else {
                    let mut layers = serde_json::from_slice(
                        &fs::read(path).context("No mount layers saved for this boot")?,
                    )?;
                    undo(&mut layers, path)
                }
            },
            || {
                Some(if s.commit {
                    mounts()["state"] == "active"
                } else {
                    !path.exists()
                })
            },
        )?;
    } else if !s.status {
        println!(
            "Preview. Bind the existing temporary directories with noexec,nosuid,nodev until rollback or reboot. Use --commit."
        );
    }
    println!("{}", mounts());
    Ok(())
}

#[derive(clap::Args)]
pub struct Startup {
    #[arg(value_parser=["baseline","verify","diff","status","rollback"])]
    action: String,
    /// Local login name. Defaults to the account that invoked sudo.
    #[arg(long)]
    user: Option<String>,
    #[arg(long)]
    commit: bool,
}

type Inventory = BTreeMap<String, String>;
const ENTRY_LIMIT: usize = 4096;
const FILE_LIMIT: u64 = 4 * 1024 * 1024;
const TOTAL_LIMIT: u64 = 64 * 1024 * 1024;

fn scan(home: &Path) -> Result<Inventory> {
    let root = openat2(
        CWD,
        home,
        OFlags::PATH | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let mut todo: Vec<_> = [
        ".config/autostart",
        ".config/systemd/user",
        ".local/share/applications",
        ".local/bin",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".zshenv",
        ".xsessionrc",
        ".config/environment.d",
        ".profile",
        ".zshrc",
    ]
    .map(PathBuf::from)
    .into();
    let mut result = Inventory::new();
    let mut remaining = TOTAL_LIMIT;
    let mut entries = todo.len();
    while let Some(path) = todo.pop() {
        let handle = match openat2(
            &root,
            &path,
            OFlags::PATH | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(e.into()),
        };
        let key = path
            .to_str()
            .context("Non-UTF-8 startup path")?
            .escape_default()
            .to_string();
        ensure!(key.len() <= 1024, "Startup path too long");
        let proc = format!("/proc/self/fd/{}", handle.as_raw_fd());
        let meta = handle.metadata()?;
        if meta.is_dir() {
            ensure!(path.components().count() <= 16, "Startup tree too deep");
            for entry in fs::read_dir(proc)? {
                entries += 1;
                ensure!(entries <= ENTRY_LIMIT, "Too many startup entries");
                todo.push(path.join(entry?.file_name()));
            }
        } else if meta.is_file() {
            ensure!(
                meta.len() <= FILE_LIMIT.min(remaining),
                "Startup inventory size limit exceeded"
            );
            let mut hasher = Sha256::new();
            let limit = FILE_LIMIT.min(remaining);
            let mut input = File::open(proc)?.take(limit + 1);
            let n = std::io::copy(&mut input, &mut hasher)?;
            ensure!(
                n <= limit && n == meta.len(),
                "Startup file changed or exceeded its limit"
            );
            remaining -= n;
            result.insert(key, format!("{:o}:{:x}", meta.mode(), hasher.finalize()));
        } else if meta.is_symlink() {
            let dest = rustix::fs::readlinkat(&handle, "", Vec::new())?;
            result.insert(key, format!("link:{:x}", Sha256::digest(dest.as_bytes())));
        } else {
            bail!("Special file in startup inventory");
        }
    }
    Ok(result)
}

fn changes(old: &Inventory, new: &Inventory) -> Value {
    let added: Vec<_> = new.keys().filter(|k| !old.contains_key(*k)).collect();
    let removed: Vec<_> = old.keys().filter(|k| !new.contains_key(*k)).collect();
    let changed: Vec<_> = new
        .keys()
        .filter(|k| old.get(*k).is_some_and(|v| v != &new[*k]))
        .collect();
    json!({"added":added,"removed":removed,"changed":changed,"matches":old==new})
}

pub fn account(name: Option<&str>) -> Result<(u32, PathBuf)> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(rustix::process::getuid().as_raw());
    for line in fs::read_to_string("/etc/passwd")?.lines() {
        let f: Vec<_> = line.split(':').collect();
        if f.len() != 7 {
            continue;
        }
        let id = f[2].parse::<u32>()?;
        if name.map_or(id == uid, |n| n == f[0]) {
            ensure!(
                id != 0 && id != 65534 && f[5].starts_with("/home/"),
                "Select a local account with a home under /home"
            );
            return Ok((id, f[5].into()));
        }
    }
    bail!("Select a local account with --user")
}

pub fn inventory_status(name: Option<&str>) -> Result<Value> {
    admin()?;
    let (uid, home) = account(name)?;
    let path = PathBuf::from(format!("/var/lib/tungral/autostart-{uid}.json"));
    if !path.try_exists()? {
        return Ok(json!({"state":"absent","uid":uid}));
    }
    let reference = load(&path)?;
    let comparison = changes(&reference, &scan(&home)?);
    Ok(
        json!({"state":if comparison["matches"]==true{"matches"}else{"changed"},
        "uid":uid,"entries":reference.len(),"diff":comparison}),
    )
}

pub fn startup(opts: Startup) -> Result<()> {
    let (uid, home) = account(opts.user.as_deref())?;
    let path = PathBuf::from(format!("/var/lib/tungral/autostart-{uid}.json"));
    let create = opts.action == "baseline";
    if create || opts.action == "rollback" {
        if !opts.commit {
            if create {
                println!(
                    "Preview. Record {} entries in {} with --commit.",
                    scan(&home)?.len(),
                    path.display()
                );
            } else {
                println!("Preview. Remove only {} with --commit.", path.display());
            }
            return Ok(());
        }
        admin()?;
        recorded(
            "autostart",
            &[path.display().to_string()],
            || {
                if create {
                    ensure!(
                        !path.try_exists()?,
                        "A baseline exists. Review the diff before rollback"
                    );
                    let snapshot = scan(&home)?;
                    if let Err(e) = atomic(&path, &serde_json::to_vec(&snapshot)?)
                        .and_then(|_| load(&path))
                        .and_then(|found| {
                            ensure!(found == snapshot, "Baseline readback failed");
                            Ok(())
                        })
                    {
                        if path.try_exists()? {
                            fs::remove_file(&path).context("Failed to undo baseline creation")?;
                        }
                        return Err(e);
                    }
                } else {
                    load(&path)?;
                    fs::remove_file(&path)?;
                }
                Ok(())
            },
            || path.try_exists().ok().map(|exists| exists == create),
        )?;
    } else {
        ensure!(!opts.commit, "Only baseline and rollback accept --commit");
        admin()?;
        let diff = changes(&load(&path)?, &scan(&home)?);
        println!("{diff}");
        if opts.action == "verify" {
            ensure!(diff["matches"] == true, "Startup inventory changed");
        }
    }
    Ok(())
}
fn load(path: &Path) -> Result<Inventory> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == 0
            && meta.mode() & 0o077 == 0
            && meta.len() <= 32 * 1024 * 1024,
        "Unsafe inventory"
    );
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_never_follows_links() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        fs::create_dir_all(root.join(".config/autostart"))?;
        std::os::unix::fs::symlink("/etc/shadow", root.join(".profile"))?;
        let a = scan(root)?;
        assert!(a[".profile"].starts_with("link:"));
        fs::write(root.join(".bashrc"), "changed")?;
        assert_eq!(changes(&a, &scan(root)?)["added"][0], ".bashrc");
        std::os::unix::fs::symlink("/tmp", root.join(".local"))?;
        assert!(scan(root).is_err());
        Ok(())
    }
    #[test]
    fn startup_detects_login_and_environment_files() -> Result<()> {
        let home = tempfile::tempdir()?;
        let root = home.path();
        let initial = scan(root)?;
        fs::create_dir_all(root.join(".config/environment.d"))?;
        for path in [
            ".bash_profile",
            ".bash_login",
            ".zshenv",
            ".xsessionrc",
            ".config/environment.d/test.conf",
        ] {
            fs::write(root.join(path), "X=1")?;
            let current = scan(root)?;
            assert!(current.contains_key(path));
            assert_ne!(current, initial);
        }
        Ok(())
    }

    #[test]
    fn an_unused_mount_policy_is_not_incomplete() {
        let (on, off) = (Some(true), Some(false));
        assert_eq!(mount_state(&[on, on, on]), "active");
        assert_eq!(mount_state(&[on, off, on]), "incomplete");
        assert_eq!(mount_state(&[off, off, off]), "off");
        assert_eq!(mount_state(&[off, None, off]), "unknown");
        assert_eq!(mount_state(&[on, None, on]), "unknown");
    }

    #[test]
    fn bounded_inventory() -> Result<()> {
        let d = tempfile::tempdir()?;
        File::create(d.path().join(".bashrc"))?.set_len(FILE_LIMIT + 1)?;
        assert!(scan(d.path()).is_err());
        Ok(())
    }
}
