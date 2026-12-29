// SPDX-License-Identifier: MPL-2.0
//! The project directory is opened without following links and judged by device and inode.

use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{CWD, Mode, OFlags, ResolveFlags, fstat, openat2},
    io::Errno,
};
use std::{
    ffi::OsString,
    fmt, fs, io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};
use tungral_kernel::visible;

const SYSTEM: [&str; 9] = [
    "/etc", "/usr", "/boot", "/var", "/root", "/run", "/proc", "/sys", "/dev",
];
const SECRETS: [&str; 3] = [".ssh", ".gnupg", ".local/share/keyrings"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    dev: u64,
    ino: u64,
}
impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.dev, self.ino)
    }
}
impl FromStr for Identity {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let (dev, ino) = text.split_once(':').context("Expected device:inode")?;
        Ok(Self {
            dev: dev.parse()?,
            ino: ino.parse()?,
        })
    }
}

#[derive(Debug)]
pub struct Project {
    pub dir: OwnedFd,
    /// The path of the descriptor, free of links and `..`.
    pub path: PathBuf,
    pub identity: Identity,
}

fn shown(path: &Path) -> String {
    visible::line(path.as_os_str().as_bytes())
}

fn link_error(path: &Path) -> anyhow::Error {
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        if let Ok(target) = fs::read_link(&prefix) {
            let full = fs::canonicalize(path).map_or_else(
                |_| "the target path".into(),
                |full| format!("\"{}\"", shown(&full)),
            );
            return anyhow::anyhow!(
                "\"{}\" is a symbolic link to \"{}\". Links are not followed. If that directory is intended, pass {full}",
                shown(&prefix),
                shown(&target)
            );
        }
    }
    anyhow::anyhow!("\"{}\" passes through a link", shown(path))
}

/// Open a directory, refusing a link in any component. Without `inherit` the descriptor
/// closes on exec.
pub fn open(path: &Path, inherit: bool) -> Result<Project> {
    let mut flags = OFlags::PATH | OFlags::DIRECTORY;
    flags.set(OFlags::CLOEXEC, !inherit);
    let dir = match openat2(CWD, path, flags, Mode::empty(), ResolveFlags::NO_SYMLINKS) {
        Ok(dir) => dir,
        Err(Errno::LOOP) => return Err(link_error(path)),
        Err(e) => {
            return Err(io::Error::from(e))
                .with_context(|| format!("Invalid project directory \"{}\"", shown(path)));
        }
    };
    let stat = fstat(&dir)?;
    let path = fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .context("Cannot resolve the project descriptor")?;
    Ok(Project {
        dir,
        path,
        identity: Identity {
            dev: stat.st_dev,
            ino: stat.st_ino,
        },
    })
}

/// Open the directory again and require the one that was checked.
pub fn reopen(path: &Path, expected: Identity) -> Result<Project> {
    let project = open(path, true)?;
    ensure!(
        project.identity == expected,
        "The project directory was replaced after it was checked"
    );
    no_mounts_below(&project.path)?;
    Ok(project)
}

/// The caller's homes: the passwd entry and `HOME`.
pub fn homes() -> Result<Vec<PathBuf>> {
    let uid = rustix::process::getuid().as_raw().to_string();
    let entry = Command::new("/usr/bin/getent")
        .args(["passwd", &uid])
        .output()
        .context("Cannot read the account's home directory")?;
    let entry = String::from_utf8_lossy(&entry.stdout);
    let home = entry
        .lines()
        .next()
        .and_then(|line| line.split(':').nth(5))
        .filter(|home| home.starts_with('/'))
        .context("Cannot read the account's home directory")?;
    let mut homes = vec![PathBuf::from(home)];
    homes.extend(
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from),
    );
    Ok(homes)
}

fn identity(path: &Path) -> Result<Option<Identity>> {
    match fs::metadata(path) {
        Ok(m) => Ok(Some(Identity {
            dev: m.dev(),
            ino: m.ino(),
        })),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("Cannot inspect \"{}\"", shown(path))),
    }
}

/// The directory and everything above it, of a path without links.
fn chain(path: &Path) -> Result<Vec<Identity>> {
    let mut chain = Vec::new();
    for dir in path.ancestors() {
        chain.extend(identity(dir)?);
    }
    Ok(chain)
}

/// The same for a path that may contain links. `None` if it does not exist.
fn resolved(path: &Path) -> Result<Option<(PathBuf, Vec<Identity>)>> {
    if identity(path)?.is_none() {
        return Ok(None);
    }
    let real =
        fs::canonicalize(path).with_context(|| format!("Cannot resolve \"{}\"", shown(path)))?;
    let chain = chain(&real)?;
    Ok(Some((real, chain)))
}

// mountinfo writes space, tab, newline and backslash in octal.
fn mount_point(field: &str) -> PathBuf {
    let mut bytes = Vec::new();
    let mut rest = field.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let octal = (first == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match octal {
            Some(byte) => {
                bytes.push(byte);
                rest = &tail[3..];
            }
            None => {
                bytes.push(first);
                rest = tail;
            }
        }
    }
    PathBuf::from(OsString::from_vec(bytes))
}

fn mount_below(path: &Path, mountinfo: &str) -> Option<PathBuf> {
    mountinfo
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .map(mount_point)
        .find(|mount| mount != path && mount.starts_with(path))
}

// The bind into the sandbox is recursive, so a mount inside the directory would expose
// a tree that was never judged.
fn no_mounts_below(path: &Path) -> Result<()> {
    let mountinfo = fs::read("/proc/self/mountinfo").context("Cannot read the mount table")?;
    if let Some(mount) = mount_below(path, &String::from_utf8_lossy(&mountinfo)) {
        bail!(
            "Refusing to expose \"{}\": \"{}\" is mounted inside it",
            shown(path),
            shown(&mount)
        );
    }
    Ok(())
}

/// Refuse directories whose exposure would give away the account or the system.
pub fn check(project: &Project, homes: &[PathBuf]) -> Result<()> {
    let own = chain(&project.path)?;
    ensure!(
        own.first() == Some(&project.identity),
        "The project directory was replaced while it was checked"
    );
    let refuse = |why: &str| -> Result<()> {
        bail!(
            "Refusing to expose \"{}\": {why}. Choose a narrower project directory",
            shown(&project.path)
        )
    };
    if identity(Path::new("/"))? == Some(project.identity) {
        return refuse("it is the root directory");
    }
    // Homes below a system tree, whose subdirectories stay usable.
    let mut inside_own_home = Vec::new();
    for home in homes {
        let mut literal = vec![];
        for secret in SECRETS {
            for dir in home.join(secret).ancestors() {
                literal.extend(identity(dir)?);
            }
            if let Some((_, target)) = resolved(&home.join(secret))?
                && (target.contains(&project.identity) || own.contains(&target[0]))
            {
                return refuse("it holds or lies inside private keys or keyrings");
            }
        }
        if let Some((real, chain)) = resolved(home)? {
            if chain.contains(&project.identity) {
                return refuse("it is or contains your home directory");
            }
            let movable = real == Path::new("/root")
                || SYSTEM.iter().any(|tree| {
                    real.starts_with(tree) && real != Path::new(tree) && real != Path::new("/")
                });
            if movable && own[1..].contains(&chain[0]) {
                inside_own_home.push(chain);
            }
        }
        if literal.contains(&project.identity) {
            return refuse("it lies above your private keys or keyrings");
        }
    }
    for tree in SYSTEM {
        if let Some((_, tree_chain)) = resolved(Path::new(tree))? {
            let id = tree_chain[0];
            if own.contains(&id) && !inside_own_home.iter().any(|home| home.contains(&id)) {
                return refuse(&format!("it belongs to the system tree {tree}"));
            }
        }
    }
    no_mounts_below(&project.path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn refused(path: &Path, homes: &[PathBuf]) -> String {
        match open(path, false).and_then(|p| check(&p, homes)) {
            Ok(()) => panic!("{} was accepted", path.display()),
            Err(e) => format!("{e:#}"),
        }
    }

    #[test]
    fn links_are_refused_in_every_component() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("sibling/sub")).unwrap();
        fs::create_dir(root.join("repo")).unwrap();
        symlink("../sibling", root.join("repo/docs")).unwrap();
        for path in ["repo/docs", "repo/docs/", "repo/docs/sub", "repo/docs/.."] {
            let error = refused(&root.join(path), &[]);
            assert!(
                error.contains("is a symbolic link to \"../sibling\""),
                "{error}"
            );
        }
        let plain = open(&root.join("repo/../sibling/sub"), false).unwrap();
        assert_eq!(plain.path, root.join("sibling/sub"));
        check(&plain, &[]).unwrap();
    }

    #[test]
    fn homes_keys_and_system_trees_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let home = root.join("users/alice");
        for sub in [
            ".ssh/old",
            ".gnupg",
            ".local/share/keyrings",
            "code",
            "keys",
        ] {
            fs::create_dir_all(home.join(sub)).unwrap();
        }
        // A home reached through a link is judged by its identity.
        symlink(&home, root.join("alias")).unwrap();
        for homes in [vec![home.clone()], vec![root.join("alias")]] {
            for path in [
                "users/alice",
                "users",
                "users/alice/.ssh",
                "users/alice/.ssh/old",
                "users/alice/.gnupg",
                "users/alice/.local",
                "users/alice/.local/share",
                "users/alice/.local/share/keyrings",
            ] {
                refused(&root.join(path), &homes);
            }
            refused(&root, &homes);
            check(&open(&home.join("code"), false).unwrap(), &homes).unwrap();
        }
        // A key directory that is a link protects its target.
        fs::remove_dir(home.join(".gnupg")).unwrap();
        symlink("keys", home.join(".gnupg")).unwrap();
        refused(&home.join("keys"), std::slice::from_ref(&home));
        for path in [
            "/",
            "/etc",
            "/usr",
            "/usr/share",
            "/var/tmp",
            "/proc/1",
            "/dev",
        ] {
            refused(Path::new(path), std::slice::from_ref(&home));
        }
        // "/" or a system tree named as the home grants no exception.
        for fake in ["/", "/usr"] {
            refused(Path::new("/usr/share"), &[fake.into()]);
        }
        check(
            &open(Path::new("/usr/share"), false).unwrap(),
            &["/usr/lib".into()],
        )
        .unwrap_err();
    }

    #[test]
    fn a_mount_inside_the_project_is_found() {
        let table = "22 1 8:1 / / rw - ext4 /dev/sda rw\n\
            30 22 0:5 / /srv/code rw - tmpfs t rw\n\
            31 22 8:1 /home/a /srv/code\\040x/home rw - ext4 /dev/sda rw\n";
        assert_eq!(
            mount_below(Path::new("/srv/code x"), table),
            Some("/srv/code x/home".into())
        );
        assert_eq!(mount_below(Path::new("/srv/code"), table), None);
        assert!(mount_below(Path::new("/srv"), table).is_some());
    }

    #[test]
    fn a_replaced_directory_is_not_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let (work, other) = (root.join("work"), root.join("other"));
        fs::create_dir(&work).unwrap();
        fs::create_dir(&other).unwrap();
        let checked = open(&work, false).unwrap();
        reopen(&work, checked.identity).unwrap();
        fs::rename(&work, root.join("moved")).unwrap();
        fs::rename(&other, &work).unwrap();
        assert!(reopen(&work, checked.identity).is_err());
        fs::remove_dir(&work).unwrap();
        symlink("moved", &work).unwrap();
        assert!(reopen(&work, checked.identity).is_err());
    }
}
