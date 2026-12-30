// SPDX-License-Identifier: MPL-2.0
//! Volatile storage: the request for the next boot and the evidence that it holds in this one.
use super::{Store, history, managed::change};
use crate::{kernel_words, parameter};
use anyhow::{Context, Result, bail, ensure};
use rustix::{
    fs::{CWD, RenameFlags, major, minor, renameat_with},
    io::Errno,
    mount::{FsOpenFlags, fsconfig_set_flag, fsopen},
    process::geteuid,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, Metadata},
    io::{ErrorKind, Read},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

const CONFIG: &str = "/etc/tungral/amnesia.conf";
const HEADER: &str = "# Managed by Tungral amnesia\n";
const LIMIT: usize = 256;
const RECOVERY: &str = "tungral.recovery=1";
const SCRUB: &str = "tungral-memory-wipe.service";
const MARKER: &str = "tungral-amnesia-degraded.service";
/// Stops a boot whose volatile home is missing.
const CHECK: &str = "tungral-volatile-home.service";
const UNITS: &str = "/etc/systemd/system";
/// The source name that the boot generator gives its mounts.
const VOLATILE: &str = "tungral-volatile";

#[derive(Debug, PartialEq)]
struct Home {
    name: String,
    uid: u32,
    gid: u32,
}

impl Home {
    /// The boot generator requires exactly one passwd row for the login, spelled like the request.
    fn listed(&self, passwd: &str) -> bool {
        let rows: Vec<Vec<&str>> = passwd
            .lines()
            .map(|line| line.split(':').collect())
            .filter(|f: &Vec<&str>| f[0] == self.name)
            .collect();
        matches!(rows.as_slice(), [f] if f.len() > 5
            && f[2] == self.uid.to_string()
            && f[3] == self.gid.to_string()
            && f[5] == format!("/home/{}", self.name))
    }
}

fn simple_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The content of the config file. v0.2.0 saved no boot line.
struct Request {
    home: Option<Home>,
    boot: Option<String>,
}

impl Request {
    /// Only text that renders back byte for byte is managed. Anything else belongs to someone else.
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.strip_prefix(HEADER)?.lines();
        let home = match lines.next()? {
            "none" => None,
            line => {
                let mut fields = line.split(' ');
                let name = fields.next().filter(|name| simple_name(name))?.to_owned();
                let uid = fields.next()?.parse().ok()?;
                let gid = fields.next()?.parse().ok()?;
                if !(1000..65534).contains(&uid) {
                    return None;
                }
                Some(Home { name, uid, gid })
            }
        };
        let boot = match lines.next() {
            Some(line) => Some(line.strip_prefix("boot ").filter(|id| uuid(id))?.to_owned()),
            None => None,
        };
        let request = Self { home, boot };
        (text.len() <= LIMIT && request.render() == text).then_some(request)
    }

    fn render(&self) -> String {
        let spec = self.home.as_ref().map_or_else(
            || "none".into(),
            |h| format!("{} {} {}", h.name, h.uid, h.gid),
        );
        let boot = self.boot.as_ref().map(|id| format!("boot {id}\n"));
        format!("{HEADER}{spec}\n{}", boot.unwrap_or_default())
    }
}

fn safe(meta: &Metadata, owner: u32) -> bool {
    meta.is_file() && meta.uid() == owner && meta.mode() & 0o7777 == 0o644
}

fn home_spec(uid: u32, passwd: &str) -> Result<Home> {
    ensure!((1000..65534).contains(&uid), "Use a regular local account");
    for line in passwd.lines() {
        let f: Vec<_> = line.split(':').collect();
        if f.len() == 7 && f[2].parse::<u32>() == Ok(uid) {
            let name = f[0];
            ensure!(
                simple_name(name) && f[5] == format!("/home/{name}"),
                "Expected a simple /home/USER path"
            );
            let home = Home {
                name: name.into(),
                uid,
                gid: f[3].parse()?,
            };
            ensure!(
                home.listed(passwd),
                "Expected one canonical /etc/passwd entry for the login"
            );
            return Ok(home);
        }
    }
    bail!("No matching local account")
}

/// Without tmpfs noswap the next boot would stop in emergency mode. The context is never mounted.
fn noswap_supported() -> Result<()> {
    let context = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC)
        .context("Cannot probe the kernel for tmpfs noswap")?;
    fsconfig_set_flag(&context, "noswap").context("The running kernel does not accept tmpfs noswap")
}

fn save_request(
    store: &Store,
    path: &Path,
    home: Option<Home>,
    probe: impl Fn() -> Result<()>,
) -> Result<()> {
    let wanted = Request {
        home,
        boot: Some(store.boot.clone()),
    };
    let text = wanted.render();
    let shown = path.display();
    let needed = |before: Option<&str>| {
        let Some(before) = before else {
            ensure!(
                Request::parse(&text).is_some(),
                "Cannot write a request that the boot would reject to {shown}"
            );
            probe()?;
            return Ok(true);
        };
        let saved = Request::parse(before)
            .with_context(|| format!("Preserving unrecognized content at {shown}"))?;
        ensure!(
            saved.home == wanted.home,
            "A different volatile storage request is saved at {shown}. Run `tungral amnesia off` first"
        );
        ensure!(
            safe(&fs::symlink_metadata(path)?, geteuid().as_raw()),
            "Unsafe owner or mode at {shown}. Run `tungral amnesia off` first"
        );
        Ok(false)
    };
    change(store, path, "amnesia", Some(&text), needed, || Ok(()))
}

fn remove_request(store: &Store, path: &Path) -> Result<()> {
    let needed = |before: Option<&str>| {
        ensure!(
            before.is_none_or(|text| Request::parse(text).is_some()),
            "Preserving unrecognized content at {}",
            path.display()
        );
        Ok(before.is_some())
    };
    change(store, path, "amnesia", None, needed, || Ok(()))
}

/// Move a file that `remove_request` refuses out of the way. The boot then sees no request.
/// Returns the new name, or None when the file was an ordinary request and is removed.
fn set_aside(store: &Store, path: &Path) -> Result<Option<PathBuf>> {
    let ours = saved(path, geteuid().as_raw())
        .is_none_or(|s| s.text.is_some_and(|text| Request::parse(&text).is_some()));
    if ours {
        return remove_request(store, path).map(|()| None);
    }
    let gone = || {
        path.symlink_metadata()
            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
    };
    let rename = || {
        for number in 1..=99 {
            let kept = PathBuf::from(format!("{}.set-aside-{number}", path.display()));
            match renameat_with(CWD, path, CWD, &kept, RenameFlags::NOREPLACE) {
                Ok(()) => return Ok(kept),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e).context(format!("Cannot rename {}", path.display())),
            }
        }
        bail!(
            "Remove earlier files named {}.set-aside-N first",
            path.display()
        )
    };
    let keys = [path.display().to_string()];
    history::record(store, "amnesia", &keys, false, rename, || Some(gone())).map(Some)
}

/// `aside` applies to a removal and returns the new name of a file that Tungral did not write.
pub fn amnesia(enable: bool, home: bool, aside: bool) -> Result<Option<PathBuf>> {
    ensure!(geteuid().is_root(), "Administrator privileges required");
    let path = Path::new(CONFIG);
    if aside {
        return set_aside(&Store::host()?, path);
    }
    if !enable {
        return remove_request(&Store::host()?, path).map(|()| None);
    }
    let home = if home {
        let uid = std::env::var("SUDO_UID")
            .context("Run via sudo from the intended account")?
            .parse()?;
        let home = home_spec(uid, &fs::read_to_string("/etc/passwd")?)?;
        let dir = Path::new("/home").join(&home.name);
        ensure!(
            dir.canonicalize()? == dir && dir.is_dir(),
            "Unsafe home directory"
        );
        let units = Path::new(UNITS);
        ensure!(
            units.join(CHECK).is_file() && units.join("sysinit.target.wants").join(CHECK).is_file(),
            "Install and enable {CHECK} first, which stops a boot without the volatile home"
        );
        Some(home)
    } else {
        None
    };
    ensure!(
        Path::new("/etc/systemd/system-generators/tungral-amnesia").is_file()
            && Path::new("/usr/local/lib/systemd/system")
                .join(SCRUB)
                .is_file(),
        "Install the amnesia generator and shutdown unit first"
    );
    save_request(&Store::host()?, path, home, noswap_supported).map(|()| None)
}

/// What exists at the config path. `text` is None when it is not a readable regular file.
struct Saved {
    text: Option<String>,
    safe: bool,
}

fn saved(path: &Path, owner: u32) -> Option<Saved> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(_) => {
            return Some(Saved {
                text: None,
                safe: false,
            });
        }
    };
    let mut text = String::new();
    let read = meta.is_file()
        && File::open(path)
            .and_then(|file| file.take(LIMIT as u64 + 1).read_to_string(&mut text))
            .is_ok();
    Some(Saved {
        text: read.then_some(text),
        safe: safe(&meta, owner),
    })
}

/// Metadata of the directory that a lookup of a path lands on.
#[derive(Clone, Copy)]
struct Node {
    device: (u32, u32),
    mode: u32,
    uid: u32,
    gid: u32,
}

struct Units {
    scrub: String,
    marker_loaded: bool,
    check: String,
}

fn property<'a>(shown: &'a str, unit: &str, key: &str) -> Option<&'a str> {
    shown
        .split("\n\n")
        .find(|block| block.lines().any(|l| l.strip_prefix("Id=") == Some(unit)))?
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

fn units(shown: &str) -> Option<Units> {
    Some(Units {
        scrub: property(shown, SCRUB, "ActiveState")?.to_owned(),
        marker_loaded: property(shown, MARKER, "LoadState")? == "loaded",
        check: property(shown, CHECK, "ActiveState")?.to_owned(),
    })
}

fn query_units() -> Option<Units> {
    let out = crate::probe::bounded(
        Command::new("/usr/bin/systemctl")
            .args(["show", "--no-pager"])
            .args(["-p", "Id", "-p", "LoadState", "-p", "ActiveState"])
            .args([SCRUB, MARKER, CHECK])
            .env("LC_ALL", "C"),
        crate::probe::HELPER,
    )
    .ok()?;
    let found = units(std::str::from_utf8(&out.stdout).ok()?).filter(|_| out.status.success());
    if found.is_none() {
        crate::probe::failed("systemctl show", "the scrub units cannot be queried");
    }
    found
}

/// One mountinfo line.
struct Entry<'a> {
    id: u64,
    parent: u64,
    device: (u32, u32),
    root: String,
    point: String,
    options: &'a str,
    fstype: &'a str,
    source: String,
    superblock: &'a str,
}

fn has(options: &str, flag: &str) -> bool {
    options.split(',').any(|option| option == flag)
}

/// mountinfo writes space, tab, newline and backslash as three octal digits.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut plain = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = bytes
            .get(at + 1..at + 4)
            .filter(|_| bytes[at] == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        plain.push(code.unwrap_or(bytes[at]));
        at += if code.is_some() { 4 } else { 1 };
    }
    String::from_utf8_lossy(&plain).into_owned()
}

impl<'a> Entry<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (left, right) = line.split_once(" - ")?;
        let mut left = left.split(' ');
        let id = left.next()?.parse().ok()?;
        let parent = left.next()?.parse().ok()?;
        let (high, low) = left.next()?.split_once(':')?;
        let mut right = right.split(' ');
        Some(Self {
            id,
            parent,
            device: (high.parse().ok()?, low.parse().ok()?),
            root: unescape(left.next()?),
            point: unescape(left.next()?),
            options: left.next()?,
            fstype: right.next()?,
            source: unescape(right.next()?),
            superblock: right.next()?,
        })
    }

    fn keeps_writes(&self) -> bool {
        !has(self.options, "ro")
            && !has(self.superblock, "ro")
            && (self.source.starts_with("/dev/")
                || matches!(
                    self.fstype,
                    "zfs" | "nfs" | "nfs4" | "cifs" | "9p" | "virtiofs"
                ))
    }

    /// An explicit tmpfs size. Zero means unlimited.
    fn limit_kib(&self) -> Option<u64> {
        self.superblock
            .split(',')
            .find_map(|o| o.strip_prefix("size=")?.strip_suffix('k')?.parse().ok())
            .filter(|&kib| kib > 0)
    }
}

/// The mount that a lookup of `path` lands on. The device number rejects mounts hidden from above
/// and the parent test picks the top of a stack that shares one device.
fn visible<'t, 'a>(
    table: &'t [Entry<'a>],
    path: &str,
    device: (u32, u32),
) -> Option<&'t Entry<'a>> {
    table
        .iter()
        .rev()
        .filter(|e| e.point == path && e.device == device)
        .find(|e| !table.iter().any(|o| o.parent == e.id && o.point == path))
}

/// True when `entry` hangs below the mount `top`. Other mounts under the same name are hidden.
fn hangs_below(table: &[Entry], entry: &Entry, top: u64) -> bool {
    let mut parent = entry.parent;
    for _ in 0..table.len() {
        if parent == top {
            return true;
        }
        match table.iter().find(|e| e.id == parent) {
            Some(next) => parent = next.parent,
            None => break,
        }
    }
    false
}

fn runtime_uid(point: &str) -> Option<u32> {
    point.strip_prefix("/run/user/")?.parse().ok()
}

#[derive(Serialize)]
struct Mounted<'a> {
    fstype: &'a str,
    nosuid: bool,
    nodev: bool,
    noswap: bool,
    limit_kib: Option<u64>,
    mode: String,
    uid: u32,
    gid: u32,
    protected: bool,
}

fn mounted(found: Option<(&Entry, Node)>, protected: bool) -> Value {
    json!(found.map(|(entry, node)| Mounted {
        fstype: entry.fstype,
        nosuid: has(entry.options, "nosuid"),
        nodev: has(entry.options, "nodev"),
        noswap: has(entry.superblock, "noswap"),
        limit_kib: entry.limit_kib(),
        mode: format!("{:04o}", node.mode & 0o7777),
        uid: node.uid,
        gid: node.gid,
        protected,
    }))
}

/// Homes that this boot keeps in memory, from a mount table. None when there is no table to read.
pub fn temporary_homes(mountinfo: Option<&str>) -> Option<Vec<String>> {
    let table = mountinfo.filter(|text| !text.is_empty())?;
    Some(
        table
            .lines()
            .filter_map(Entry::parse)
            .filter(|e| e.fstype == "tmpfs" && e.source == VOLATILE)
            .filter(|e| e.point.starts_with("/home/"))
            .map(|e| e.point)
            .collect(),
    )
}

/// The block device behind a swap entry.
struct Device {
    name: String,
    /// Where zram may write its pages back to.
    backing: Option<String>,
    dm_uuid: String,
    dm_name: String,
}

impl Device {
    fn find(path: &str) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        if !meta.file_type().is_block_device() {
            return None;
        }
        let sys = format!(
            "/sys/dev/block/{}:{}",
            major(meta.rdev()),
            minor(meta.rdev())
        );
        let link = fs::canonicalize(&sys).ok()?;
        let line = |name: &str| crate::read(format!("{sys}/{name}")).unwrap_or_default();
        let backing = match fs::read_to_string(format!("{sys}/backing_dev")) {
            Ok(text) => Some(text.trim().to_owned()).filter(|device| device != "none"),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => Some("unreadable".into()),
        };
        Some(Self {
            name: link.file_name()?.to_string_lossy().into_owned(),
            backing,
            dm_uuid: line("dm/uuid"),
            dm_name: line("dm/name"),
        })
    }
}

#[derive(Serialize)]
struct Swap {
    device: String,
    #[serde(rename = "type")]
    class: String,
    kind: &'static str,
    persistent: bool,
}

/// True when every crypttab line of the mapping draws a new key from the kernel at each start.
fn random_key(crypttab: &str, name: &str) -> bool {
    let rows: Vec<Vec<&str>> = crypttab
        .lines()
        .map(|line| line.split_ascii_whitespace().collect())
        .filter(|row: &Vec<&str>| row.first() == Some(&name))
        .collect();
    !rows.is_empty()
        && rows.iter().all(|row| {
            matches!(
                row.get(2),
                Some(&("/dev/urandom" | "/dev/random" | "/dev/hwrng"))
            ) && !row
                .get(3)
                .is_some_and(|options| options.split(',').any(|o| o.starts_with("keyscript=")))
        })
}

/// The kernel's reading of a boolean parameter. An unknown word changes nothing.
fn kernel_bool(value: &str) -> Option<bool> {
    match value.as_bytes() {
        [b'y' | b'Y' | b't' | b'T' | b'1', ..] | [b'o' | b'O', b'n' | b'N', ..] => Some(true),
        [b'n' | b'N' | b'f' | b'F' | b'0', ..] | [b'o' | b'O', b'f' | b'F', ..] => Some(false),
        _ => None,
    }
}

/// Memory that can outlive the volatile mounts, judged from the fields of a status report.
pub fn residue_warnings(report: &Value) -> Vec<String> {
    let mut found: Vec<String> = report["swap"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|swap| swap["persistent"] == true)
        .map(|swap| {
            let reason = match swap["kind"].as_str() {
                Some("zram") => "zram with a writeback device",
                Some("plain_dm_crypt") => "dm-crypt without a random key in /etc/crypttab",
                _ => "neither zram nor plain dm-crypt",
            };
            format!(
                "{} is active swap that can keep memory on persistent storage ({reason}).",
                swap["device"].as_str().unwrap_or_default()
            )
        })
        .collect();
    let tail = "freed memory beyond the bounded scrub keeps its content after shutdown";
    match report["init_on_free"].as_bool() {
        Some(true) => {}
        Some(false) => found.push(format!(
            "init_on_free=1 is not in effect, so {tail}. With GRUB, `sudo tungral kernel-args` shows how to set it."
        )),
        None => found.push(format!(
            "init_on_free=1 cannot be confirmed. Without it {tail}."
        )),
    }
    found
}

/// Everything the report is judged from.
struct Facts {
    config: Option<Saved>,
    boot: String,
    cmdline: String,
    mountinfo: String,
    nodes: BTreeMap<String, Node>,
    passwd: String,
    swaps: String,
    devices: BTreeMap<String, Device>,
    /// None when the file exists and cannot be read.
    crypttab: Option<String>,
    kernel_config: Option<String>,
    power_state: Option<String>,
    resume: Option<String>,
    lockdown: String,
    memory_kib: u64,
    units: Option<Units>,
}

/// Device paths in /proc/swaps use the same octal escapes as mountinfo.
fn swap_rows(swaps: &str) -> impl Iterator<Item = (String, &str)> {
    swaps.lines().skip(1).filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let device = unescape(fields.next()?);
        Some((device, fields.next().unwrap_or_default()))
    })
}

/// A missing file reads as empty, which counts as missing evidence.
fn text(path: &str) -> Result<String> {
    match fs::read(path) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("Cannot read {path}")),
    }
}

impl Facts {
    fn gather() -> Result<Self> {
        let config = saved(Path::new(CONFIG), 0);
        let mountinfo = text("/proc/self/mountinfo")?;
        let mut paths: Vec<String> = ["/tmp", "/var/tmp", "/run/user"].map(String::from).into();
        paths.extend(
            config
                .as_ref()
                .and_then(|c| Request::parse(c.text.as_deref()?)?.home)
                .map(|home| format!("/home/{}", home.name)),
        );
        paths.extend(
            mountinfo
                .lines()
                .filter_map(Entry::parse)
                .filter(|e| runtime_uid(&e.point).is_some())
                .map(|e| e.point),
        );
        let nodes = paths
            .into_iter()
            .filter_map(|path| {
                let meta = fs::symlink_metadata(&path).ok()?;
                let node = Node {
                    device: (major(meta.dev()), minor(meta.dev())),
                    mode: meta.mode(),
                    uid: meta.uid(),
                    gid: meta.gid(),
                };
                Some((path, node))
            })
            .collect();
        let swaps = text("/proc/swaps")?;
        let devices = swap_rows(&swaps)
            .filter_map(|(path, _)| Device::find(&path).map(|device| (path, device)))
            .collect();
        Ok(Self {
            config,
            boot: text("/proc/sys/kernel/random/boot_id")?.trim().to_owned(),
            cmdline: text("/proc/cmdline")?,
            mountinfo,
            nodes,
            passwd: text("/etc/passwd")?,
            swaps,
            devices,
            crypttab: text("/etc/crypttab").ok(),
            kernel_config: crate::read("/proc/sys/kernel/osrelease")
                .and_then(|release| crate::read(format!("/boot/config-{release}"))),
            power_state: crate::read("/sys/power/state"),
            resume: crate::read("/sys/power/resume"),
            lockdown: text("/sys/kernel/security/lockdown")?,
            memory_kib: text("/proc/meminfo")?
                .lines()
                .find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next())
                .and_then(|kib| kib.parse().ok())
                .unwrap_or_default(),
            units: query_units(),
        })
    }

    fn swap_entries(&self) -> Vec<Swap> {
        swap_rows(&self.swaps)
            .map(|(path, class)| {
                let found = self.devices.get(&path);
                let zram = |d: &Device| {
                    d.name
                        .strip_prefix("zram")
                        .is_some_and(|n| n.parse::<u32>().is_ok())
                };
                let (kind, persistent) = match found {
                    Some(d) if zram(d) => ("zram", d.backing.is_some()),
                    Some(d) if d.dm_uuid.starts_with("CRYPT-PLAIN-") => {
                        let keys = self.crypttab.as_deref().unwrap_or_default();
                        ("plain_dm_crypt", !random_key(keys, &d.dm_name))
                    }
                    _ => ("other", true),
                };
                Swap {
                    device: path,
                    class: class.to_owned(),
                    kind,
                    persistent,
                }
            })
            .collect()
    }

    /// The last value on the command line wins over the default the kernel was built with.
    fn init_on_free(&self) -> Option<bool> {
        let set = kernel_words(&self.cmdline)
            .filter(|word| parameter(word) == "init_on_free")
            .filter_map(|word| kernel_bool(word.split_once('=')?.1))
            .last();
        set.or_else(|| {
            let built = self.kernel_config.as_deref()?;
            Some(
                built
                    .lines()
                    .any(|l| l == "CONFIG_INIT_ON_FREE_DEFAULT_ON=y"),
            )
        })
    }

    /// None when the kernel's sleep states cannot be read.
    fn hibernation(&self, swaps: &[Swap]) -> Option<bool> {
        let states = self.power_state.as_deref()?;
        let locked = ["[integrity]", "[confidentiality]"]
            .iter()
            .any(|mode| self.lockdown.contains(mode));
        let resume = self.resume.as_deref().is_some_and(|device| device != "0:0");
        Some(
            !locked
                && states.split_ascii_whitespace().any(|state| state == "disk")
                && (resume || swaps.iter().any(|s| s.kind != "zram")),
        )
    }

    fn recovery(&self) -> bool {
        self.cmdline.split_ascii_whitespace().any(|t| t == RECOVERY)
    }

    /// The saved request, unless its file is unsafe or is not one that Tungral wrote.
    fn request(&self) -> Option<Request> {
        let config = self.config.as_ref().filter(|config| config.safe)?;
        Request::parse(config.text.as_deref()?)
    }

    /// Why nobody may log in during this boot: a home was to be volatile and writes to it would
    /// reach the disk. Everything else that is wrong with the storage is left to the report.
    fn login_block(&self) -> Option<String> {
        self.config.as_ref().filter(|_| !self.recovery())?;
        let Some(request) = self.request() else {
            return Some(format!(
                "{CONFIG} is unsafe or was not written by Tungral, so it does not tell whether a \
                 home was to be volatile."
            ));
        };
        // A request saved during this boot takes effect at the next one.
        let home = request
            .home
            .filter(|_| request.boot.as_ref() != Some(&self.boot))?;
        let path = format!("/home/{}", home.name);
        if !home.listed(&self.passwd) {
            return Some(format!(
                "/etc/passwd does not match the account saved for {path}."
            ));
        }
        let table: Vec<Entry> = self.mountinfo.lines().filter_map(Entry::parse).collect();
        let entry = self
            .nodes
            .get(&path)
            .and_then(|node| visible(&table, &path, node.device));
        match entry {
            None => Some(format!("{path} is not a separate mount.")),
            Some(e) if e.fstype != "tmpfs" || e.root != "/" => {
                Some(format!("{path} is not a temporary file system."))
            }
            Some(e) if !has(e.superblock, "noswap") => {
                Some(format!("{path} is mounted without noswap."))
            }
            Some(_) => None,
        }
    }

    fn report(&self) -> Value {
        let table: Vec<Entry> = self.mountinfo.lines().filter_map(Entry::parse).collect();
        let find = |path: &str| {
            let node = *self.nodes.get(path)?;
            Some((visible(&table, path, node.device)?, node))
        };
        let configured = self.config.is_some();
        let request = self
            .config
            .as_ref()
            .and_then(|c| Request::parse(c.text.as_deref()?));
        let safe = self.config.as_ref().is_some_and(|c| c.safe);
        let valid = request.as_ref().filter(|_| safe);
        let home = request.as_ref().and_then(|r| r.home.as_ref());
        let recovery = self.recovery();
        let swaps = self.swap_entries();
        let swap = !swaps.is_empty();
        let mut issues = Vec::new();
        if configured && !safe {
            issues.push(format!(
                "{CONFIG} is not a root-owned regular file with mode 0644."
            ));
        }
        if configured && request.is_none() {
            issues.push(format!(
                "{CONFIG} does not hold a request that Tungral wrote."
            ));
        }
        if let Some(home) = home.filter(|home| !home.listed(&self.passwd)) {
            issues.push(format!(
                "/etc/passwd does not match the account saved for /home/{}.",
                home.name
            ));
        }

        // Path, size percentage, exact mode (None means private), owner and group.
        let mut volatile = vec![
            ("/tmp".to_owned(), 25, Some(0o1777), 0, 0),
            ("/var/tmp".into(), 15, Some(0o1777), 0, 0),
            ("/run/user".into(), 10, Some(0o755), 0, 0),
        ];
        if let Some(home) = home {
            volatile.push((format!("/home/{}", home.name), 30, None, home.uid, home.gid));
        }
        let mut mounts = Map::new();
        for (path, percent, mode, uid, gid) in volatile {
            let before = issues.len();
            let found = find(&path);
            if let Some((entry, node)) = found {
                if entry.root != "/" {
                    issues.push(format!(
                        "{path} shows only a subdirectory of a file system."
                    ));
                }
                if entry.fstype != "tmpfs" {
                    issues.push(format!("{path} is {} instead of tmpfs.", entry.fstype));
                } else {
                    for (options, flag) in [
                        (entry.options, "nosuid"),
                        (entry.options, "nodev"),
                        (entry.superblock, "noswap"),
                    ] {
                        if !has(options, flag) {
                            issues.push(format!("{path} is mounted without {flag}."));
                        }
                    }
                    match entry.limit_kib() {
                        None => issues.push(format!("{path} has no explicit size limit.")),
                        Some(kib)
                            if kib.saturating_mul(100)
                                > self.memory_kib.saturating_mul(percent + 1) =>
                        {
                            issues.push(format!(
                                "{path} has a size limit above {percent}% of memory."
                            ));
                        }
                        Some(_) => {}
                    }
                }
                let permissions = node.mode & 0o7777;
                let expected = mode.map_or(permissions & 0o077 == 0, |mode| permissions == mode);
                if !expected || node.uid != uid || node.gid != gid {
                    issues.push(format!("{path} has an unexpected mode or owner."));
                }
            } else {
                issues.push(format!("{path} is not a separate mount."));
            }
            // Direct children of /run/user are judged below as login directories.
            let submounts = table.iter().filter(|e| {
                path != "/run/user"
                    && e.point
                        .strip_prefix(&path)
                        .is_some_and(|rest| rest.starts_with('/'))
                    && found.is_none_or(|(top, _)| hangs_below(&table, e, top.id))
                    && e.keeps_writes()
            });
            for sub in submounts {
                issues.push(format!(
                    "{} keeps writes below {path} on persistent storage.",
                    sub.point
                ));
            }
            let value = mounted(found, issues.len() == before);
            mounts.insert(path, value);
        }

        let runtime_top = find("/run/user").map(|(top, _)| top.id);
        let runtime: BTreeSet<&str> = table
            .iter()
            .filter(|e| {
                runtime_uid(&e.point).is_some()
                    && runtime_top.is_none_or(|top| hangs_below(&table, e, top))
            })
            .map(|e| e.point.as_str())
            .collect();
        let mut user_runtime = Map::new();
        for path in runtime {
            let before = issues.len();
            let found = find(path);
            if let Some((entry, node)) = found {
                if entry.fstype != "tmpfs" {
                    issues.push(format!("{path} is {} instead of tmpfs.", entry.fstype));
                } else {
                    for flag in ["nosuid", "nodev"] {
                        if !has(entry.options, flag) {
                            issues.push(format!("{path} is mounted without {flag}."));
                        }
                    }
                    if swap && !has(entry.superblock, "noswap") {
                        issues.push(format!(
                            "{path} is mounted without noswap while swap is active."
                        ));
                    }
                }
                if Some(node.uid) != runtime_uid(path) || node.mode & 0o077 != 0 {
                    issues.push(format!("{path} has an unexpected mode or owner."));
                }
            } else {
                issues.push(format!("{path} cannot be inspected."));
            }
            user_runtime.insert(path.to_owned(), mounted(found, issues.len() == before));
        }

        let scrub = self.units.as_ref().map(|u| u.scrub.as_str());
        match &self.units {
            Some(units) => {
                if units.scrub != "active" {
                    issues.push(format!(
                        "{SCRUB} is not active, so the shutdown scrub will not run."
                    ));
                }
                if units.marker_loaded {
                    issues.push(format!(
                        "{MARKER} is loaded because the boot generator found the storage incomplete."
                    ));
                }
                if home.is_some() && units.check != "active" {
                    issues.push(format!(
                        "{CHECK} did not run in this boot, so a missing volatile home does not stop the login."
                    ));
                }
            }
            None if request.is_some() => {
                issues.push(format!("The state of {SCRUB} and {MARKER} cannot be read."));
            }
            None => {}
        }

        let residue = json!({"swap":swaps,"init_on_free":self.init_on_free()});
        issues.extend(residue_warnings(&residue));

        // After `off` the previous boot policy stays live until the reboot.
        let leftover = scrub == Some("active")
            || ["/tmp", "/var/tmp"].iter().all(|path| {
                find(path).is_some_and(|(e, _)| e.fstype == "tmpfs" && has(e.superblock, "noswap"))
            });
        let this_boot = valid.is_some_and(|r| r.boot.as_ref() == Some(&self.boot));
        let state = if configured && recovery {
            "recovery"
        } else if this_boot || (!configured && leftover) {
            "pending_reboot"
        } else if !configured {
            "off"
        } else if valid.is_some() && issues.is_empty() {
            "active"
        } else {
            "degraded"
        };
        if state == "off" {
            issues.clear();
        }
        json!({"state":state,"requested":request.is_some(),"configured":configured,
            "home":home.map(|h| &h.name),"recovery_boot":recovery,"issues":issues,
            "mounts":mounts,"user_runtime":user_runtime,"swap_active":swap,"scrub_unit":scrub,
            "swap":residue["swap"],"init_on_free":residue["init_on_free"],
            "hibernation_possible":self.hibernation(&swaps)})
    }
}

pub fn status() -> Result<Value> {
    Ok(Facts::gather()?.report())
}

/// Whether sulogin lets anyone in with this shadow file. It refuses a locked root account.
fn root_can_sign_in(shadow: &str) -> bool {
    shadow
        .lines()
        .filter_map(|line| line.strip_prefix("root:")?.split(':').next())
        .next()
        .is_some_and(|password| !password.starts_with(['!', '*']))
}

/// What to know before the next boot can be stopped: a closed emergency console needs another way.
pub fn console_warning() -> Option<&'static str> {
    let shadow = fs::read_to_string("/etc/shadow").unwrap_or_default();
    (!root_can_sign_in(&shadow)).then_some(
        "The root account has no usable password. If the volatile home is missing at a boot, the boot \
         stops and the emergency console stays closed. Repair it then with the recovery entry or with \
         tungral.recovery=1 on the kernel command line.",
    )
}

fn unit_property(unit: &str, name: &str) -> Option<String> {
    let mut show = Command::new("/usr/bin/systemctl");
    show.args(["show", "--no-pager", "--value", "-p", name, "--", unit]);
    let out = crate::probe::bounded(&mut show, crate::probe::HELPER).ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    out.status.success().then(|| text.trim().to_owned())
}

/// Fail before anyone can log in when a home was to be volatile and is not. The unit that runs
/// this then replaces the boot with the emergency console.
pub fn check_home() -> Result<()> {
    let (reason, off) = match Facts::gather() {
        Ok(facts) => match facts.login_block() {
            // A file that Tungral did not write is kept under another name.
            Some(reason) if facts.request().is_none() => {
                (reason, "tungral amnesia off --set-aside")
            }
            Some(reason) => (reason, "tungral amnesia off"),
            None => return Ok(()),
        },
        // A boot that cannot be judged does not go on either.
        Err(e) => (
            format!("The storage cannot be inspected: {e:#}."),
            "tungral amnesia off",
        ),
    };
    // The unit runs before sysinit.target. Afterwards someone may be working, for example when an
    // upgrade brought the unit, and the emergency console would end their session.
    if unit_property("sysinit.target", "ActiveState").as_deref() == Some("active") {
        eprintln!(
            "{reason} The system is already up, so it is not stopped. The next boot stops unless \
             the cause is corrected or `{off}` withdraws the request."
        );
        return Ok(());
    }
    // A splash screen would cover the message.
    let mut splash = Command::new("/usr/bin/plymouth");
    let _ = crate::probe::bounded(splash.args(["--wait", "quit"]), crate::probe::HELPER);
    eprintln!(
        "\nTungral stopped this boot before anyone can log in.\n\
         A home was to be volatile and is not, so its files would stay on the disk.\n\
         Reason: {reason}"
    );
    if console_warning().is_none() {
        eprintln!(
            "To repair, enter the root password below and correct the cause, or run\n  \
             {off}\nto use the home on the disk. Then run\n  systemctl reboot"
        );
    } else {
        eprintln!(
            "The root account has no usable password, so the console below stays closed. To repair,\n\
             restart with the recovery entry, or with tungral.recovery=1 on the kernel command line.\n\
             After logging in, run\n  sudo {off}\nto use the home on the disk, and restart."
        );
    }
    // Without an emergency console nothing would replace the boot, so it is held here instead.
    let unavailable = ["emergency.target", "emergency.service"]
        .iter()
        .any(|unit| unit_property(unit, "LoadState").is_some_and(|state| state != "loaded"));
    if unavailable {
        eprintln!("The emergency console is masked or missing. Restart with Ctrl+Alt+Del.");
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
    bail!("The volatile home is missing")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const BOOT: &str = "11111111-2222-4333-8444-555555555555";
    const EARLIER: &str = "99999999-2222-4333-8444-555555555555";
    const ALICE: &str = "alice:x:1000:1001::/home/alice:/bin/sh\n";
    const MOUNTS: &str = "\
21 1 254:1 / / rw,relatime - ext4 /dev/vda1 rw
30 21 0:30 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=250000k,noswap
31 21 0:31 / /var/tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=150000k,noswap
32 21 0:32 / /run/user rw,nosuid,nodev - tmpfs tmpfs rw,size=100000k,noswap
33 32 0:33 / /run/user/1000 rw,nosuid,nodev - tmpfs tmpfs rw,size=100000k
34 21 0:34 / /home/alice rw,nosuid,nodev - tmpfs tmpfs rw,size=300000k,noswap
";

    fn home(uid: u32) -> Home {
        Home {
            name: "alice".into(),
            uid,
            gid: 1001,
        }
    }

    fn request(spec: &str, boot: &str) -> Option<Saved> {
        Some(Saved {
            text: Some(format!("{HEADER}{spec}\nboot {boot}\n")),
            safe: true,
        })
    }

    fn node(minor: u32, mode: u32, uid: u32, gid: u32) -> Node {
        Node {
            device: (0, minor),
            mode: 0o040000 | mode,
            uid,
            gid,
        }
    }

    /// A later boot than the request, with every mount in place.
    fn healthy() -> Facts {
        Facts {
            config: request("alice 1000 1001", EARLIER),
            boot: BOOT.into(),
            cmdline: "root=/dev/vda1 quiet init_on_free=1".into(),
            mountinfo: MOUNTS.into(),
            nodes: [
                ("/tmp", node(30, 0o1777, 0, 0)),
                ("/var/tmp", node(31, 0o1777, 0, 0)),
                ("/run/user", node(32, 0o755, 0, 0)),
                ("/run/user/1000", node(33, 0o700, 1000, 1001)),
                ("/home/alice", node(34, 0o700, 1000, 1001)),
            ]
            .map(|(path, node)| (path.to_owned(), node))
            .into(),
            passwd: ALICE.into(),
            swaps: "Filename Type Size Used Priority\n".into(),
            devices: BTreeMap::new(),
            crypttab: Some(String::new()),
            kernel_config: Some("# CONFIG_INIT_ON_FREE_DEFAULT_ON is not set\n".into()),
            power_state: Some("freeze mem disk".into()),
            resume: Some("0:0".into()),
            lockdown: "[none] integrity confidentiality".into(),
            memory_kib: 1_000_000,
            units: Some(Units {
                scrub: "active".into(),
                marker_loaded: false,
                check: "active".into(),
            }),
        }
    }

    fn with(edit: impl FnOnce(&mut Facts)) -> Value {
        let mut facts = healthy();
        edit(&mut facts);
        facts.report()
    }

    fn mounts(from: &str, to: &str) -> impl FnOnce(&mut Facts) {
        assert!(MOUNTS.contains(from), "{from}");
        let text = MOUNTS.replacen(from, to, 1);
        move |facts| facts.mountinfo = text
    }

    /// Adds mounts and sets the device that a lookup of `path` then reports.
    fn over(lines: &str, path: &str, device: (u32, u32)) -> impl FnOnce(&mut Facts) {
        let (lines, path) = (lines.to_owned(), path.to_owned());
        move |facts| {
            facts.mountinfo += &lines;
            facts.nodes.get_mut(&path).unwrap().device = device;
        }
    }

    #[track_caller]
    fn degraded(report: &Value, issue: &str) {
        assert_eq!(report["state"], "degraded", "{report}");
        let issues = report["issues"].as_array().unwrap();
        assert!(
            issues.iter().any(|i| i.as_str().unwrap().contains(issue)),
            "{issue}: {report}"
        );
    }

    #[track_caller]
    fn active(report: &Value) {
        assert_eq!(report["state"], "active", "{report}");
        assert_eq!(report["issues"], json!([]));
    }

    #[test]
    fn only_exact_renderings_are_managed() {
        for spec in ["none", "alice 1000 1001", "A_9 65533 4294967295"] {
            for text in [
                format!("{HEADER}{spec}\n"),
                format!("{HEADER}{spec}\nboot {BOOT}\n"),
            ] {
                assert_eq!(Request::parse(&text).unwrap().render(), text);
            }
        }
        let long = "a".repeat(LIMIT);
        let bad = [
            String::new(),
            "local setting".into(),
            HEADER.into(),
            format!("{HEADER}none"),
            format!("{HEADER}none\n\n"),
            format!("{HEADER}none\n# local note\n"),
            format!("{HEADER}none\nboot {BOOT}\nkeep\n"),
            format!("{HEADER}none\nboot {BOOT}"),
            format!("{HEADER}none\nboot short\n"),
            format!("{HEADER}none\nboot {}\n", BOOT.replace('1', "A")),
            format!("{HEADER}none \n"),
            format!("{HEADER}none\r\n"),
            format!("{HEADER}alice 1000\n"),
            format!("{HEADER}alice 1000 1001 1\n"),
            format!("{HEADER}alice  1000 1001\n"),
            format!("{HEADER}al-ice 1000 1001\n"),
            format!("{HEADER}alice 999 1001\n"),
            format!("{HEADER}alice 65534 1001\n"),
            format!("{HEADER}alice 01000 1001\n"),
            format!("{HEADER}alice +1000 1001\n"),
            format!("{HEADER}alice 1000 4294967296\n"),
            format!("{HEADER}{long} 1000 1001\n"),
            "# Managed by Tungral amnesia, edited\nnone\n".into(),
        ];
        for text in bad {
            assert!(Request::parse(&text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn only_dedicated_homes() {
        assert_eq!(home_spec(1000, ALICE).unwrap(), home(1000));
        assert!(home_spec(0, "root:x:0:0::/root:/bin/sh").is_err());
        assert!(home_spec(1000, "alice:x:1000:1001::/var:/bin/sh").is_err());
        assert!(home_spec(1000, "al ice:x:1000:1001::/home/al ice:/bin/sh").is_err());
        assert!(home_spec(1000, &ALICE.repeat(2)).is_err());
    }

    fn fixture(root: &Path) -> Store {
        Store {
            sys: root.into(),
            active: root.join("active"),
            state: root.join("state"),
            boot: BOOT.into(),
        }
    }

    fn put(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn accept() -> Result<()> {
        Ok(())
    }

    fn unused() -> Result<()> {
        panic!("probed although nothing is saved")
    }

    #[test]
    fn a_saved_request_changes_only_through_off() {
        let dir = tempfile::tempdir().unwrap();
        let store = fixture(dir.path());
        let file = dir.path().join("etc/amnesia.conf");
        save_request(&store, &file, None, accept).unwrap();
        let written = format!("{HEADER}none\nboot {BOOT}\n");
        assert_eq!(fs::read_to_string(&file).unwrap(), written);
        assert!(safe(&fs::metadata(&file).unwrap(), geteuid().as_raw()));

        for earlier in [
            format!("{HEADER}none\nboot {EARLIER}\n"),
            format!("{HEADER}none\n"),
        ] {
            put(&file, &earlier, 0o644);
            save_request(&store, &file, None, unused).unwrap();
            assert_eq!(fs::read_to_string(&file).unwrap(), earlier);
            let error = save_request(&store, &file, Some(home(1000)), unused).unwrap_err();
            assert!(format!("{error:#}").contains("amnesia off"), "{error:#}");
            assert_eq!(fs::read_to_string(&file).unwrap(), earlier);
            remove_request(&store, &file).unwrap();
            assert!(!file.exists());
        }
        remove_request(&store, &file).unwrap();

        put(&file, &written, 0o666);
        assert!(save_request(&store, &file, None, unused).is_err());
        assert!(file.exists());
        remove_request(&store, &file).unwrap();
    }

    #[test]
    fn unrecognized_content_is_preserved_and_logged() {
        let dir = tempfile::tempdir().unwrap();
        let store = fixture(dir.path());
        let file = dir.path().join("amnesia.conf");
        let edited = format!("{HEADER}none\n# local note\n");
        put(&file, &edited, 0o644);
        for result in [
            remove_request(&store, &file),
            save_request(&store, &file, None, unused),
        ] {
            let error = format!("{:#}", result.unwrap_err());
            assert!(error.contains(file.to_str().unwrap()), "{error}");
            assert_eq!(fs::read_to_string(&file).unwrap(), edited);
        }
        fs::write(&file, [0xff]).unwrap();
        let error = format!("{:#}", remove_request(&store, &file).unwrap_err());
        assert!(error.contains(file.to_str().unwrap()), "{error}");
        fs::remove_file(&file).unwrap();
        symlink(dir.path().join("elsewhere"), &file).unwrap();
        assert!(remove_request(&store, &file).is_err());
        assert!(save_request(&store, &file, None, unused).is_err());
        assert!(file.symlink_metadata().unwrap().is_symlink());

        let rows = fs::read_to_string(store.state.join("audit.jsonl")).unwrap();
        let results: Vec<_> = rows
            .lines()
            .map(|row| serde_json::from_str::<Value>(row).unwrap()["result"].clone())
            .collect();
        assert_eq!(results, ["begin", "failed"].repeat(5));
    }

    #[test]
    fn nothing_is_saved_without_noswap() {
        let dir = tempfile::tempdir().unwrap();
        let store = fixture(dir.path());
        let file = dir.path().join("amnesia.conf");
        assert!(save_request(&store, &file, None, || bail!("unsupported")).is_err());
        assert!(!file.exists());
        let long = Home {
            name: "a".repeat(LIMIT),
            ..home(1000)
        };
        assert!(save_request(&store, &file, Some(long), unused).is_err());
        assert!(!file.exists());
        let rows = fs::read_to_string(store.state.join("audit.jsonl")).unwrap();
        assert_eq!(rows.lines().count(), 4);
        assert!(rows.contains("unsupported"));
    }

    #[test]
    #[ignore = "Requires CAP_SYS_ADMIN and Linux 6.4"]
    fn the_running_kernel_accepts_noswap() {
        noswap_supported().unwrap();
        let context = fsopen("tmpfs", FsOpenFlags::FSOPEN_CLOEXEC).unwrap();
        assert!(fsconfig_set_flag(&context, "tungral_unknown").is_err());
    }

    #[test]
    fn complete_setup_is_active() {
        let report = healthy().report();
        active(&report);
        assert_eq!(report["home"], "alice");
        assert_eq!(report["requested"], true);
        assert_eq!(report["configured"], true);
        assert_eq!(report["recovery_boot"], false);
        assert_eq!(report["swap_active"], false);
        assert_eq!(report["scrub_unit"], "active");
        assert_eq!(
            report["mounts"]["/tmp"],
            json!({"fstype":"tmpfs","nosuid":true,"nodev":true,"noswap":true,"limit_kib":250000,
                "mode":"1777","uid":0,"gid":0,"protected":true})
        );
        assert_eq!(report["mounts"].as_object().unwrap().len(), 4);
        assert_eq!(report["user_runtime"]["/run/user/1000"]["protected"], true);
        // v0.2.0 saved no boot line.
        active(&with(|f| {
            f.config.as_mut().unwrap().text = Some(format!("{HEADER}alice 1000 1001\n"));
        }));
        let report = with(|f| {
            f.config = request("none", EARLIER);
            f.passwd.clear();
        });
        active(&report);
        assert_eq!(report["home"], Value::Null);
        assert_eq!(report["mounts"].as_object().unwrap().len(), 3);
    }

    #[test]
    fn states_before_and_after_the_policy_applies() {
        let report = with(|f| {
            f.config = request("alice 1000 1001", BOOT);
            f.mountinfo.clear();
            f.units.as_mut().unwrap().scrub = "inactive".into();
        });
        assert_eq!(report["state"], "pending_reboot");
        assert!(!report["issues"].as_array().unwrap().is_empty());
        assert_eq!(report["mounts"]["/tmp"], Value::Null);

        let report = with(|f| {
            f.config = request("alice 1000 1001", BOOT);
            f.cmdline = "quiet tungral.recovery=1".into();
        });
        assert_eq!(report["state"], "recovery");
        assert_eq!(report["recovery_boot"], true);
        let report = with(|f| {
            f.cmdline = "tungral.recovery=10 xtungral.recovery=1 init_on_free=1".into();
        });
        active(&report);

        // `off` in a live boot: the scrub unit or the mounts remain.
        let report = with(|f| f.config = None);
        assert_eq!(report["state"], "pending_reboot");
        assert_eq!(report["configured"], false);
        assert_eq!(report["requested"], false);
        let report = with(|f| {
            f.config = None;
            f.units = None;
        });
        assert_eq!(report["state"], "pending_reboot");
        assert_eq!(report["issues"], json!([]));
        assert_eq!(report["scrub_unit"], Value::Null);

        let report = with(|f| {
            f.config = None;
            f.units.as_mut().unwrap().scrub = "inactive".into();
            f.mountinfo = MOUNTS.lines().next().unwrap().into();
            f.cmdline = "tungral.recovery=1".into();
        });
        assert_eq!(report["state"], "off");
        assert_eq!(report["issues"], json!([]));
        assert_eq!(report["recovery_boot"], true);
        assert_eq!(report["home"], Value::Null);
    }

    #[test]
    fn config_and_account_problems_degrade() {
        for text in [Some("local setting\n".to_owned()), None] {
            let report = with(|f| f.config = Some(Saved { text, safe: true }));
            degraded(&report, "does not hold a request");
            assert_eq!(report["requested"], false);
            assert_eq!(report["configured"], true);
        }
        let report = with(|f| f.config.as_mut().unwrap().safe = false);
        degraded(&report, "root-owned regular file");
        assert_eq!(report["requested"], true);
        // An unsafe file is not a pending request.
        let report = with(|f| {
            f.config = request("none", BOOT);
            f.config.as_mut().unwrap().safe = false;
        });
        degraded(&report, "mode 0644");
        for passwd in [
            "",
            "bob:x:1000:1001::/home/alice:/bin/sh",
            "alice:x:1002:1001::/home/alice:/bin/sh",
            "alice:x:1000:1002::/home/alice:/bin/sh",
            "alice:x:1000:1001::/srv:/bin/sh",
            "alice",
        ] {
            degraded(&with(|f| f.passwd = passwd.into()), "/etc/passwd");
        }
    }

    #[test]
    fn a_missing_volatile_home_blocks_the_login() {
        let block = |edit: &dyn Fn(&mut Facts)| {
            let mut facts = healthy();
            edit(&mut facts);
            facts.login_block()
        };
        #[track_caller]
        fn blocked(found: Option<String>, reason: &str) {
            assert!(
                found.as_deref().is_some_and(|text| text.contains(reason)),
                "{reason}: {found:?}"
            );
        }
        let mount = "/home/alice rw,nosuid,nodev - tmpfs tmpfs rw,size=300000k,noswap";
        assert_eq!(block(&|_| ()), None);
        assert_eq!(block(&|f| f.config = None), None);
        // Without a requested home nothing is hidden on the disk.
        assert_eq!(
            block(&|f| {
                f.config = request("none", EARLIER);
                f.mountinfo.clear();
            }),
            None
        );
        // It cannot be told whether a home was requested.
        for text in [Some("alice\n".to_owned()), None] {
            let config = |f: &mut Facts| {
                f.config = Some(Saved {
                    text: text.clone(),
                    safe: true,
                });
            };
            blocked(block(&config), "was not written by Tungral");
        }
        blocked(
            block(&|f| f.config.as_mut().unwrap().safe = false),
            "unsafe",
        );
        blocked(
            block(&|f| {
                f.config = request("none", BOOT);
                f.config.as_mut().unwrap().safe = false;
            }),
            "unsafe",
        );
        blocked(block(&|f| f.passwd.clear()), "/etc/passwd does not match");
        for (to, reason) in [
            ("/srv rw - tmpfs tmpfs rw,noswap", "not a separate mount"),
            ("/home/alice rw - ext4 /dev/vda2 rw", "not a temporary"),
            ("/home/alice rw - tmpfs tmpfs rw", "without noswap"),
        ] {
            let table = MOUNTS.replacen(mount, to, 1);
            assert_ne!(table, MOUNTS);
            blocked(block(&|f| f.mountinfo = table.clone()), reason);
        }
        // Another file system on top is what programs see.
        blocked(
            block(&|f| {
                over(
                    "44 34 254:1 / /home/alice rw - ext4 /dev/vda1 rw\n",
                    "/home/alice",
                    (254, 1),
                )(f)
            }),
            "not a temporary",
        );
        // A request from this boot, and the way back in.
        for edit in [
            (|f: &mut Facts| f.config = request("alice 1000 1001", BOOT)) as fn(&mut Facts),
            |f| f.cmdline += " tungral.recovery=1",
        ] {
            assert_eq!(
                block(&|f| {
                    f.mountinfo.clear();
                    edit(f);
                }),
                None
            );
        }
        // Reported, but nothing of the home itself reaches the disk.
        for table in [
            MOUNTS.replacen("size=250000k,", "", 1),
            format!("{MOUNTS}50 34 254:16 / /home/alice/disk rw - ext4 /dev/vdb rw\n"),
        ] {
            assert_eq!(block(&|f| f.mountinfo = table.clone()), None);
        }
        let report = with(|f| f.units.as_mut().unwrap().check = "inactive".into());
        degraded(&report, "does not stop the login");
        active(&with(|f| {
            f.config = request("none", EARLIER);
            f.units.as_mut().unwrap().check = "inactive".into();
        }));
    }

    #[test]
    fn a_locked_root_account_keeps_the_console_closed() {
        for (shadow, open) in [
            (
                "root:$y$j9T$x$y:20000:0:99999:7:::\nalice:!:1::::::\n",
                true,
            ),
            ("root::20000:0:99999:7:::\n", true),
            ("root:!:20000:0:99999:7:::\n", false),
            ("root:!$y$j9T$x$y:20000:0:99999:7:::\n", false),
            ("root:*:20000:0:99999:7:::\n", false),
            ("alice:$y$j9T$x$y:20000::::::\n", false),
            ("", false),
        ] {
            assert_eq!(root_can_sign_in(shadow), open, "{shadow}");
        }
    }

    #[test]
    fn a_foreign_request_is_set_aside_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = fixture(dir.path());
        let file = dir.path().join("amnesia.conf");
        let kept = |n: u32| dir.path().join(format!("amnesia.conf.set-aside-{n}"));
        put(&file, "local setting\n", 0o644);
        assert_eq!(set_aside(&store, &file).unwrap(), Some(kept(1)));
        assert_eq!(fs::read_to_string(kept(1)).unwrap(), "local setting\n");
        symlink("/nowhere", &file).unwrap();
        assert_eq!(set_aside(&store, &file).unwrap(), Some(kept(2)));
        assert!(kept(2).symlink_metadata().unwrap().is_symlink());
        assert_eq!(fs::read_to_string(kept(1)).unwrap(), "local setting\n");
        // A request of ours is removed, whatever its mode, and nothing is no error.
        put(&file, &format!("{HEADER}none\n"), 0o666);
        assert_eq!(set_aside(&store, &file).unwrap(), None);
        assert_eq!(set_aside(&store, &file).unwrap(), None);
        assert!(file.symlink_metadata().is_err() && !kept(3).exists());
        let rows = fs::read_to_string(store.state.join("audit.jsonl")).unwrap();
        let results: Vec<_> = rows
            .lines()
            .map(|row| serde_json::from_str::<Value>(row).unwrap()["result"].clone())
            .collect();
        assert_eq!(results, ["begin", "complete"].repeat(4));
    }

    #[test]
    fn each_mount_property_is_required() {
        let tmp = "/tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=250000k,noswap";
        for (from, to, issue) in [
            ("nosuid,", "", "without nosuid"),
            (",nodev", "", "without nodev"),
            (",noswap", "", "without noswap"),
            (",size=250000k", "", "no explicit size limit"),
            ("250000k", "0k", "no explicit size limit"),
            ("250000k", "260001k", "above 25% of memory"),
            (
                "- tmpfs tmpfs",
                "- ramfs ramfs",
                "is ramfs instead of tmpfs",
            ),
        ] {
            let report = with(mounts(tmp, &tmp.replacen(from, to, 1)));
            degraded(&report, "/tmp ");
            degraded(&report, issue);
            assert_eq!(report["mounts"]["/tmp"]["protected"], false);
            assert_eq!(report["mounts"]["/var/tmp"]["protected"], true);
        }
        active(&with(mounts("250000k", "260000k")));
        degraded(&with(mounts("150000k", "170000k")), "above 15%");
        degraded(&with(mounts("100000k", "120000k")), "above 10%");
        degraded(&with(mounts("300000k", "320000k")), "above 30%");
        degraded(&with(|f| f.memory_kib = 0), "of memory");

        let report = with(mounts("0:30 / /tmp", "0:30 /sub /tmp"));
        degraded(&report, "/tmp shows only a subdirectory");
        assert_eq!(report["mounts"]["/tmp"]["protected"], false);

        let report = with(|f| {
            f.nodes.remove("/var/tmp");
        });
        degraded(&report, "/var/tmp is not a separate mount");
        assert_eq!(report["mounts"]["/var/tmp"], Value::Null);
    }

    #[test]
    fn modes_and_owners_are_required() {
        for (path, changed) in [
            ("/tmp", node(30, 0o777, 0, 0)),
            ("/var/tmp", node(31, 0o1777, 1000, 0)),
            ("/run/user", node(32, 0o1777, 0, 0)),
            ("/home/alice", node(34, 0o750, 1000, 1001)),
            ("/home/alice", node(34, 0o701, 1000, 1001)),
            ("/home/alice", node(34, 0o700, 1002, 1001)),
            ("/home/alice", node(34, 0o700, 1000, 1000)),
            ("/run/user/1000", node(33, 0o700, 0, 0)),
            ("/run/user/1000", node(33, 0o750, 1000, 1001)),
        ] {
            let report = with(|f| {
                f.nodes.insert(path.into(), changed);
            });
            degraded(&report, &format!("{path} has an unexpected mode or owner"));
        }
    }

    #[test]
    fn only_the_visible_mount_counts() {
        let bare = "40 30 0:40 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=250000k\n";
        degraded(
            &with(over(bare, "/tmp", (0, 40))),
            "/tmp is mounted without noswap",
        );
        // A complete mount stacked on a weak one is what programs see.
        active(&with(|f| {
            mounts("size=250000k,noswap", "size=250000k")(f);
            f.mountinfo +=
                "40 30 0:40 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=250000k,noswap\n";
            f.nodes.get_mut("/tmp").unwrap().device = (0, 40);
        }));
        // A bind of the same file system on top, listed first, decides the flags.
        let report = with(|f| {
            f.mountinfo = format!(
                "41 30 0:30 / /tmp rw,nodev - tmpfs tmpfs rw,size=250000k,noswap\n{MOUNTS}"
            );
        });
        degraded(&report, "/tmp is mounted without nosuid");
        let disk = "42 30 254:1 /srv/data /tmp rw - ext4 /dev/vda1 rw\n";
        let report = with(over(disk, "/tmp", (254, 1)));
        degraded(&report, "/tmp is ext4 instead of tmpfs");
        assert_eq!(report["mounts"]["/tmp"]["fstype"], "ext4");
        // Something mounted over a parent hides the tmpfs completely.
        let report = with(|f| f.nodes.get_mut("/var/tmp").unwrap().device = (254, 1));
        degraded(&report, "/var/tmp is not a separate mount");
        let disk = "43 33 254:16 / /run/user/1000 rw - ext4 /dev/vdb rw\n";
        degraded(
            &with(over(disk, "/run/user/1000", (254, 16))),
            "/run/user/1000 is ext4 instead of tmpfs",
        );
    }

    #[test]
    fn persistent_submounts_degrade() {
        for (line, shown) in [
            (
                "50 34 254:16 / /home/alice/disk rw - ext4 /dev/vdb rw\n",
                "/home/alice/disk",
            ),
            (
                "50 30 254:1 /srv /tmp/a/b rw - ext4 /dev/vda1 rw\n",
                "/tmp/a/b",
            ),
            (
                "50 31 0:50 / /var/tmp/share rw - nfs4 server:/share rw\n",
                "/var/tmp/share",
            ),
            (
                "50 34 0:50 / /home/alice/host rw - virtiofs host rw\n",
                "/home/alice/host",
            ),
            (
                "50 30 254:16 / /tmp/my\\040disk rw - ext4 /dev/vdb rw\n",
                "/tmp/my disk",
            ),
            // Below another submount.
            (
                "50 30 0:50 / /tmp/a rw - tmpfs tmpfs rw\n51 50 254:16 / /tmp/a/b rw - ext4 /dev/vdb rw\n",
                "/tmp/a/b",
            ),
        ] {
            let report = with(|f| f.mountinfo += line);
            degraded(&report, &format!("{shown} keeps writes below"));
        }
        let report = with(|f| {
            f.mountinfo += "50 34 254:16 / /home/alice/disk rw - ext4 /dev/vdb rw\n";
        });
        assert_eq!(report["mounts"]["/home/alice"]["protected"], false);
        for line in [
            "50 34 254:16 / /home/alice/disk ro - ext4 /dev/vdb rw\n",
            "50 34 254:16 / /home/alice/disk rw - ext4 /dev/vdb ro\n",
            "50 30 0:50 / /tmp/ram rw - tmpfs tmpfs rw\n",
            // Mounted before the tmpfs, so the tmpfs hides it.
            "50 21 254:16 / /tmp/old rw - ext4 /dev/vdb rw\n",
            // A sibling name is not below /tmp.
            "50 21 254:16 / /tmpdata rw - ext4 /dev/vdb rw\n",
        ] {
            active(&with(|f| f.mountinfo += line));
        }
    }

    fn device(name: &str, dm_uuid: &str, dm_name: &str) -> Device {
        Device {
            name: name.into(),
            backing: None,
            dm_uuid: dm_uuid.into(),
            dm_name: dm_name.into(),
        }
    }

    /// Adds one active swap entry and, for a block device, what sysfs says about it.
    fn swapping(path: &str, found: Option<Device>) -> impl FnOnce(&mut Facts) {
        let path = path.to_owned();
        move |facts| {
            facts.swaps += &format!("{path} partition 1048572 0 -2\n");
            if let Some(found) = found {
                facts.devices.insert(unescape(&path), found);
            }
        }
    }

    #[test]
    fn user_runtime_needs_noswap_only_with_swap() {
        let report = healthy().report();
        assert_eq!(report["user_runtime"]["/run/user/1000"]["noswap"], false);
        active(&report);
        let zram = || swapping("/dev/zram0", Some(device("zram0", "", "")));
        let report = with(zram());
        degraded(&report, "/run/user/1000 is mounted without noswap");
        assert_eq!(report["swap_active"], true);
        assert_eq!(report["user_runtime"]["/run/user/1000"]["protected"], false);
        active(&with(|f| {
            mounts("size=100000k\n", "size=100000k,noswap\n")(f);
            zram()(f);
        }));
        let options = "nosuid,nodev - tmpfs tmpfs rw,size=100000k\n";
        let report = with(mounts(options, "nodev - tmpfs tmpfs rw,size=100000k\n"));
        degraded(&report, "/run/user/1000 is mounted without nosuid");
        // Deeper mounts such as desktop portals are not login directories.
        let report = with(|f| {
            f.mountinfo += "60 33 0:60 / /run/user/1000/doc rw - fuse.portal portal rw\n";
        });
        active(&report);
        assert_eq!(report["user_runtime"].as_object().unwrap().len(), 1);
        let report = with(|f| {
            f.nodes.remove("/run/user/1000");
        });
        degraded(&report, "/run/user/1000 cannot be inspected");
    }

    /// A report with noswap on the login directory, so that only the swap entry itself counts.
    fn swap_report(path: &str, found: Option<Device>, edit: impl FnOnce(&mut Facts)) -> Value {
        with(|f| {
            mounts("size=100000k\n", "size=100000k,noswap\n")(f);
            swapping(path, found)(f);
            edit(f);
        })
    }

    #[test]
    fn swap_that_can_persist_degrades() {
        let backed = Device {
            backing: Some("/dev/vda3".into()),
            ..device("zram0", "", "")
        };
        for (path, found, kind, reason) in [
            (
                "/dev/vda2",
                Some(device("vda2", "", "")),
                "other",
                "neither",
            ),
            ("/swapfile", None, "other", "neither"),
            (
                "/dev/dm-1",
                Some(device("dm-1", "CRYPT-LUKS2-0123-swap", "swap")),
                "other",
                "neither",
            ),
            (
                "/dev/dm-2",
                Some(device("dm-2", "LVM-0123", "vg-swap")),
                "other",
                "neither",
            ),
            ("/dev/zram0", Some(backed), "zram", "writeback"),
            (
                "/dev/zramdisk",
                Some(device("zramdisk", "", "")),
                "other",
                "neither",
            ),
        ] {
            let report = swap_report(path, found, |_| {});
            degraded(&report, &format!("{path} is active swap"));
            degraded(&report, reason);
            assert_eq!(
                report["swap"],
                json!([{"device":path,"type":"partition","kind":kind,"persistent":true}])
            );
        }
        let report = swap_report("/srv/swap\\040file", None, |_| {});
        degraded(&report, "/srv/swap file is active swap");
        let report = swap_report("/dev/zram0", Some(device("zram0", "", "")), |_| {});
        active(&report);
        assert_eq!(report["swap"][0]["persistent"], false);
    }

    #[test]
    fn plain_dm_crypt_needs_a_random_key() {
        let plain = |crypttab: Option<&str>| {
            let found = device("dm-0", "CRYPT-PLAIN-cswap", "cswap");
            swap_report("/dev/dm-0", Some(found), |f| {
                f.crypttab = crypttab.map(String::from);
            })
        };
        for source in ["/dev/urandom", "/dev/random", "/dev/hwrng"] {
            let line = format!("# swap\n cswap\t/dev/vda2 {source} swap,cipher=aes-xts-plain64\n");
            let report = plain(Some(&line));
            active(&report);
            assert_eq!(report["swap"][0]["kind"], "plain_dm_crypt");
        }
        for crypttab in [
            None,
            Some(""),
            Some("other /dev/vda2 /dev/urandom swap\n"),
            Some("cswap /dev/vda2\n"),
            Some("cswap /dev/vda2 none plain,swap\n"),
            Some("cswap /dev/vda2 /etc/keys/swap plain,swap\n"),
            Some("cswap /dev/vda2 /dev/urandom swap,keyscript=/bin/key\n"),
            Some("cswap /dev/vda2 /dev/urandom swap\ncswap /dev/vda2 /etc/key swap\n"),
            Some("#cswap /dev/vda2 /dev/urandom swap\n"),
        ] {
            degraded(&plain(crypttab), "without a random key");
        }
    }

    #[test]
    fn init_on_free_must_be_in_effect() {
        let report = healthy().report();
        assert_eq!(report["init_on_free"], true);
        let built = "CONFIG_INIT_ON_FREE_DEFAULT_ON=y\n";
        for (cmdline, config, expected) in [
            ("quiet", Some("# unset\n"), Some(false)),
            ("quiet", Some(built), Some(true)),
            ("quiet", None, None),
            ("init_on_free=1", None, Some(true)),
            ("init-on-free=on", None, Some(true)),
            ("init_on_free=1 init_on_free=0", Some(built), Some(false)),
            ("init_on_free=off", Some(built), Some(false)),
            ("init_on_free=0 init_on_free=y", None, Some(true)),
            ("init_on_free=1 init_on_free=maybe", None, Some(true)),
            ("init_on_free", Some("# unset\n"), Some(false)),
            ("quiet -- init_on_free=1", Some("# unset\n"), Some(false)),
        ] {
            let report = with(|f| {
                f.cmdline = cmdline.into();
                f.kernel_config = config.map(String::from);
            });
            assert_eq!(report["init_on_free"], json!(expected), "{cmdline}");
            match expected {
                Some(true) => active(&report),
                Some(false) => degraded(&report, "init_on_free=1 is not in effect"),
                None => degraded(&report, "init_on_free=1 cannot be confirmed"),
            }
        }
    }

    #[test]
    fn hibernation_needs_a_state_and_a_target() {
        let possible = |edit: fn(&mut Facts)| with(edit)["hibernation_possible"].clone();
        assert_eq!(healthy().report()["hibernation_possible"], false);
        assert_eq!(possible(|f| f.resume = Some("254:2".into())), true);
        assert_eq!(possible(|f| swapping("/swapfile", None)(f)), true);
        assert_eq!(
            possible(|f| swapping("/dev/zram0", Some(device("zram0", "", "")))(f)),
            false
        );
        assert_eq!(
            possible(|f| {
                f.resume = Some("254:2".into());
                f.lockdown = "none [integrity] confidentiality".into();
            }),
            false
        );
        assert_eq!(
            possible(|f| {
                f.resume = Some("254:2".into());
                f.power_state = Some("freeze mem".into());
            }),
            false
        );
        assert_eq!(possible(|f| f.power_state = None), Value::Null);
    }

    #[test]
    fn only_generated_homes_count_as_temporary() {
        let table = MOUNTS.replace(
            "- tmpfs tmpfs rw,size=300000k",
            "- tmpfs tungral-volatile rw",
        );
        assert_eq!(
            temporary_homes(Some(&table)),
            Some(vec!["/home/alice".into()])
        );
        assert_eq!(temporary_homes(Some(MOUNTS)), Some(vec![]));
        assert_eq!(temporary_homes(Some("")), None);
        assert_eq!(temporary_homes(None), None);
    }

    #[test]
    fn units_must_confirm_the_scrub() {
        for state in ["inactive", "failed", "activating"] {
            let report = with(|f| f.units.as_mut().unwrap().scrub = state.into());
            degraded(&report, "tungral-memory-wipe.service is not active");
            assert_eq!(report["scrub_unit"], state);
        }
        let report = with(|f| f.units.as_mut().unwrap().marker_loaded = true);
        degraded(&report, "tungral-amnesia-degraded.service is loaded");
        let report = with(|f| f.units = None);
        degraded(&report, "cannot be read");
        assert_eq!(report["scrub_unit"], Value::Null);
    }

    #[test]
    fn unit_listing_is_read_by_name() {
        let shown = "Id=tungral-amnesia-degraded.service\nLoadState=not-found\nActiveState=inactive\n\n\
            Id=tungral-memory-wipe.service\nLoadState=loaded\nActiveState=active\n\n\
            Id=tungral-volatile-home.service\nLoadState=loaded\nActiveState=failed\n";
        let found = units(shown).unwrap();
        assert_eq!(found.check, "failed");
        assert_eq!(found.scrub, "active");
        assert!(!found.marker_loaded);
        assert!(
            units(&shown.replace("not-found", "loaded"))
                .unwrap()
                .marker_loaded
        );
        assert!(units("").is_none());
        assert!(units(shown.split("\n\n").next().unwrap()).is_none());
    }

    #[test]
    fn malformed_mount_lines_are_skipped() {
        active(&with(|f| {
            f.mountinfo += "\n - \n1 - tmpfs\nx y 0:1 / /tmp rw - tmpfs t rw\n\
                1 2 3 / /tmp rw - tmpfs t rw\n9 9 0:9 / /tmp/\\ rw - \n9 9 0:9 /\n";
        }));
        assert_eq!(unescape(r"a\040b\011c\134d\012"), "a b\tc\\d\n");
        assert_eq!(unescape(r"a\9\04"), r"a\9\04");
        assert_eq!(unescape("\\"), "\\");
        // A parent loop must end.
        let table = [Entry::parse("5 5 0:5 / /tmp/x rw - tmpfs t rw").unwrap()];
        assert!(!hangs_below(&table, &table[0], 1));
    }

    #[test]
    fn unreadable_config_objects_are_present() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("amnesia.conf");
        let owner = geteuid().as_raw();
        assert!(saved(&file, owner).is_none());
        symlink(dir.path().join("missing"), &file).unwrap();
        let found = saved(&file, owner).unwrap();
        assert!(found.text.is_none() && !found.safe);
        fs::remove_file(&file).unwrap();
        put(&file, &"x".repeat(4096), 0o644);
        let found = saved(&file, owner).unwrap();
        assert_eq!(found.text.unwrap().len(), LIMIT + 1);
        assert!(found.safe);
        assert!(!saved(&file, owner + 1).unwrap().safe);
    }
}
