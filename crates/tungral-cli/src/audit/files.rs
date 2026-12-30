// SPDX-License-Identifier: MPL-2.0
//! Owner, mode and POSIX ACL of the account databases and of the directory that holds them.

use super::Verdict;
use rustix::io::Errno;
use serde_json::{Value, json};
use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";
const NAMED_USER: u16 = 0x02;
const NAMED_GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const WRITE: u16 = 2;
const READ_WRITE: u16 = 6;

#[derive(Clone, Copy)]
pub enum Kind {
    /// Readable by everyone, writable by root only.
    Public,
    /// Password hashes: no access for others, also none through an ACL entry.
    Secret,
    Directory,
}

/// One entry for an account or group other than the owner, with the mask applied.
#[derive(Debug, PartialEq)]
struct Named {
    group: bool,
    id: u32,
    perm: u16,
}

/// Decode the value of a POSIX ACL attribute. None for a value that is not version 2.
fn named(raw: &[u8]) -> Option<Vec<Named>> {
    let (version, entries) = raw.split_first_chunk::<4>()?;
    let (entries, rest) = entries.as_chunks::<8>();
    if u32::from_le_bytes(*version) != 2 || !rest.is_empty() {
        return None;
    }
    let entries: Vec<_> = entries
        .iter()
        .map(|&[t0, t1, p0, p1, i0, i1, i2, i3]| {
            (
                u16::from_le_bytes([t0, t1]),
                u16::from_le_bytes([p0, p1]),
                u32::from_le_bytes([i0, i1, i2, i3]),
            )
        })
        .collect();
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    Some(
        entries
            .iter()
            .filter(|e| e.0 == NAMED_USER || e.0 == NAMED_GROUP)
            .map(|&(tag, perm, id)| Named {
                group: tag == NAMED_GROUP,
                id,
                perm: perm & mask,
            })
            .collect(),
    )
}

/// The named entries of one ACL. Empty without an ACL, None when it cannot be read.
fn acl(path: &Path, attribute: &str) -> Option<Vec<Named>> {
    let mut value = [0; 4096];
    match rustix::fs::lgetxattr(path, attribute, &mut value) {
        Ok(length) => named(value.get(..length)?),
        Err(Errno::NODATA | Errno::OPNOTSUPP) => Some(Vec::new()),
        Err(_) => None,
    }
}

/// Entries that give an account other than root one of the permissions in `bits`.
fn grants(entries: &[Named], bits: u16) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e.perm & bits != 0 && (e.group || e.id != 0))
        .map(|e| {
            let who = if e.group { "group" } else { "user" };
            format!("{who}:{}:{}", e.id, e.perm)
        })
        .collect()
}

pub fn check(path: &Path, kind: Kind) -> (Verdict, Value) {
    let shown = path.to_string_lossy();
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) => {
            let verdict = match e.kind() {
                // Without gshadow no group password is stored there.
                ErrorKind::NotFound if shown.ends_with("gshadow") => Verdict::NotApplicable,
                ErrorKind::NotFound => Verdict::Fail,
                _ => Verdict::Unknown,
            };
            return (verdict, json!({"path":shown,"error":e.to_string()}));
        }
    };
    let (forbidden, bits, directory) = match kind {
        Kind::Public => (0o022, WRITE, false),
        Kind::Secret => (0o027, READ_WRITE, false),
        Kind::Directory => (0o022, WRITE, true),
    };
    let access = acl(path, ACCESS).map(|a| grants(&a, bits));
    // Files created later in the directory inherit the default ACL.
    let inherited = if directory {
        acl(path, DEFAULT).map(|a| grants(&a, READ_WRITE))
    } else {
        Some(Vec::new())
    };
    let type_ok = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    let mode_ok = type_ok && meta.uid() == 0 && meta.mode() & forbidden == 0;
    let verdict = if !mode_ok
        || [&access, &inherited]
            .iter()
            .any(|a| a.as_ref().is_some_and(|a| !a.is_empty()))
    {
        Verdict::Fail
    } else if access.is_none() || inherited.is_none() {
        Verdict::Unknown
    } else {
        Verdict::Pass
    };
    let evidence = json!({"path":shown,"uid":meta.uid(),
        "mode":format!("{:04o}",meta.mode()&0o7777),"acl":access,"default_acl":inherited,
        "safe":verdict == Verdict::Pass});
    (verdict, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut raw = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            raw.extend(tag.to_le_bytes());
            raw.extend(perm.to_le_bytes());
            raw.extend(id.to_le_bytes());
        }
        raw
    }

    #[test]
    fn named_entries_are_read_with_the_mask() {
        let raw = value(&[(1, 6, u32::MAX), (2, 6, 1000), (8, 6, 27), (MASK, 4, 0)]);
        let entries = named(&raw).unwrap();
        assert!(grants(&entries, WRITE).is_empty());
        assert_eq!(grants(&entries, READ_WRITE), ["user:1000:4", "group:27:4"]);
        assert!(grants(&named(&value(&[(2, 7, 0)])).unwrap(), READ_WRITE).is_empty());
        assert!(named(&[3, 0, 0, 0]).is_none());
        assert!(named(&raw[..raw.len() - 1]).is_none());
    }

    #[test]
    fn a_missing_or_unreadable_file_never_passes() {
        let dir = tempfile::tempdir().unwrap();
        let verdict = |name: &str| check(&dir.path().join(name), Kind::Secret).0;
        assert_eq!(verdict("shadow"), Verdict::Fail);
        assert_eq!(verdict("gshadow"), Verdict::NotApplicable);
        fs::write(dir.path().join("plain"), "").unwrap();
        assert_eq!(verdict("plain/shadow"), Verdict::Unknown);
        let path = dir.path().join("open");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(check(&path, Kind::Public).0, Verdict::Fail);
    }
}
