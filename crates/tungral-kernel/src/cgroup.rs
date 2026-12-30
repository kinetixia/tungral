// SPDX-License-Identifier: MPL-2.0
//! The limits a unit of this project must have in its cgroup v2 directory.
//!
//! Limits are hierarchical: a parent can only lower them. The unit's own value therefore
//! bounds the effective one, and a controller that is not delegated shows as a missing file.

use anyhow::{Context, Result, ensure};
use std::{fs, io::ErrorKind, path::Path};

const SWAPS: &str = "/proc/swaps";

/// Fail unless `group` holds memory to `memory` bytes and tasks to `tasks` and keeps them out
/// of swap. Without the swap controller no swap area may be active.
pub fn limits(group: &Path, memory: u64, tasks: u64) -> Result<()> {
    limits_with(group, memory, tasks, Path::new(SWAPS))
}

fn swap_active(swaps: &Path) -> Result<bool> {
    let table = fs::read_to_string(swaps).context("Cannot read the active swap areas")?;
    ensure!(table.starts_with("Filename"), "Unexpected swap table");
    Ok(table.lines().count() > 1)
}

fn limits_with(group: &Path, memory: u64, tasks: u64, swaps: &Path) -> Result<()> {
    for (file, maximum) in [
        ("memory.max", memory),
        ("pids.max", tasks),
        ("memory.swap.max", 0),
    ] {
        let value = match fs::read_to_string(group.join(file)) {
            Ok(value) => value,
            Err(e) if file == "memory.swap.max" && e.kind() == ErrorKind::NotFound => {
                ensure!(
                    !swap_active(swaps)?,
                    "Missing memory.swap.max while swap is active"
                );
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("Missing {file}")),
        };
        ensure!(
            value.trim().parse::<u64>().is_ok_and(|v| v <= maximum),
            "Required {file} limit is absent or too high"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    #[test]
    fn every_limit_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let swaps = dir.path().join("swaps");
        fs::write(&swaps, HEADER).unwrap();
        let check = || limits_with(dir.path(), 1 << 26, 64, &swaps);
        assert!(check().is_err());
        for (file, value) in [
            ("memory.max", "67108864"),
            ("pids.max", "64"),
            ("memory.swap.max", "0"),
        ] {
            fs::write(dir.path().join(file), value).unwrap();
        }
        check().unwrap();
        for (file, weak) in [
            ("memory.max", "max"),
            ("memory.max", "67108865"),
            ("pids.max", "max"),
            ("pids.max", "65"),
            ("memory.swap.max", "4096"),
            ("memory.swap.max", "max"),
        ] {
            let path = dir.path().join(file);
            let strict = fs::read(&path).unwrap();
            fs::write(&path, weak).unwrap();
            assert!(check().is_err(), "{file}={weak}");
            fs::write(&path, strict).unwrap();
        }
        // A stricter value than required is accepted.
        fs::write(dir.path().join("memory.max"), "4096").unwrap();
        check().unwrap();
        fs::remove_file(dir.path().join("pids.max")).unwrap();
        assert!(check().is_err());
    }

    #[test]
    fn a_missing_swap_controller_needs_a_host_without_swap() {
        let dir = tempfile::tempdir().unwrap();
        let swaps = dir.path().join("swaps");
        fs::write(dir.path().join("memory.max"), "4096").unwrap();
        fs::write(dir.path().join("pids.max"), "1").unwrap();
        let check = || limits_with(dir.path(), 4096, 1, &swaps);
        assert!(check().is_err(), "unreadable swap table");
        fs::write(&swaps, "").unwrap();
        assert!(check().is_err(), "unexpected swap table");
        fs::write(&swaps, HEADER).unwrap();
        check().unwrap();
        fs::write(&swaps, format!("{HEADER}/dev/zram0 partition 1 0 5\n")).unwrap();
        assert!(check().is_err(), "active swap");
    }
}
