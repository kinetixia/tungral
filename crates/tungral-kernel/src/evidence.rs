// SPDX-License-Identifier: MPL-2.0
//! Binds a TPM quote result to one instance of the device and to one stretch of uptime.
use super::read;
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

/// A result expires this long after its quote. Suspended time counts.
const TTL_MS: u64 = 3900 * 1000;
/// Above the jitter between two clock reads, below the length of a suspend and resume.
const SUSPEND_SLACK_MS: u64 = 250;

/// Change time is not part of this: udev rewrites the node's timestamps on every change event.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Observation {
    pub boot_id: String,
    pub device_number: u64,
    pub node_inode: u64,
    pub sysfs_inode: u64,
    pub boot_ms: u64,
    pub suspended_ms: u64,
    /// Successful suspends of this boot, null on a kernel without suspend. Suspend to idle
    /// without a cpuidle driver leaves both clocks running, so their difference misses it.
    pub suspends: Option<u64>,
}

impl Observation {
    /// True while a result recorded at `self` still describes the device seen at `now`.
    pub fn holds_at(&self, now: &Self) -> bool {
        self.boot_id == now.boot_id
            && self.suspends == now.suspends
            && self.device_number == now.device_number
            && self.node_inode == now.node_inode
            && self.sysfs_inode == now.sysfs_inode
            && now
                .boot_ms
                .checked_sub(self.boot_ms)
                .is_some_and(|age| age <= TTL_MS)
            && now.suspended_ms <= self.suspended_ms.saturating_add(SUSPEND_SLACK_MS)
    }
}

fn milliseconds(clock: ClockId) -> u64 {
    let time = clock_gettime(clock);
    time.tv_sec.unsigned_abs() * 1000 + time.tv_nsec.unsigned_abs() / 1_000_000
}

/// Seconds since boot, suspended time included, as the first field of /proc/uptime counts.
pub fn boot_seconds() -> u64 {
    milliseconds(ClockId::Boottime) / 1000
}

/// The device behind `/dev/tpmrmN` or `/dev/tpmN` as it is now. None when a part cannot be read.
pub fn observe(device: &str) -> Option<Observation> {
    let name = Path::new(device).file_name()?;
    let resource_manager = name.to_str()?.starts_with("tpmrm");
    let class = if resource_manager { "tpmrm" } else { "tpm" };
    let node = fs::symlink_metadata(device).ok()?;
    // The kernel creates a new sysfs directory and a new node each time a device is added.
    let sysfs = fs::metadata(Path::new("/sys/class").join(class).join(name)).ok()?;
    let boot_id = read("/proc/sys/kernel/random/boot_id")?;
    let suspends = match fs::read_to_string("/sys/power/suspend_stats/success") {
        Ok(text) => Some(text.trim().parse().ok()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    let monotonic = milliseconds(ClockId::Monotonic);
    let boot_ms = milliseconds(ClockId::Boottime);
    Some(Observation {
        boot_id,
        device_number: node.rdev(),
        node_inode: node.ino(),
        sysfs_inode: sysfs.ino(),
        boot_ms,
        suspended_ms: boot_ms.saturating_sub(monotonic),
        suspends,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_holds_only_for_the_same_device_uptime_and_hour() {
        let then = Observation {
            boot_id: "a".into(),
            device_number: 1,
            node_inode: 2,
            sysfs_inode: 3,
            boot_ms: 10_000,
            suspended_ms: 500,
            suspends: Some(0),
        };
        let now = |change: fn(&mut Observation)| {
            let mut now = then.clone();
            change(&mut now);
            then.holds_at(&now)
        };
        assert!(now(|_| ()));
        assert!(now(|o| o.boot_ms += TTL_MS));
        assert!(now(|o| o.suspended_ms += SUSPEND_SLACK_MS));
        assert!(!now(|o| o.boot_id = "b".into()));
        assert!(!now(|o| o.suspends = Some(1)));
        assert!(!now(|o| o.device_number += 1));
        assert!(!now(|o| o.node_inode += 1));
        assert!(!now(|o| o.sysfs_inode += 1));
        assert!(!now(|o| o.boot_ms += TTL_MS + 1));
        assert!(!now(|o| o.boot_ms -= 1));
        assert!(!now(|o| o.suspended_ms += SUSPEND_SLACK_MS + 1));
    }
}
