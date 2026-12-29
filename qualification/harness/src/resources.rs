//! Kernel resources of the current process and what a workload left behind.
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

const RING_MAPPING: &str = "anon_inode:[io_uring]";

/// Descriptors, mappings and memory of the process at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceSnapshot {
    descriptors: BTreeSet<(i32, PathBuf)>,
    ring_mappings: usize,
    mappings: usize,
    mapped_kib: u64,
    resident_kib: u64,
    locked_kib: u64,
    pinned_kib: u64,
}

/// Growth that allocator caches may cause. Everything else must return to its starting point.
#[derive(Clone, Copy, Debug, Default)]
pub struct GrowthAllowance {
    pub mappings: usize,
    pub mapped_kib: u64,
    pub resident_kib: u64,
}

fn status_kib(status: &str, field: &str) -> io::Result<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|value| value.trim().strip_suffix(" kB"))
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| io::Error::other(format!("missing {field} in /proc/self/status")))
}

fn descriptors() -> io::Result<BTreeSet<(i32, PathBuf)>> {
    let directory = Path::new("/proc/self/fd");
    let names = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    let mut open = BTreeSet::new();
    for name in names {
        match fs::read_link(directory.join(&name)) {
            Ok(target) => {
                let number = name.to_str().and_then(|name| name.parse().ok());
                let number = number.ok_or_else(|| io::Error::other("unexpected fd entry"))?;
                open.insert((number, target));
            }
            // The enumeration's own descriptor is closed by now.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(open)
}

fn mapping_kib(line: &str) -> Option<u64> {
    let (start, end) = line.split_once(' ')?.0.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((end - start) / 1024)
}

impl ResourceSnapshot {
    /// Reads `/proc/self/{fd,maps,status}`.
    ///
    /// # Errors
    ///
    /// Returns an error when an entry cannot be read or parsed.
    pub fn capture() -> io::Result<Self> {
        let descriptors = descriptors()?;
        let maps = fs::read_to_string("/proc/self/maps")?;
        let status = fs::read_to_string("/proc/self/status")?;
        let mut snapshot = Self {
            descriptors,
            ring_mappings: 0,
            mappings: 0,
            mapped_kib: 0,
            resident_kib: status_kib(&status, "VmRSS")?,
            locked_kib: status_kib(&status, "VmLck")?,
            pinned_kib: status_kib(&status, "VmPin")?,
        };
        for line in maps.lines() {
            snapshot.mapped_kib += mapping_kib(line)
                .ok_or_else(|| io::Error::other("unexpected line in /proc/self/maps"))?;
            snapshot.mappings += 1;
            snapshot.ring_mappings += usize::from(line.ends_with(RING_MAPPING));
        }
        Ok(snapshot)
    }

    /// Describes everything that grew since `before`, or nothing when the workload cleaned up.
    ///
    /// Descriptors, ring mappings, locked and pinned memory have no allowance.
    pub fn leaks_since(&self, before: &Self, allowance: &GrowthAllowance) -> Vec<String> {
        let mut leaks: Vec<String> = self
            .descriptors
            .difference(&before.descriptors)
            .map(|(number, target)| format!("descriptor {number}: {}", target.display()))
            .collect();
        let growth = [
            (
                "ring mappings",
                before.ring_mappings as u64,
                self.ring_mappings as u64,
                0,
            ),
            (
                "mappings",
                before.mappings as u64,
                self.mappings as u64,
                allowance.mappings as u64,
            ),
            (
                "mapped KiB",
                before.mapped_kib,
                self.mapped_kib,
                allowance.mapped_kib,
            ),
            (
                "resident KiB",
                before.resident_kib,
                self.resident_kib,
                allowance.resident_kib,
            ),
            ("locked KiB", before.locked_kib, self.locked_kib, 0),
            ("pinned KiB", before.pinned_kib, self.pinned_kib, 0),
        ];
        leaks.extend(
            growth
                .into_iter()
                .filter(|(_, from, to, allowed)| to.saturating_sub(*from) > *allowed)
                .map(|(name, from, to, allowed)| {
                    format!("{name}: {from} -> {to} (allowed growth {allowed})")
                }),
        );
        leaks
    }
}
