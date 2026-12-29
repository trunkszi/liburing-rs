//! Compares the process after each teardown with its state before the first one.
use std::{
    fs, io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr, thread,
    time::{Duration, Instant},
};

use qual_harness::resources::{GrowthAllowance, ResourceSnapshot};
use serde::Serialize;

/// Mappings must not grow at all. The resident set may, because pages that were mapped before
/// the starting point can be touched for the first time after it.
const FIRST_TOUCH: GrowthAllowance = GrowthAllowance {
    mappings: 0,
    mapped_kib: 0,
    resident_kib: 1024,
};
/// The kernel frees a closed ring and its pinned pages from a work queue.
const SETTLE: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_millis(5);

/// Judges every cycle against one starting point, so that a slow leak adds up.
pub struct LeakGate {
    before: ResourceSnapshot,
}

impl LeakGate {
    /// # Errors
    ///
    /// Returns the error of reading `/proc/self`.
    pub fn open() -> io::Result<Self> {
        // Rings closed just before would otherwise count as part of the starting point.
        thread::sleep(SETTLE / 4);
        Ok(Self {
            before: ResourceSnapshot::capture()?,
        })
    }

    /// Lists what is still held once deferred kernel cleanup had time to finish.
    ///
    /// # Errors
    ///
    /// Returns the error of reading `/proc/self`.
    pub fn leaks(&self) -> io::Result<Vec<String>> {
        let deadline = Instant::now() + SETTLE;
        loop {
            let leaks = ResourceSnapshot::capture()?.leaks_since(&self.before, &FIRST_TOUCH);
            if leaks.is_empty() || Instant::now() >= deadline {
                return Ok(leaks);
            }
            thread::sleep(RETRY);
        }
    }
}

/// Memory of the process as the kernel accounts it.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct MemoryUse {
    pub resident_kib: u64,
    pub locked_kib: u64,
    pub pinned_kib: u64,
}

impl MemoryUse {
    /// # Errors
    ///
    /// Returns an error when `/proc/self/status` cannot be read or lacks a field.
    pub fn capture() -> io::Result<Self> {
        let status = fs::read_to_string("/proc/self/status")?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| {
                    line.strip_prefix(name)?
                        .split_whitespace()
                        .next()?
                        .parse()
                        .ok()
                })
                .ok_or_else(|| io::Error::other(format!("no {name} in /proc/self/status")))
        };
        Ok(Self {
            resident_kib: field("VmRSS:")?,
            locked_kib: field("VmLck:")?,
            pinned_kib: field("VmPin:")?,
        })
    }
}

/// A defect committed once per cycle to prove that [`LeakGate`] notices it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leak {
    RingDescriptor,
    RingMapping,
    AnonymousMapping,
}

fn open_ring() -> io::Result<OwnedFd> {
    // `struct io_uring_params` is 120 bytes; all zero asks for a plain ring.
    let mut params = [0_u32; 30];
    // SAFETY: The parameters are writable for the size the kernel copies.
    let result = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4, params.as_mut_ptr()) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The kernel has just created this descriptor for the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(result as i32) })
}

/// Maps one page and forgets it.
fn leak_page(flags: libc::c_int, descriptor: libc::c_int) -> io::Result<()> {
    // SAFETY: A new mapping at an address of the kernel's choice replaces nothing.
    let page = unsafe { libc::mmap(ptr::null_mut(), 4096, libc::PROT_READ, flags, descriptor, 0) };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Leak {
    /// Keeps one resource of this kind until the process ends.
    ///
    /// # Errors
    ///
    /// Returns the system error.
    pub fn commit(self) -> io::Result<()> {
        match self {
            Self::RingDescriptor => {
                std::mem::forget(open_ring()?);
                Ok(())
            }
            Self::RingMapping => leak_page(libc::MAP_SHARED, open_ring()?.as_raw_fd()),
            Self::AnonymousMapping => leak_page(libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1),
        }
    }

    /// Whether `report` from [`LeakGate::leaks`] names this defect.
    pub fn explains(self, report: &str) -> bool {
        match self {
            Self::RingDescriptor => {
                report.starts_with("descriptor ") && report.ends_with("[io_uring]")
            }
            Self::RingMapping => report.starts_with("ring mappings:"),
            // The kernel merges neighbouring mappings, so only their size grows every time.
            Self::AnonymousMapping => report.starts_with("mapped KiB:"),
        }
    }
}
