use std::{fs::File, io, os::fd::AsRawFd, ptr};

use qual_harness::resources::{GrowthAllowance, ResourceSnapshot};

const ALLOWANCE: GrowthAllowance = GrowthAllowance {
    mappings: 8,
    mapped_kib: 8 * 1024,
    resident_kib: 8 * 1024,
};

fn assert_only_leak(leaks: &[String], expected: &str) {
    assert!(
        leaks.len() == 1 && leaks[0].contains(expected),
        "expected only {expected}: {leaks:?}"
    );
}

fn map(length: usize, protection: i32) -> io::Result<*mut libc::c_void> {
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    // SAFETY: A fresh anonymous mapping aliases no existing memory.
    let address = unsafe { libc::mmap(ptr::null_mut(), length, protection, flags, -1, 0) };
    if address == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(address)
}

fn unmap(address: *mut libc::c_void, length: usize) {
    // SAFETY: The test owns this whole mapping and keeps no reference into it.
    assert_eq!(unsafe { libc::munmap(address, length) }, 0);
}

#[test]
fn balanced_work_leaves_no_leak() -> io::Result<()> {
    let before = ResourceSnapshot::capture()?;
    for _ in 0..100 {
        drop(File::open("/proc/self/status")?);
        unmap(map(1 << 20, libc::PROT_READ)?, 1 << 20);
    }
    let leaks = ResourceSnapshot::capture()?.leaks_since(&before, &ALLOWANCE);
    assert_eq!(leaks, [""; 0]);
    Ok(())
}

#[test]
fn open_descriptor_is_a_leak() -> io::Result<()> {
    let before = ResourceSnapshot::capture()?;
    let file = File::open("/proc/self/status")?;
    let leaks = ResourceSnapshot::capture()?.leaks_since(&before, &ALLOWANCE);
    assert_only_leak(&leaks, &format!("descriptor {}: ", file.as_raw_fd()));
    Ok(())
}

#[test]
fn unmapped_region_is_a_leak() -> io::Result<()> {
    let before = ResourceSnapshot::capture()?;
    let region = map(64 << 20, libc::PROT_NONE)?;
    let leaks = ResourceSnapshot::capture()?.leaks_since(&before, &ALLOWANCE);
    unmap(region, 64 << 20);
    assert_only_leak(&leaks, "mapped KiB");
    Ok(())
}

#[test]
fn locked_page_is_a_leak() -> io::Result<()> {
    let page = map(4096, libc::PROT_READ | libc::PROT_WRITE)?;
    let before = ResourceSnapshot::capture()?;
    // SAFETY: The page belongs to this test; locking does not change its contents.
    if unsafe { libc::mlock(page, 4096) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let leaks = ResourceSnapshot::capture()?.leaks_since(&before, &ALLOWANCE);
    unmap(page, 4096);
    assert_only_leak(&leaks, "locked KiB");
    Ok(())
}

#[test]
fn leaked_ring_is_reported_twice() -> io::Result<()> {
    let before = ResourceSnapshot::capture()?;
    let mut params = [0_u32; 30];
    // SAFETY: The zeroed array has the 120 bytes of io_uring_params and outlives the call.
    let ring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4, params.as_mut_ptr()) } as i32;
    assert!(ring >= 0, "{}", io::Error::last_os_error());
    // SAFETY: Offset zero of the ring descriptor is its queue header, at least one page long.
    let queue = unsafe {
        libc::mmap(
            ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_SHARED,
            ring,
            0,
        )
    };
    assert_ne!(queue, libc::MAP_FAILED);
    let leaks = ResourceSnapshot::capture()?.leaks_since(&before, &ALLOWANCE);
    unmap(queue, 4096);
    // SAFETY: The descriptor is owned here and not used again.
    assert_eq!(unsafe { libc::close(ring) }, 0);

    assert_eq!(leaks.len(), 2, "{leaks:?}");
    assert!(leaks[0].contains("io_uring") && leaks[1].starts_with("ring mappings"));
    Ok(())
}
