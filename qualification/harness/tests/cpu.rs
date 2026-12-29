use std::{io, thread};

use qual_harness::cpu::{allowed_cpus, monotonic_ns, pin_current_thread};

#[test]
fn pinning_affects_only_the_caller() -> io::Result<()> {
    let before = allowed_cpus()?;
    let target = *before.last().ok_or(io::ErrorKind::NotFound)?;
    let pinned = thread::spawn(move || {
        pin_current_thread(target)?;
        allowed_cpus()
    })
    .join()
    .map_err(|_| io::Error::other("pinned thread panicked"))??;

    assert_eq!(pinned, [target]);
    assert_eq!(allowed_cpus()?, before);
    Ok(())
}

#[test]
fn invalid_cpu_is_refused() {
    assert!(pin_current_thread(usize::MAX).is_err());
    assert!(pin_current_thread(libc::CPU_SETSIZE as usize - 1).is_err());
}

#[test]
fn clock_advances_in_nanoseconds() {
    let start = monotonic_ns();
    thread::sleep(std::time::Duration::from_millis(5));
    let elapsed = monotonic_ns() - start;
    assert!((5_000_000..5_000_000_000).contains(&elapsed), "{elapsed}");
}
