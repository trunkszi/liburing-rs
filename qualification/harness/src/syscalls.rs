//! Steady-state window for the system call counts of the preloaded interposer.
use std::{env, ffi::CStr, io, mem};

type SetWindow = unsafe extern "C" fn(libc::c_int);
type ResetCounts = unsafe extern "C" fn();

/// Limits system call counting to the lifetime of this value.
///
/// The interposer writes its totals when the process exits, so a run has one window. Count in a
/// separate run from the latency measurement: every counted call costs a signal delivery.
#[derive(Debug)]
pub struct SyscallWindow {
    set_window: SetWindow,
}

fn symbol(name: &CStr) -> io::Result<*mut libc::c_void> {
    // SAFETY: The name is NUL-terminated and RTLD_DEFAULT searches the loaded objects only.
    let address = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    if address.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the system call interposer is not preloaded",
        ));
    }
    Ok(address)
}

impl SyscallWindow {
    /// Clears the counts and starts counting.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` when the interposer is not preloaded or has no count file, because no
    /// call would be counted.
    pub fn open() -> io::Result<Self> {
        let set_window = symbol(c"qual_interposer_set_window")?;
        let reset_counts = symbol(c"qual_interposer_reset_counts")?;
        if env::var_os("QUAL_SYSCALL_COUNT_FILE").is_none_or(|path| path.is_empty()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "QUAL_SYSCALL_COUNT_FILE is not set",
            ));
        }
        // SAFETY: The interposer exports both symbols with exactly these signatures.
        let (set_window, reset_counts) = unsafe {
            (
                mem::transmute::<*mut libc::c_void, SetWindow>(set_window),
                mem::transmute::<*mut libc::c_void, ResetCounts>(reset_counts),
            )
        };
        // SAFETY: Both functions only store to the interposer's own counters.
        unsafe {
            set_window(0);
            reset_counts();
            set_window(1);
        }
        Ok(Self { set_window })
    }
}

impl Drop for SyscallWindow {
    fn drop(&mut self) {
        // SAFETY: The interposer stays loaded for the life of the process.
        unsafe { (self.set_window)(0) };
    }
}
