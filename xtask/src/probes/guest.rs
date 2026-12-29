//! Execution of one probe as the process that gem5 or the PMU measures.

use std::hint::black_box;

use super::{find, signature};

/// Uncounted iterations that train caches and predictors, so that runs of
/// different length start counting from the same state.
const WARM_UP: u64 = 1024;

/// Set by `o3_sim.py` inside the simulated process only.
const SIMULATED: &str = "URING_GEM5_GUEST";

/// Runs one probe and returns the line the guest prints.
///
/// Under gem5 only the probe loop is counted, so process startup and exit do
/// not disturb the differences between runs.
///
/// # Errors
///
/// Rejects an unknown probe and any count that is not ten decimal digits above zero.
pub fn run(name: &str, iterations: &str) -> Result<String, String> {
    let probe = find(name).ok_or_else(|| format!("unknown probe {name}"))?;
    if iterations.len() != 10 || !iterations.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("iterations must be ten decimal digits".to_owned());
    }
    let count = match iterations.parse::<u64>() {
        Ok(count) if count > 0 => count,
        _ => return Err("iterations must be greater than zero".to_owned()),
    };
    let checksum = if std::env::var_os(SIMULATED).is_some() {
        black_box((probe.workload)(WARM_UP));
        statistics::reset();
        let checksum = (probe.workload)(count);
        statistics::dump();
        checksum
    } else {
        (probe.workload)(count)
    };
    Ok(signature(name, count, checksum))
}

#[cfg(target_arch = "x86_64")]
mod statistics {
    use std::arch::asm;

    /// Clears every simulator counter.
    pub(super) fn reset() {
        // SAFETY: gem5 decodes 0F 04 with code 0x40 as `m5_reset_stats(delay, period)`.
        // It reads only the two registers, returns in `rax` and touches no memory.
        // The caller runs this only in a process started by the simulator script.
        unsafe {
            asm!(".byte 0x0f, 0x04; .word 0x40", in("rdi") 0_u64, in("rsi") 0_u64, out("rax") _, options(nostack));
        }
    }

    /// Writes one block of simulator counters.
    pub(super) fn dump() {
        // SAFETY: gem5 decodes 0F 04 with code 0x41 as `m5_dump_stats(delay, period)`.
        // It reads only the two registers, returns in `rax` and touches no memory.
        // The caller runs this only in a process started by the simulator script.
        unsafe {
            asm!(".byte 0x0f, 0x04; .word 0x41", in("rdi") 0_u64, in("rsi") 0_u64, out("rax") _, options(nostack));
        }
    }
}
