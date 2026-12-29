//! Adversarial scheduling, signal, and fault-injection stress workloads.

pub mod enobufs;
pub mod fault;
pub mod matrix;
pub mod protocol;

use std::{io, sync::OnceLock};

use qual_harness::{
    cpu::{allowed_cpus, pin_current_thread},
    resources::{GrowthAllowance, ResourceSnapshot},
};

/// Growth allowed after a clean pass: only resident pages kept by the allocator.
const STEADY: GrowthAllowance = GrowthAllowance {
    mappings: 0,
    mapped_kib: 0,
    resident_kib: 16_384,
};

/// Diagnostic error message produced by a stress scenario.
pub type StressResult<T> = Result<T, String>;

/// Formats any error type into a `String` with context.
///
/// # Errors
/// Always returns `Err(String)`.
///
/// # Panics
/// Does not panic.
pub fn err_ctx<E: core::fmt::Display>(ctx: &str, err: E) -> String {
    format!("{ctx}: {err}")
}

/// Pins the current thread to the first allowed CPU and returns `(owner_cpu, sq_cpu)`.
/// Repeated calls return the first selection.
///
/// # Errors
/// Returns an error if fewer than two distinct CPUs are available or pinning fails.
///
/// # Panics
/// Does not panic.
pub fn pin_owner_and_sq_cpu() -> StressResult<(usize, usize)> {
    // Pinning narrows the mask that `allowed_cpus` reads, so a second pass cannot select again.
    static SELECTED: OnceLock<(usize, usize)> = OnceLock::new();
    let (owner_cpu, sq_cpu) = match SELECTED.get() {
        Some(&selected) => selected,
        None => {
            let cpus = allowed_cpus().map_err(|e| err_ctx("allowed_cpus", e))?;
            if cpus.len() < 2 {
                return Err(format!(
                    "SQPOLL stress requires at least two allowed CPUs, found {}",
                    cpus.len()
                ));
            }
            *SELECTED.get_or_init(|| (cpus[0], cpus[1]))
        }
    };
    pin_current_thread(owner_cpu).map_err(|e| err_ctx("pin_current_thread", e))?;
    Ok((owner_cpu, sq_cpu))
}

/// Runs a repeatable workload and verifies that it returns every kernel resource it took.
///
/// Mapping growth alone is confirmed by a second pass, whose value is then returned. Any other
/// growth fails at once.
///
/// # Errors
/// Returns the workload's own error, a snapshot failure, or a list of the leaked resources.
///
/// # Panics
/// Does not panic unless `run` does.
pub fn run_checked_for_leaks<T>(
    context: &str,
    mut run: impl FnMut() -> StressResult<T>,
) -> StressResult<T> {
    let capture = || ResourceSnapshot::capture().map_err(|e| err_ctx("resource snapshot", e));
    let report = |leaks: &[String]| format!("{context} leaked resources: {}", leaks.join("; "));

    let before = capture()?;
    let value = run()?;
    let after = capture()?;
    let growth = after.leaks_since(&before, &STEADY);
    if growth.is_empty() {
        return Ok(value);
    }
    let any_mappings = GrowthAllowance {
        mappings: usize::MAX,
        mapped_kib: u64::MAX,
        ..STEADY
    };
    if !after.leaks_since(&before, &any_mappings).is_empty() {
        return Err(report(&growth));
    }

    // mimalloc permanently maps one 64 KiB page table when its heap first enters another 512 MiB
    // address window. A leak grows again on the second pass; that table does not.
    eprintln!(
        "{context}: confirming with a second pass: {}",
        growth.join("; ")
    );
    drop(value);
    let value = run()?;
    let leaks = capture()?.leaks_since(&after, &STEADY);
    if leaks.is_empty() {
        Ok(value)
    } else {
        Err(report(&leaks))
    }
}

/// Retries a closure while it returns `io::ErrorKind::Interrupted`.
///
/// # Errors
/// Propagates any non-`Interrupted` I/O error.
///
/// # Panics
/// Does not panic.
pub fn retry_eintr<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use liburing::backend::ring::NativeRing;

    use super::*;

    fn leak_mapping() {
        // Above the malloc mmap threshold, so every call adds one mapping of its own.
        black_box(vec![0_u8; 1 << 20].leak());
    }

    #[test]
    fn leak_check_confirms_only_mapping_growth() -> StressResult<()> {
        let mut passes = 0;
        let one_time = run_checked_for_leaks("one-time", || {
            passes += 1;
            if passes == 1 {
                leak_mapping();
            }
            Ok(passes)
        });
        assert_eq!(one_time, Ok(2));

        let mut passes = 0;
        let repeated = run_checked_for_leaks("repeated", || {
            passes += 1;
            leak_mapping();
            Ok(())
        });
        assert!(repeated.is_err_and(|error| error.contains("mapped KiB")));
        assert_eq!(passes, 2);

        let mut rings: Vec<NativeRing> = Vec::new();
        let ring = run_checked_for_leaks("ring", || {
            let ring = NativeRing::with_params(4, Default::default());
            rings.push(ring.map_err(|error| err_ctx("ring setup", error))?);
            Ok(())
        });
        assert!(ring.is_err_and(|error| error.contains("ring mappings")));
        assert_eq!(rings.len(), 1);
        Ok(())
    }

    #[test]
    fn repeated_pinning_keeps_both_cpus() -> StressResult<()> {
        assert_eq!(pin_owner_and_sq_cpu()?, pin_owner_and_sq_cpu()?);
        Ok(())
    }
}
