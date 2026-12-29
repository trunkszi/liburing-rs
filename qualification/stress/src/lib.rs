//! Adversarial scheduling, signal, and fault-injection stress workloads.

pub mod enobufs;
pub mod fault;
pub mod matrix;
pub mod protocol;

use std::io;

use qual_harness::{
    cpu::{allowed_cpus, pin_current_thread},
    resources::{GrowthAllowance, ResourceSnapshot},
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
///
/// # Errors
/// Returns an error if fewer than two distinct CPUs are available or pinning fails.
///
/// # Panics
/// Does not panic.
pub fn pin_owner_and_sq_cpu() -> StressResult<(usize, usize)> {
    let cpus = allowed_cpus().map_err(|e| err_ctx("allowed_cpus", e))?;
    if cpus.len() < 2 {
        return Err(format!(
            "SQPOLL stress requires at least two allowed CPUs, found {}",
            cpus.len()
        ));
    }
    pin_current_thread(cpus[0]).map_err(|e| err_ctx("pin_current_thread", e))?;
    Ok((cpus[0], cpus[1]))
}

/// Verifies zero descriptor, ring-mapping, locked, and pinned memory leaks since `before`.
///
/// # Errors
/// Returns an error listing any leaked resources or snapshot failure.
///
/// # Panics
/// Does not panic.
pub fn check_no_leaks(before: &ResourceSnapshot, context: &str) -> StressResult<()> {
    let after = ResourceSnapshot::capture().map_err(|e| err_ctx("capture after snapshot", e))?;
    let allowance = GrowthAllowance {
        mappings: 0,
        mapped_kib: 0,
        resident_kib: 16_384,
    };
    let leaks = after.leaks_since(before, &allowance);
    if leaks.is_empty() {
        Ok(())
    } else {
        Err(format!("{context} leaked resources: {}", leaks.join("; ")))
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
