//! Single-process ring setup/register/enter/mmap workload for seccomp fault injection.

use std::time::Duration;

use liburing::{
    BufferGroupId, Completion, OperationId, OperationPayload, Proactor, ProactorConfig,
    SubmissionContext, SubsystemId,
};

use crate::StressResult;

const SUB_FAULT: SubsystemId = SubsystemId::new_unchecked(1);

/// Outcome summary of a fault-injection probe run.
#[derive(Debug, Default)]
pub struct FaultProbeStats {
    pub cycles_completed: usize,
    pub errors_observed: usize,
    pub nops_completed: usize,
}

fn shutdown_with_retry(proactor: &mut Proactor) {
    // An injected single-shot failure during teardown must be recoverable by retrying shutdown.
    if proactor.shutdown().is_err() {
        let _ignored = proactor.shutdown();
    }
}

fn run_one_cycle(seq_base: u64, stats: &mut FaultProbeStats) {
    let mut proactor = match Proactor::new(ProactorConfig {
        entries: 4,
        cq_entries: Some(8),
        staged_capacity: 16,
        operation_capacity: 16,
        buffer_groups: 2,
        ..ProactorConfig::default()
    }) {
        Ok(p) => p,
        Err(_) => {
            stats.errors_observed += 1;
            return;
        }
    };

    if proactor.configure_fixed_buffers(2, 4096).is_err() {
        stats.errors_observed += 1;
        shutdown_with_retry(&mut proactor);
        return;
    }
    if proactor.configure_fixed_files(2).is_err() {
        stats.errors_observed += 1;
        shutdown_with_retry(&mut proactor);
        return;
    }
    if proactor
        .register_buffer_ring(BufferGroupId(1), 2, 128)
        .is_err()
    {
        stats.errors_observed += 1;
        shutdown_with_retry(&mut proactor);
        return;
    }

    for offset in 0..2u64 {
        let id = OperationId::pack(
            SUB_FAULT,
            OperationPayload::new_unchecked(seq_base + offset),
        );
        if proactor.alloc_sqe(id).is_err() {
            stats.errors_observed += 1;
            shutdown_with_retry(&mut proactor);
            return;
        }
    }

    if proactor.submit().is_err() {
        stats.errors_observed += 1;
        shutdown_with_retry(&mut proactor);
        return;
    }

    let mut done = 0usize;
    let mut attempts = 0usize;
    while done < 2 && attempts < 8 {
        attempts += 1;
        match proactor.wait_completions(
            1,
            Some(Duration::from_millis(50)),
            &mut |_: Completion, _: &mut SubmissionContext<'_>| {
                done += 1;
                Ok(())
            },
        ) {
            Ok(_) => {}
            Err(_) => {
                stats.errors_observed += 1;
                break;
            }
        }
    }
    stats.nops_completed += done;
    shutdown_with_retry(&mut proactor);
    stats.cycles_completed += 1;
}

/// Runs `cycles` full ring setup, registration, submission, and teardown lifecycles.
///
/// Must NEVER call `execve` because an active seccomp interposer filter survives `execve`
/// without its `SIGSYS` handler.
///
/// # Errors
/// Returns an error only if `cycles` is zero.
///
/// # Panics
/// Does not panic.
pub fn run_fault_workload(cycles: usize) -> StressResult<FaultProbeStats> {
    if cycles == 0 {
        return Err("cycles must be positive".to_owned());
    }
    let mut stats = FaultProbeStats::default();
    for cycle in 0..cycles {
        run_one_cycle((cycle as u64) * 16 + 1, &mut stats);
    }
    Ok(stats)
}
