//! Fixed-rate schedule, latency recording and steady-state counters.
use std::{hint::black_box, io, time::Duration};

use qual_harness::{
    alloc::AllocationWindow,
    cpu::monotonic_ns,
    latency::{LatencyRecorder, LatencySummary},
    syscalls::SyscallWindow,
};
use serde::Serialize;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Carries out numbered operations for the pacer.
pub trait Engine {
    /// Starts operation `op`, or returns `false` while the engine is at its depth limit.
    ///
    /// # Errors
    ///
    /// Returns the error that ends the measurement.
    fn start(&mut self, op: u64) -> io::Result<bool>;

    /// Makes progress without blocking and passes every finished operation to `finished` once.
    ///
    /// # Errors
    ///
    /// Returns the error that ends the measurement.
    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()>;
}

/// An operation that has finished by the time it returns.
pub trait BlockingOperation {
    /// Carries out operation `op`.
    ///
    /// # Errors
    ///
    /// Returns the error that ends the measurement.
    fn perform(&mut self, op: u64) -> io::Result<()>;
}

/// Paces a blocking operation, one at a time.
pub struct Blocking<T> {
    operation: T,
    finished: Option<u64>,
}

impl<T> Blocking<T> {
    pub const fn new(operation: T) -> Self {
        Self {
            operation,
            finished: None,
        }
    }

    pub fn into_inner(self) -> T {
        self.operation
    }
}

impl<T: BlockingOperation> Engine for Blocking<T> {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.finished.is_some() {
            return Ok(false);
        }
        self.operation.perform(op)?;
        self.finished = Some(op);
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        if let Some(op) = self.finished.take() {
            finished(op);
        }
        Ok(())
    }
}

/// Offered load of one measurement.
#[derive(Clone, Copy, Debug)]
pub struct Load {
    pub rate_ops_s: u64,
    pub warmup: Duration,
    pub duration: Duration,
}

/// What to count, and which violation to commit so that the gate can be seen to work.
#[derive(Clone, Copy, Debug, Default)]
pub struct Instruments {
    pub count_syscalls: bool,
    pub inject_allocation: bool,
    pub inject_syscall: bool,
}

/// Result of the steady-state window.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Measurement {
    #[serde(flatten)]
    pub latency: LatencySummary,
    pub offered_ops_s: f64,
    pub operations: u64,
    pub steady_allocs: u64,
}

impl Load {
    fn interval_ns(&self) -> io::Result<u64> {
        NANOS_PER_SECOND
            .checked_div(self.rate_ops_s)
            .filter(|&interval| interval != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the rate must be between 1 and 1e9 operations per second",
                )
            })
    }
}

/// Runs `operations` at a fixed interval and records each latency from its scheduled time.
///
/// A late start or a full engine never moves the schedule, so a stall is charged to every
/// operation that was due meanwhile. Returns the time from the first due operation to the last
/// completion.
fn drive(
    engine: &mut impl Engine,
    interval_ns: u64,
    operations: u64,
    mut record: impl FnMut(u64, u64),
) -> io::Result<Duration> {
    let scheduled = operations * interval_ns;
    let first_due = monotonic_ns() + interval_ns;
    let give_up = first_due + 10 * scheduled + 10 * NANOS_PER_SECOND;
    let mut last_finish = first_due;
    let mut started = 0;
    let mut finished = 0;
    while finished < operations {
        let now = monotonic_ns();
        while started < operations
            && first_due + started * interval_ns <= now
            && engine.start(started)?
        {
            started += 1;
        }
        engine.reap(&mut |op| {
            last_finish = monotonic_ns();
            record(op, last_finish - (first_due + op * interval_ns));
            finished += 1;
        })?;
        if now > give_up {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{finished} of {operations} operations finished"),
            ));
        }
    }
    Ok(Duration::from_nanos(last_finish - first_due))
}

/// Warms the engine up, drains it, and measures the steady state.
///
/// # Errors
///
/// Returns the engine's error, `TimedOut` when the engine cannot come near the rate, or the error
/// of a counter that is not wired up.
pub fn measure(
    engine: &mut impl Engine,
    load: &Load,
    instruments: Instruments,
) -> io::Result<Measurement> {
    let interval_ns = load.interval_ns()?;
    let operations = |time: Duration| time.as_nanos() as u64 / interval_ns;
    let measured = operations(load.duration);
    let mut recorder = LatencyRecorder::new()?;
    drive(engine, interval_ns, operations(load.warmup), |_, _| {})?;

    let syscalls = instruments
        .count_syscalls
        .then(SyscallWindow::open)
        .transpose()?;
    let allocations = AllocationWindow::open()?;
    let elapsed = drive(engine, interval_ns, measured, |op, latency_ns| {
        recorder.record(latency_ns);
        if op == measured / 2 {
            if instruments.inject_allocation {
                drop(black_box(Box::new(op)));
            }
            if instruments.inject_syscall {
                // SAFETY: F_GETFD only reads the descriptor flags of standard error.
                unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFD) };
            }
        }
    })?;
    let steady_allocs = allocations.count();
    drop(syscalls);

    Ok(Measurement {
        latency: recorder.summary(elapsed)?,
        offered_ops_s: NANOS_PER_SECOND as f64 / interval_ns as f64,
        operations: measured,
        steady_allocs,
    })
}

#[cfg(test)]
mod tests;
