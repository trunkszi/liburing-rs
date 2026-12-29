use std::{collections::VecDeque, thread};

use super::*;

const INTERVAL_NS: u64 = 100_000;
const STALL: Duration = Duration::from_millis(20);

/// Finishes at once, except for one stall, and refuses work beyond its depth.
struct Stalling {
    stall_at: u64,
    depth: usize,
    queue: VecDeque<u64>,
}

impl Engine for Stalling {
    fn start(&mut self, op: u64) -> io::Result<bool> {
        if self.queue.len() == self.depth {
            return Ok(false);
        }
        self.queue.push_back(op);
        Ok(true)
    }

    fn reap(&mut self, finished: &mut impl FnMut(u64)) -> io::Result<()> {
        while let Some(op) = self.queue.pop_front() {
            if op == self.stall_at {
                thread::sleep(STALL);
            }
            finished(op);
        }
        Ok(())
    }
}

#[test]
fn stall_is_charged_to_queued_operations() -> io::Result<()> {
    for depth in [1, 64] {
        let mut engine = Stalling {
            stall_at: 100,
            depth,
            queue: VecDeque::new(),
        };
        let mut order = Vec::new();
        let mut late = 0;
        drive(&mut engine, INTERVAL_NS, 1000, |op, latency_ns| {
            order.push(op);
            late += u64::from(latency_ns > STALL.as_nanos() as u64 / 2);
        })?;
        assert!(order.iter().copied().eq(0..1000), "depth {depth}");
        // 200 operations fall due during the stall, and half of them wait for at least half of it.
        assert!(late >= 100, "depth {depth}: only {late} late operations");
    }
    Ok(())
}

#[test]
fn rate_outside_the_clock_is_refused() {
    for rate_ops_s in [0, NANOS_PER_SECOND + 1] {
        let load = Load {
            rate_ops_s,
            warmup: Duration::ZERO,
            duration: Duration::from_millis(1),
        };
        assert!(load.interval_ns().is_err(), "{rate_ops_s}");
    }
}

#[test]
fn uncounted_allocations_are_an_error() {
    struct Idle;
    impl BlockingOperation for Idle {
        fn perform(&mut self, _: u64) -> io::Result<()> {
            Ok(())
        }
    }
    let load = Load {
        rate_ops_s: 1000,
        warmup: Duration::ZERO,
        duration: Duration::from_millis(5),
    };
    // The test binary has no counting allocator, so a count of zero would mean nothing.
    assert!(measure(&mut Blocking::new(Idle), &load, Instruments::default()).is_err());
}
