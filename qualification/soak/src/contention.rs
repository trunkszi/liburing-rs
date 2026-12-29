//! Cross-core load on the two structures that threads share: a ring and isolated futex words.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use liburing::{
    Completion, OperationId, OperationPayload, Proactor, ProactorMode, SubmissionContext,
    SubsystemId, UringError,
};
use qual_harness::cpu::pin_current_thread;

use crate::peer::{Peer, await_change};

const IN_FLIGHT: usize = 32;
const SUBSYSTEM: SubsystemId = SubsystemId::new_unchecked(1);
/// Keeps the words moving between caches instead of putting both threads to sleep.
const SPINS: u32 = 2000;

/// CPUs of the four busy threads. Each pair should span two L3 domains.
#[derive(Clone, Copy, Debug)]
pub struct Placement {
    pub ring_owner: usize,
    pub ring_sq_thread: usize,
    pub futex_owner: usize,
    pub futex_peer: usize,
}

/// Work done, and where the futex words live so that a profile can be matched to them.
#[derive(Clone, Copy, Debug)]
pub struct Contention {
    pub ring_operations: u64,
    pub futex_handoffs: u32,
    pub request_address: usize,
    pub answer_address: usize,
}

fn drive_ring(sq_cpu: usize, stop: &AtomicBool) -> liburing::Result<u64> {
    let mut proactor = Proactor::builder()
        .entries(2 * IN_FLIGHT as u32)
        .mode(ProactorMode::sq_poll(sq_cpu as u32))
        .build()?;
    let (mut started, mut finished) = (0_u64, 0_u64);
    while !stop.load(Ordering::Relaxed) || finished != started {
        while started - finished < IN_FLIGHT as u64 && !stop.load(Ordering::Relaxed) {
            let id = OperationId::pack(SUBSYSTEM, OperationPayload::new_unchecked(started));
            proactor.alloc_sqe(id)?;
            started += 1;
        }
        proactor.tick(
            &mut |completion: Completion, _: &mut SubmissionContext<'_>| {
                if completion.result != 0 {
                    return Err(UringError::from_errno(completion.result));
                }
                finished += 1;
                Ok(())
            },
        )?;
    }
    proactor.shutdown()?;
    Ok(finished)
}

fn drive_futex(peer: &Peer, stop: &AtomicBool) -> liburing::Result<u32> {
    let words = peer.words();
    let mut handoffs = 0;
    while !stop.load(Ordering::Relaxed) {
        Peer::request(words, handoffs + 1)?;
        handoffs = await_change(&words.answer, handoffs, SPINS)?;
    }
    Ok(handoffs)
}

/// Keeps both structures contended for `duration`.
///
/// # Errors
///
/// Returns the first error of a load thread.
pub fn contend(placement: Placement, duration: Duration) -> io::Result<Contention> {
    let peer = Peer::start(placement.futex_peer, SPINS)?;
    let stop = AtomicBool::new(false);
    let deadline = Instant::now() + duration;
    let (ring, futex) = thread::scope(|scope| {
        let ring = scope.spawn(|| {
            pin_current_thread(placement.ring_owner)?;
            drive_ring(placement.ring_sq_thread, &stop).map_err(io::Error::other)
        });
        let futex = scope.spawn(|| {
            pin_current_thread(placement.futex_owner)?;
            drive_futex(&peer, &stop).map_err(io::Error::other)
        });
        while Instant::now() < deadline && !ring.is_finished() && !futex.is_finished() {
            thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Relaxed);
        (ring.join(), futex.join())
    });
    let panicked = |_| io::Error::other("a load thread panicked");
    Ok(Contention {
        ring_operations: ring.map_err(panicked)??,
        futex_handoffs: futex.map_err(panicked)??,
        request_address: std::ptr::from_ref(&peer.words().request).addr(),
        answer_address: std::ptr::from_ref(&peer.words().answer).addr(),
    })
}
