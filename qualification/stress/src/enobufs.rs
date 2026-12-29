//! Two-slot BufferRing `-ENOBUFS`, `DepletedRecvs`, 0B `BUF_MORE`, and negative control.

use std::{
    mem::ManuallyDrop,
    net::UdpSocket,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use liburing::{
    BufferGroupId, OperationId,
    backend::{self, IoUring, RawSqe, sys::cqe::IORING_CQE_F_BUF_MORE, types},
    buffer_ring::BufferRing,
    ops::net,
};
use qual_harness::frame::{FRAME_HEADER, SequenceOracle, decode_frame, encode_frame};

use crate::{StressResult, err_ctx};

/// Summary metrics for the positive `-ENOBUFS` + 0B `BUF_MORE` recovery stress check.
#[derive(Debug, Default)]
pub struct EnobufsMetrics {
    pub recovery_cycles: usize,
    pub frames_verified: u64,
    pub zero_byte_buf_more_cycles: usize,
}

/// Summary metrics for the negative control when `-ENOBUFS` rearm is intentionally dropped.
#[derive(Debug)]
pub struct NegEnobufsOutcome {
    pub enobufs_observed: bool,
    pub stall_detected: bool,
    pub stall_ms_observed: u64,
}

struct TinyKernelRing {
    ring: Box<IoUring>,
}

impl TinyKernelRing {
    fn new(entries: u32) -> StressResult<Self> {
        let ring = IoUring::new(entries).map_err(|e| err_ctx("IoUring::new", e))?;
        Ok(Self {
            ring: Box::new(ring),
        })
    }

    fn ptr(&mut self) -> *mut IoUring {
        self.ring.as_mut()
    }

    fn submit_sqe(&mut self, sqe: RawSqe) -> StressResult<()> {
        {
            let mut sq = self.ring.submission();
            // SAFETY: Caller retains referenced socket and group storage through final CQEs.
            unsafe { sq.push(&sqe) }.map_err(|e| err_ctx("sq.push", e))?;
            sq.sync();
        }
        self.ring.submit().map_err(|e| err_ctx("ring.submit", e))?;
        Ok(())
    }

    fn wait_cqe(&mut self, timeout: Duration) -> StressResult<Option<(u64, i32, u32)>> {
        if self.ring.completion().is_empty() {
            let ts = types::Timespec::new()
                .sec(timeout.as_secs())
                .nsec(timeout.subsec_nanos());
            let args = types::SubmitArgs::new().timespec(&ts);
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ETIME | libc::EINTR | libc::EAGAIN)
                    ) => {}
                Err(err) => return Err(err_ctx("submit_with_args", err)),
            }
        }
        let mut cq = self.ring.completion();
        let entry = cq
            .next()
            .map(|cqe| (cqe.user_data(), cqe.result(), cqe.flags()));
        if entry.is_some() {
            cq.sync();
        }
        Ok(entry)
    }

    fn cancel_and_drain(&mut self, target_id: u64, cancel_id: u64) -> StressResult<()> {
        let mut cancel_sqe = RawSqe {
            user_data: cancel_id,
            ..RawSqe::default()
        };
        // SAFETY: `cancel_sqe` is initialized stack storage; target remains alive until its final
        // CQE.
        unsafe { net::prep_cancel(&mut cancel_sqe, OperationId::from_raw(target_id), 0) };
        self.submit_sqe(cancel_sqe)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut target_done = false;
        let mut cancel_done = false;
        while !(target_done && cancel_done) {
            if Instant::now() >= deadline {
                return Err("timed out draining cancelled multishot recv".to_owned());
            }
            if let Some((uid, _, flags)) = self.wait_cqe(Duration::from_millis(50))? {
                if uid == target_id && flags & backend::IORING_CQE_F_MORE == 0 {
                    target_done = true;
                } else if uid == cancel_id {
                    cancel_done = true;
                }
            }
        }
        Ok(())
    }
}

fn prep_recv_multi_sqe(fd: i32, group: BufferGroupId, id: OperationId) -> RawSqe {
    let mut sqe = RawSqe {
        user_data: id.raw(),
        ..RawSqe::default()
    };
    // SAFETY: Caller retains the live socket descriptor and buffer ring through final completion.
    unsafe { net::prep_recv_multishot(&mut sqe, fd, group, 0) };
    sqe
}

/// Runs positive `-ENOBUFS` + `DepletedRecvs` recovery and 0B `BUF_MORE` incremental tests.
///
/// # Errors
/// Returns a diagnostic error if recovery fails, drops/corrupts a frame, or stalls.
///
/// # Panics
/// Does not panic.
pub fn run_enobufs_and_buf_more(cycles: usize) -> StressResult<EnobufsMetrics> {
    let mut metrics = EnobufsMetrics::default();
    let cycles = cycles.max(2);

    // Part 1: 2-slot BufferRing -ENOBUFS exhaustion + DepletedRecvs rearm across UDP frames.
    let mut ring = TinyKernelRing::new(8)?;
    let receiver = UdpSocket::bind("127.0.0.1:0").map_err(|e| err_ctx("udp bind recv", e))?;
    let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| err_ctx("udp bind send", e))?;
    let recv_addr = receiver
        .local_addr()
        .map_err(|e| err_ctx("local_addr", e))?;
    sender
        .connect(recv_addr)
        .map_err(|e| err_ctx("udp connect", e))?;

    let group_id = BufferGroupId(21);
    let recv_id = OperationId::from_raw(0x0100_0000_0000_0015);
    // SAFETY: `ring` stays alive until `group` is unregistered after all receives terminate.
    let mut group = ManuallyDrop::new(
        unsafe { BufferRing::new(ring.ptr(), 2, 128, group_id) }
            .map_err(|e| err_ctx("BufferRing::new", e))?,
    );

    ring.submit_sqe(prep_recv_multi_sqe(receiver.as_raw_fd(), group_id, recv_id))?;

    let mut oracle = SequenceOracle::default();
    let mut next_seq = 0u64;
    let mut buf = [0u8; 64];

    for _ in 0..cycles {
        // Hold both buffer slots simultaneously, then send a 3rd datagram to force -ENOBUFS.
        let mut held = Vec::with_capacity(2);
        for _ in 0..2 {
            let payload = next_seq.to_le_bytes();
            let n = encode_frame(&mut buf, next_seq, &payload)
                .map_err(|e| err_ctx("encode_frame", e))?;
            next_seq += 1;
            sender.send(&buf[..n]).map_err(|e| err_ctx("udp send", e))?;
            let Some((uid, res, flags)) = ring.wait_cqe(Duration::from_secs(2))? else {
                return Err("timed out waiting for buffer-selected recv".to_owned());
            };
            if uid != recv_id.raw() || res <= 0 {
                return Err(format!("unexpected recv CQE uid={uid} res={res}"));
            }
            // SAFETY: Unconsumed CQE for our sole multishot receive targeting `group`.
            let lease = unsafe { group.lease_from_cqe(flags, res) }
                .map_err(|e| err_ctx("lease_from_cqe", e))?;
            let frame = decode_frame(lease.as_slice()).map_err(|e| err_ctx("decode_frame", e))?;
            oracle
                .accept(frame.seq)
                .map_err(|e| err_ctx("oracle.accept", e))?;
            held.push(lease);
        }

        // Send 3rd frame while all 2 slots are leased: triggers terminal -ENOBUFS.
        let payload = next_seq.to_le_bytes();
        let n =
            encode_frame(&mut buf, next_seq, &payload).map_err(|e| err_ctx("encode_frame", e))?;
        next_seq += 1;
        sender
            .send(&buf[..n])
            .map_err(|e| err_ctx("udp send 3rd", e))?;

        let Some((uid, res, flags)) = ring.wait_cqe(Duration::from_secs(2))? else {
            return Err("timed out waiting for -ENOBUFS CQE".to_owned());
        };
        if uid != recv_id.raw() || res != -libc::ENOBUFS || flags & backend::IORING_CQE_F_MORE != 0
        {
            return Err(format!(
                "expected terminal -ENOBUFS, got uid={uid} res={res} flags={flags:#x}"
            ));
        }

        group
            .mark_depleted_recv(receiver.as_raw_fd(), 0, recv_id)
            .map_err(|e| err_ctx("mark_depleted_recv", e))?;

        // Release both leases so buffers replenish, then rearm via DepletedRecvs.
        drop(held);
        let mut rearmed_sqes = Vec::new();
        let staged = group
            .rearm_depleted_recvs(|fd, flags, op_id, bgid| {
                let mut sqe = RawSqe {
                    user_data: op_id.raw(),
                    ..RawSqe::default()
                };
                // SAFETY: Previous multishot ended with -ENOBUFS; socket and group stay live.
                unsafe { net::prep_recv_multishot(&mut sqe, fd, bgid, flags) };
                rearmed_sqes.push(sqe);
                Ok(())
            })
            .map_err(|e| err_ctx("rearm_depleted_recvs", e))?;
        if staged != 1 || rearmed_sqes.len() != 1 {
            return Err(format!("expected 1 rearmed receive, got staged={staged}"));
        }
        for sqe in rearmed_sqes {
            ring.submit_sqe(sqe)?;
        }

        // The 3rd datagram remained queued in the socket and must arrive immediately on rearm.
        let Some((uid, res, flags)) = ring.wait_cqe(Duration::from_secs(2))? else {
            return Err("timed out receiving queued datagram after -ENOBUFS rearm".to_owned());
        };
        if uid != recv_id.raw() || res != n as i32 {
            return Err(format!(
                "unexpected post-rearm CQE uid={uid} res={res} expected={n}"
            ));
        }
        // SAFETY: Unconsumed CQE for rearmed multishot receive on live `group`.
        let lease = unsafe { group.lease_from_cqe(flags, res) }
            .map_err(|e| err_ctx("post-rearm lease_from_cqe", e))?;
        let frame = decode_frame(lease.as_slice()).map_err(|e| err_ctx("post-rearm decode", e))?;
        oracle
            .accept(frame.seq)
            .map_err(|e| err_ctx("post-rearm oracle", e))?;
        lease.release();
        metrics.recovery_cycles += 1;
    }

    ring.cancel_and_drain(recv_id.raw(), recv_id.raw() + 1)?;
    // SAFETY: The sole receive targeting `group` delivered its final CQE and all leases dropped.
    unsafe {
        group
            .unregister()
            .map_err(|e| err_ctx("group.unregister", e))?;
        ManuallyDrop::drop(&mut group);
    }
    drop(ring);

    metrics.frames_verified = oracle.accepted();
    if metrics.frames_verified != (cycles * 3) as u64 {
        return Err(format!(
            "frame count mismatch: verified={} expected={}",
            metrics.frames_verified,
            cycles * 3
        ));
    }

    // Part 2: 2-slot incremental BufferRing 0-byte BUF_MORE recovery boundary.
    let mut inc_ring = IoUring::new(4).map_err(|e| err_ctx("inc IoUring::new", e))?;
    let inc_gid = BufferGroupId(22);
    // SAFETY: Isolated group; no kernel SQE references `inc_gid` and `inc_ring` outlives `inc`.
    let inc = unsafe { BufferRing::new_incremental(&mut inc_ring, 2, FRAME_HEADER + 32, inc_gid) }
        .map_err(|e| err_ctx("BufferRing::new_incremental", e))?;

    for cycle in 0..cycles {
        let bid = (cycle & 1) as u32;
        let selected = backend::IORING_CQE_F_BUFFER | (bid << 16);
        let before_ret = inc.returned_count();
        // SAFETY: Idle isolated group; synthetic ordered incremental segments expose valid
        // zero-initialized disjoint slices (including 0-byte BUF_MORE).
        let zero_seg = unsafe { inc.lease_from_cqe(selected | IORING_CQE_F_BUF_MORE, 0) }
            .map_err(|e| err_ctx("0B BUF_MORE lease", e))?;
        if !zero_seg.is_empty() {
            return Err("0B BUF_MORE segment was non-empty".to_owned());
        }
        // SAFETY: Idle isolated group; second incremental segment covers disjoint bytes 0..16.
        let body_seg = unsafe { inc.lease_from_cqe(selected | IORING_CQE_F_BUF_MORE, 16) }
            .map_err(|e| err_ctx("16B BUF_MORE lease", e))?;
        zero_seg.release();
        if inc.returned_count() != before_ret {
            return Err("incremental buffer recycled prematurely before final CQE".to_owned());
        }
        // Final 0-byte completion without BUF_MORE closes the kernel suffix, waiting on body_seg.
        // SAFETY: Idle isolated group; zero-byte terminal CQE ends incremental ownership.
        let end_seg = unsafe { inc.lease_from_cqe(selected, 0) }
            .map_err(|e| err_ctx("final 0B incremental lease", e))?;
        end_seg.release();
        if inc.returned_count() != before_ret {
            return Err(
                "incremental buffer recycled while prior segment lease was held".to_owned(),
            );
        }
        body_seg.release();
        if inc.returned_count() != before_ret.wrapping_add(1) {
            return Err(
                "incremental buffer failed to recycle after final lease release".to_owned(),
            );
        }
        metrics.zero_byte_buf_more_cycles += 1;
    }

    drop(inc);
    drop(inc_ring);
    Ok(metrics)
}

/// Negative control: suppresses `-ENOBUFS` rearming and verifies receive stall detection.
///
/// # Errors
/// Returns an error on setup failure or if `-ENOBUFS` could not be triggered.
///
/// # Panics
/// Does not panic.
pub fn run_neg_drop_rearm(stall_ms: u64) -> StressResult<NegEnobufsOutcome> {
    let mut ring = TinyKernelRing::new(8)?;
    let receiver = UdpSocket::bind("127.0.0.1:0").map_err(|e| err_ctx("neg udp recv", e))?;
    let sender = UdpSocket::bind("127.0.0.1:0").map_err(|e| err_ctx("neg udp send", e))?;
    let addr = receiver
        .local_addr()
        .map_err(|e| err_ctx("local_addr", e))?;
    sender
        .connect(addr)
        .map_err(|e| err_ctx("neg udp connect", e))?;

    let group_id = BufferGroupId(29);
    let recv_id = OperationId::from_raw(0x0100_0000_0000_0029);
    // SAFETY: `ring` outlives `group`; multishot receive terminates with -ENOBUFS before
    // unregister.
    let mut group = ManuallyDrop::new(
        unsafe { BufferRing::new(ring.ptr(), 2, 64, group_id) }
            .map_err(|e| err_ctx("neg BufferRing::new", e))?,
    );
    ring.submit_sqe(prep_recv_multi_sqe(receiver.as_raw_fd(), group_id, recv_id))?;

    let mut held = Vec::with_capacity(2);
    for idx in 0..2u8 {
        sender
            .send(&[idx; 8])
            .map_err(|e| err_ctx("neg udp send", e))?;
        let Some((uid, res, flags)) = ring.wait_cqe(Duration::from_secs(2))? else {
            return Err("neg control timed out filling 2-slot buffer ring".to_owned());
        };
        if uid != recv_id.raw() || res != 8 {
            return Err(format!("unexpected neg fill CQE uid={uid} res={res}"));
        }
        // SAFETY: Unconsumed CQE for our sole multishot receive on `group`.
        let lease = unsafe { group.lease_from_cqe(flags, res) }
            .map_err(|e| err_ctx("neg lease_from_cqe", e))?;
        held.push(lease);
    }

    // Trigger terminal -ENOBUFS.
    sender
        .send(b"deplete!")
        .map_err(|e| err_ctx("neg udp deplete", e))?;
    let Some((uid, res, flags)) = ring.wait_cqe(Duration::from_secs(2))? else {
        return Err("neg control timed out waiting for -ENOBUFS".to_owned());
    };
    let enobufs_observed =
        uid == recv_id.raw() && res == -libc::ENOBUFS && (flags & backend::IORING_CQE_F_MORE == 0);
    if !enobufs_observed {
        return Err(format!(
            "neg control expected terminal -ENOBUFS, got uid={uid} res={res} flags={flags:#x}"
        ));
    }

    // Replenish buffers but intentionally drop `rearm_depleted_recvs`.
    drop(held);
    sender
        .send(b"stranded")
        .map_err(|e| err_ctx("neg udp stranded", e))?;

    let wait_start = Instant::now();
    let stall_limit = Duration::from_millis(stall_ms.max(50));
    let mut stalled = true;
    while wait_start.elapsed() < stall_limit {
        let remain = stall_limit.saturating_sub(wait_start.elapsed());
        if ring
            .wait_cqe(remain.min(Duration::from_millis(100)))?
            .is_some()
        {
            stalled = false;
            break;
        }
    }
    let observed_ms = wait_start.elapsed().as_millis() as u64;

    // SAFETY: The multishot receive already terminated with -ENOBUFS and all leases dropped.
    unsafe {
        group
            .unregister()
            .map_err(|e| err_ctx("neg group.unregister", e))?;
        ManuallyDrop::drop(&mut group);
    }
    drop(ring);

    Ok(NegEnobufsOutcome {
        enobufs_observed,
        stall_detected: stalled,
        stall_ms_observed: observed_ms,
    })
}
