//! Tiny-ring 4-mode stress matrix, wide/narrow rewind rings, and wait-above-SQ-cap checks.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    num::NonZeroU32,
    path::Path,
    time::{Duration, Instant},
};

use liburing::{
    Completion, DirectAccess, DirectFile, OperationId, OperationPayload, Proactor, ProactorConfig,
    ProactorMode, SqPollConfig, SubmissionContext, SubsystemId, UringError,
    backend::{
        ring::{
            NativeRing,
            geometry::{Cqe16, CqeMixed, SqeMixed},
        },
        sys::{
            cqe::IORING_CQE_F_32,
            params::{
                IORING_ENTER_GETEVENTS, IORING_SETUP_NO_SQARRAY, IORING_SETUP_SQ_REWIND,
                IoUringParams,
            },
            sqe::{IORING_OP_NOP128, RawSqe, RawSqe128},
        },
    },
};
use serde_json::{Map, Value, json};

use crate::{StressResult, enobufs, err_ctx, pin_owner_and_sq_cpu, protocol};

const SUB_MAIN: SubsystemId = SubsystemId::new_unchecked(1);
const IORING_NOP_CQE32: u32 = 1 << 5;

fn op_id(seq: u64) -> OperationId {
    OperationId::pack(SUB_MAIN, OperationPayload::new_unchecked(seq))
}

fn run_mode_nops(mode: ProactorMode, entries: u32, operations: usize) -> StressResult<usize> {
    let staged_cap = (entries as usize * 8).max(64);
    let mut proactor = Proactor::new(ProactorConfig {
        mode,
        entries,
        cq_entries: Some(entries * 2),
        staged_capacity: staged_cap,
        operation_capacity: staged_cap,
        max_cqe_batch: (entries * 2) as usize,
        ..ProactorConfig::default()
    })
    .map_err(|e| {
        err_ctx(
            &format!("Proactor::new({}, entries={entries})", mode.name()),
            e,
        )
    })?;

    let mut next_sub = 0u64;
    let mut completed = 0usize;
    let batch_limit = (entries as usize * 4).min(staged_cap);
    let timeout_secs = (operations / 10_000).clamp(30, 600) as u64;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    while completed < operations {
        if Instant::now() >= deadline {
            return Err(format!(
                "mode {} (entries={entries}) timed out at {completed}/{operations}",
                mode.name()
            ));
        }
        while (next_sub as usize) < operations
            && (next_sub as usize - completed) < batch_limit
            && proactor.remaining_capacity() > 0
        {
            proactor
                .alloc_sqe(op_id(next_sub + 1))
                .map_err(|e| err_ctx("alloc_sqe", e))?;
            next_sub += 1;
        }
        if mode.allows_blocking_wait() {
            proactor
                .wait_completions(
                    1,
                    Some(Duration::from_millis(50)),
                    &mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                        if cqe.result != 0 {
                            return Err(UringError::InvalidConfig("non-zero NOP completion"));
                        }
                        completed += 1;
                        Ok(())
                    },
                )
                .map_err(|e| err_ctx("wait_completions", e))?;
        } else {
            proactor
                .tick(&mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                    if cqe.result != 0 {
                        return Err(UringError::InvalidConfig("non-zero NOP completion"));
                    }
                    completed += 1;
                    Ok(())
                })
                .map_err(|e| err_ctx("tick", e))?;
            if completed < next_sub as usize {
                core::hint::spin_loop();
            }
        }
    }

    if !proactor.is_idle() {
        return Err(format!("mode {} not idle after drain", mode.name()));
    }
    proactor
        .shutdown()
        .map_err(|e| err_ctx(&format!("shutdown {}", mode.name()), e))?;
    Ok(completed)
}

/// Verifies a single `wait_completions(min_complete > sq_cap)` publishes multiple SQ rounds
/// rather than blocking forever after publishing only one SQ batch.
fn run_wait_above_sq_cap(entries: u32) -> StressResult<usize> {
    let target = entries * 2;
    let mut proactor = Proactor::new(ProactorConfig {
        mode: ProactorMode::event_driven(),
        entries,
        cq_entries: Some(target * 2),
        staged_capacity: (target * 2) as usize,
        operation_capacity: (target * 2) as usize,
        max_cqe_batch: (target * 2) as usize,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("wait_above_sq_cap proactor", e))?;

    for seq in 1..=u64::from(target) {
        proactor
            .alloc_sqe(op_id(seq))
            .map_err(|e| err_ctx("wait_above_sq_cap alloc_sqe", e))?;
    }

    let mut reaped = 0usize;
    let harvested = proactor
        .wait_completions(
            target,
            Some(Duration::from_millis(500)),
            &mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                if cqe.result != 0 {
                    return Err(UringError::InvalidConfig("wait_above_sq_cap NOP failed"));
                }
                reaped += 1;
                Ok(())
            },
        )
        .map_err(|e| err_ctx("wait_above_sq_cap wait_completions", e))?;

    if harvested != target as usize || reaped != target as usize || !proactor.is_idle() {
        let _ignored = proactor.shutdown();
        return Err(format!(
            "wait_above_sq_cap(entries={entries}) expected {target} completions in one wait, got \
             harvested={harvested} reaped={reaped} idle={}",
            proactor.is_idle()
        ));
    }
    proactor
        .shutdown()
        .map_err(|e| err_ctx("wait_above_sq_cap shutdown", e))?;
    Ok(reaped)
}

fn probe_iopoll_direct(direct_dir: &Path, entries: u32) -> StressResult<(&'static str, usize)> {
    fs::create_dir_all(direct_dir).map_err(|e| err_ctx("create direct_dir", e))?;
    let path = direct_dir.join(format!("iopoll_probe_{}_{entries}.bin", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .read(true)
        .open(&path)
        .map_err(|e| err_ctx("create direct probe file", e))?;
    let zeros = vec![0x5Au8; 4096 * 4];
    file.write_all(&zeros)
        .and_then(|()| file.sync_all())
        .map_err(|e| err_ctx("init direct probe file", e))?;
    drop(file);

    let outcome = (|| -> StressResult<(&'static str, usize)> {
        let direct = match DirectFile::open(&path, DirectAccess::ReadWrite) {
            Ok(df) => df,
            Err(UringError::Syscall {
                errno: libc::EINVAL | libc::EOPNOTSUPP,
                ..
            })
            | Err(UringError::InvalidConfig(_)) => {
                return Ok(("unsupported_direct_open", 0));
            }
            Err(err) => return Err(err_ctx("DirectFile::open", err)),
        };

        let mut proactor = Proactor::new(ProactorConfig {
            mode: ProactorMode::IoPoll,
            entries,
            cq_entries: Some(entries * 2),
            ..ProactorConfig::default()
        })
        .map_err(|e| err_ctx("IoPoll proactor", e))?;
        proactor
            .configure_direct_buffers(2, 4096, direct.mem_align())
            .map_err(|e| err_ctx("configure_direct_buffers", e))?;

        // SAFETY: Pool belongs to this proactor; token moves into tracked ReadFixed.
        let buf = unsafe { proactor.fixed_buffers() }
            .and_then(|pool| pool.checkout())
            .map_err(|e| err_ctx("fixed checkout", e))?;
        direct
            .read_fixed(&mut proactor, SUB_MAIN, buf.into_in_flight(), 4096, 0)
            .map_err(|e| err_ctx("DirectFile::read_fixed", e))?;

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut read_res: Option<i32> = None;
        while read_res.is_none() {
            if Instant::now() >= deadline {
                let _ignored = proactor.shutdown();
                return Err("IoPoll direct read timed out".to_owned());
            }
            proactor
                .tick(&mut |cqe: Completion, _: &mut SubmissionContext<'_>| {
                    read_res = Some(cqe.result);
                    Ok(())
                })
                .map_err(|e| err_ctx("IoPoll tick", e))?;
            core::hint::spin_loop();
        }
        proactor
            .shutdown()
            .map_err(|e| err_ctx("IoPoll direct shutdown", e))?;

        match read_res {
            Some(4096) => Ok(("supported", 1)),
            Some(err) if err == -libc::EOPNOTSUPP => Ok(("unsupported_eopnotsupp", 0)),
            Some(err) if err == -libc::EINVAL => Ok(("unsupported_einval", 0)),
            Some(other) => Err(format!("unexpected IoPoll direct read CQE result {other}")),
            None => Err("missing IoPoll direct read CQE".to_owned()),
        }
    })();

    drop(fs::remove_file(&path));
    outcome
}

/// Exercises mixed wide/narrow rewind SQEs, tiny-ring setup rejection (`entries < 2`),
/// insufficient-space `reserve_wide` rejection, and monotonic `SqeMixed`/`CqeMixed` wraparound
/// padding with `IORING_OP_NOP128`.
fn run_rewind_mixed(entries: u32, rounds: usize) -> StressResult<usize> {
    // Reject mixed rewind ring with fewer than 2 physical units (wide entry cannot fit).
    if NativeRing::<SqeMixed, Cqe16>::with_params(
        1,
        IoUringParams {
            flags: IORING_SETUP_SQ_REWIND | IORING_SETUP_NO_SQARRAY,
            ..Default::default()
        },
    )
    .is_ok()
    {
        return Err("SqeMixed rewind ring with entries=1 must be rejected".to_owned());
    }
    // Reject monotonic mixed ring with entries <= 2 (pad + wide reservation cannot fit).
    if NativeRing::<SqeMixed, CqeMixed>::with_params(2, Default::default()).is_ok() {
        return Err("monotonic SqeMixed ring with entries=2 must be rejected".to_owned());
    }

    let mut ring = NativeRing::<SqeMixed, Cqe16>::with_params(
        entries,
        IoUringParams {
            flags: IORING_SETUP_SQ_REWIND | IORING_SETUP_NO_SQARRAY,
            ..Default::default()
        },
    )
    .map_err(|e| err_ctx("NativeRing SqeMixed Rewind setup", e))?;

    let mut completed = 0usize;
    let wide = |uid: u64, op_flags: u32| RawSqe128 {
        base: RawSqe {
            opcode: IORING_OP_NOP128,
            operation_flags: op_flags,
            user_data: uid,
            ..Default::default()
        },
        ..Default::default()
    };

    // Capacity boundary: fill entries-1 narrow NOPs (1 unit free) and verify `reserve_wide`
    // rejects with SqRingFull without underflow or partial reservation; repeat at 0 units free.
    {
        let mut sq = ring.rewind().map_err(|e| err_ctx("ring.rewind cap", e))?;
        for idx in 0..(entries - 1) {
            // SAFETY: Operand-free narrow NOP in exclusive rewind prefix.
            unsafe {
                sq.push(&RawSqe {
                    user_data: 5000 + u64::from(idx),
                    ..Default::default()
                })
                .map_err(|e| err_ctx("rewind cap push", e))?;
            }
        }
        // SAFETY: Operand-free wide NOP128 testing insufficient-space rejection (1 unit left).
        let one_left = unsafe { sq.reserve_wide(&wide(5999, 0)) };
        if !matches!(one_left, Err(UringError::SqRingFull)) || sq.pending() != entries - 1 {
            return Err(format!(
                "rewind reserve_wide with 1 unit free expected SqRingFull & pending={}, got \
                 {one_left:?} pending={}",
                entries - 1,
                sq.pending()
            ));
        }
        // SAFETY: Fill final unit so 0 units remain.
        unsafe {
            sq.push(&RawSqe {
                user_data: 5000 + u64::from(entries - 1),
                ..Default::default()
            })
            .map_err(|e| err_ctx("rewind cap final push", e))?;
        }
        // SAFETY: Operand-free wide NOP128 testing full-prefix rejection (0 units left).
        let zero_left = unsafe { sq.reserve_wide(&wide(5998, 0)) };
        if !matches!(zero_left, Err(UringError::SqRingFull)) || sq.pending() != entries {
            return Err(format!(
                "rewind reserve_wide with 0 units free expected SqRingFull & pending={entries}, \
                 got {zero_left:?} pending={}",
                sq.pending()
            ));
        }
        let accepted = sq.submit().map_err(|e| err_ctx("rewind cap submit", e))?;
        if accepted != entries || sq.pending() != 0 {
            return Err(format!(
                "rewind cap submit expected accepted={entries} pending=0, got accepted={accepted} \
                 pending={}",
                sq.pending()
            ));
        }
    }
    {
        let mut cq = ring.completion();
        cq.refresh_tail();
        for idx in 0..entries {
            let cqe = cq
                .pop()
                .ok_or_else(|| "missing rewind cap CQE".to_owned())?;
            if cqe.user_data != 5000 + u64::from(idx) || cqe.res != 0 {
                return Err(format!(
                    "rewind cap CQE mismatch: uid={} res={}",
                    cqe.user_data, cqe.res
                ));
            }
            completed += 1;
        }
        cq.commit_head();
    }

    // Short-submit suffix compaction with invalid narrow opcode + wide NOP128 + narrow NOP.
    for round in 0..rounds {
        let base_uid = (round as u64) * 8 + 1;
        {
            let mut sq = ring.rewind().map_err(|e| err_ctx("ring.rewind", e))?;
            // SAFETY: Invalid opcode and NOP/NOP128 carry no external memory or fd operands.
            unsafe {
                sq.push(&RawSqe {
                    opcode: 255,
                    user_data: base_uid,
                    ..Default::default()
                })
                .map_err(|e| err_ctx("rewind push invalid", e))?;
                sq.reserve_wide(&wide(base_uid + 1, 0))
                    .map_err(|e| err_ctx("rewind reserve_wide", e))?;
                sq.push(&RawSqe {
                    user_data: base_uid + 2,
                    ..Default::default()
                })
                .map_err(|e| err_ctx("rewind push narrow", e))?;
            }
            let first = sq.submit().map_err(|e| err_ctx("rewind submit 1", e))?;
            if first != 1 || sq.pending() != 3 {
                return Err(format!(
                    "expected short submit accepted=1 pending=3, got accepted={first} pending={}",
                    sq.pending()
                ));
            }
            let second = sq.submit().map_err(|e| err_ctx("rewind submit 2", e))?;
            if second != 3 || sq.pending() != 0 {
                return Err(format!(
                    "expected compacted suffix submit=3 pending=0, got accepted={second} \
                     pending={}",
                    sq.pending()
                ));
            }
        }
        if ring.shared_sq_cursors() != (0, 0) {
            return Err("rewind ring modified shared SQ cursors".to_owned());
        }
        let mut cq = ring.completion();
        cq.refresh_tail();
        let c1 = cq.pop().ok_or_else(|| "missing rewind cqe 1".to_owned())?;
        let c2 = cq.pop().ok_or_else(|| "missing rewind cqe 2".to_owned())?;
        let c3 = cq.pop().ok_or_else(|| "missing rewind cqe 3".to_owned())?;
        if (c1.user_data, c1.res) != (base_uid, -libc::EINVAL)
            || (c2.user_data, c2.res) != (base_uid + 1, 0)
            || (c3.user_data, c3.res) != (base_uid + 2, 0)
        {
            return Err(format!(
                "rewind mixed CQE mismatch: ({},{}) ({},{}) ({},{})",
                c1.user_data, c1.res, c2.user_data, c2.res, c3.user_data, c3.res
            ));
        }
        cq.commit_head();
        completed += 3;
    }

    // Monotonic SqeMixed + CqeMixed: trigger actual wraparound pad (IOSQE_CQE_SKIP_SUCCESS at
    // slot `entries - 1`) + wide NOP128 (CQE32) at slots 0..2 + insufficient-space check.
    let mut mixed = NativeRing::<SqeMixed, CqeMixed>::with_params(entries, Default::default())
        .map_err(|e| err_ctx("NativeRing SqeMixed/CqeMixed setup", e))?;
    for wrap_round in 0..2u64 {
        let base = 9000 + wrap_round * 16;
        let prefill = entries - 1;
        // Advance local_tail to slot `entries - 1` (last physical slot before wrap).
        {
            let mut sq = mixed.submission().map_err(|e| err_ctx("mixed sub 1", e))?;
            for idx in 0..prefill {
                // SAFETY: Operand-free narrow NOP.
                unsafe {
                    sq.push(&RawSqe {
                        user_data: base + u64::from(idx),
                        ..Default::default()
                    })
                    .map_err(|e| err_ctx("mixed prefill push", e))?;
                }
            }
            // Only 1 physical unit remains while wraparound wide needs pad(1) + wide(2) = 3.
            // SAFETY: Operand-free wide NOP128 testing insufficient-space rejection at wrap slot.
            let wrap_full = unsafe { sq.reserve_wide(&wide(base + 99, IORING_NOP_CQE32)) };
            if !matches!(wrap_full, Err(UringError::SqRingFull)) {
                return Err(format!(
                    "mixed reserve_wide at full wrap boundary expected SqRingFull, got \
                     {wrap_full:?}"
                ));
            }
            let (pub_n, _) = sq.publish_and_need_wakeup();
            mixed
                .enter(pub_n, prefill, IORING_ENTER_GETEVENTS)
                .map_err(|e| err_ctx("mixed enter prefill", e))?;
        }
        {
            let mut cq = mixed.completion();
            cq.refresh_tail();
            for idx in 0..prefill {
                let cqe = cq
                    .pop()
                    .ok_or_else(|| "missing mixed prefill CQE".to_owned())?;
                if cqe.base.user_data != base + u64::from(idx) || cqe.base.res != 0 {
                    return Err("mixed prefill CQE mismatch".to_owned());
                }
                completed += 1;
            }
            cq.commit_head();
        }

        // Now local_tail is at slot `entries - 1` and the ring is empty: reserve_wide MUST emit
        // a 1-unit wrap pad at slot `entries - 1` plus the 2-unit NOP128 at slots 0..2 (pub=3).
        let wide_uid = base + 10;
        {
            let mut sq = mixed.submission().map_err(|e| err_ctx("mixed sub 2", e))?;
            // SAFETY: Operand-free wide NOP128 with CQE32 flag at wrap boundary.
            unsafe {
                sq.reserve_wide(&wide(wide_uid, IORING_NOP_CQE32))
                    .map_err(|e| err_ctx("mixed wrap reserve_wide", e))?;
            }
            let (pub_n, _) = sq.publish_and_need_wakeup();
            if pub_n != 3 {
                return Err(format!(
                    "mixed wraparound wide NOP128 expected 3 published units (1 pad + 2 wide), \
                     got {pub_n}"
                ));
            }
            mixed
                .enter(pub_n, 1, IORING_ENTER_GETEVENTS)
                .map_err(|e| err_ctx("mixed enter wide", e))?;
        }
        {
            let mut cq = mixed.completion();
            cq.refresh_tail();
            let cqe = cq
                .pop()
                .ok_or_else(|| "missing mixed wide CQE32".to_owned())?;
            if cqe.base.user_data != wide_uid
                || cqe.base.res != 0
                || cqe.base.flags & IORING_CQE_F_32 == 0
            {
                return Err(format!(
                    "mixed wraparound NOP128 CQE32 mismatch: uid={} res={} flags={:#x}",
                    cqe.base.user_data, cqe.base.res, cqe.base.flags
                ));
            }
            cq.commit_head();
            completed += 1;
        }
        // Align cursor back to slot 0 for next wrap round (advance by entries - 2 narrow NOPs).
        let align_n = entries - 2;
        if align_n > 0 {
            let mut sq = mixed
                .submission()
                .map_err(|e| err_ctx("mixed sub align", e))?;
            for idx in 0..align_n {
                // SAFETY: Operand-free narrow NOP.
                unsafe {
                    sq.push(&RawSqe {
                        user_data: base + 12 + u64::from(idx),
                        ..Default::default()
                    })
                    .map_err(|e| err_ctx("mixed align push", e))?;
                }
            }
            let (pub_n, _) = sq.publish_and_need_wakeup();
            mixed
                .enter(pub_n, align_n, IORING_ENTER_GETEVENTS)
                .map_err(|e| err_ctx("mixed enter align", e))?;
            let mut cq = mixed.completion();
            cq.refresh_tail();
            for _ in 0..align_n {
                let cqe = cq
                    .pop()
                    .ok_or_else(|| "missing mixed align CQE".to_owned())?;
                if cqe.base.res != 0 {
                    return Err("mixed align NOP failed".to_owned());
                }
                completed += 1;
            }
            cq.commit_head();
        }
    }

    Ok(completed)
}

/// Runs the complete `stress_mode_matrix` suite across `ring_entries`.
///
/// # Errors
/// Returns a diagnostic error if any mode or regression check fails.
///
/// # Panics
/// Does not panic.
pub fn run_mode_matrix(
    ring_entries: &[u32],
    operations: usize,
    direct_dir: &Path,
) -> StressResult<Map<String, Value>> {
    let (_, sq_cpu) = pin_owner_and_sq_cpu()?;
    let sq_cpu_u32 = sq_cpu as u32;
    let per_cell_ops = (operations / (ring_entries.len().max(1) * 4)).max(128);

    let mut total_ops = 0usize;
    let mut wait_above_sq_cap_ops = 0usize;
    let mut rewind_ops = 0usize;
    let mut cancel_fd_checks = 0usize;
    let mut close_send_zc_checks = 0usize;
    let mut iopoll_direct_statuses = Map::new();
    let mut iopoll_direct_ops = 0usize;

    for &entries in ring_entries {
        let modes = [
            ProactorMode::event_driven(),
            ProactorMode::SqPoll(SqPollConfig::pinned(sq_cpu_u32).with_idle_ms(NonZeroU32::MIN)),
            ProactorMode::IoPoll,
            ProactorMode::SqPollIoPoll(
                SqPollConfig::pinned(sq_cpu_u32).with_idle_ms(NonZeroU32::MIN),
            ),
        ];
        for mode in modes {
            total_ops += run_mode_nops(mode, entries, per_cell_ops)?;
        }

        wait_above_sq_cap_ops += run_wait_above_sq_cap(entries)?;

        let (dir_status, dir_ops) = probe_iopoll_direct(direct_dir, entries)?;
        iopoll_direct_statuses.insert(entries.to_string(), json!(dir_status));
        iopoll_direct_ops += dir_ops;

        rewind_ops += run_rewind_mixed(entries, 16)?;

        for mode in [
            ProactorMode::event_driven(),
            ProactorMode::sq_poll(sq_cpu_u32),
        ] {
            cancel_fd_checks += protocol::run_cancel_fd_userdata(mode, entries)?;
            close_send_zc_checks += protocol::run_close_socket_and_send_zc(mode, entries)?;
        }
    }

    let enobufs_res = enobufs::run_enobufs_and_buf_more(4)?;

    let mut metrics = Map::new();
    metrics.insert("ring_entries".to_owned(), json!(ring_entries));
    metrics.insert("mode_matrix_ops".to_owned(), json!(total_ops));
    metrics.insert(
        "wait_above_sq_cap_ops".to_owned(),
        json!(wait_above_sq_cap_ops),
    );
    metrics.insert(
        "iopoll_direct_statuses".to_owned(),
        Value::Object(iopoll_direct_statuses),
    );
    metrics.insert("iopoll_direct_ops".to_owned(), json!(iopoll_direct_ops));
    metrics.insert("rewind_mixed_ops".to_owned(), json!(rewind_ops));
    metrics.insert(
        "cancel_fd_userdata_checks".to_owned(),
        json!(cancel_fd_checks),
    );
    metrics.insert(
        "close_send_zc_checks".to_owned(),
        json!(close_send_zc_checks),
    );
    metrics.insert(
        "enobufs_recovery_cycles".to_owned(),
        json!(enobufs_res.recovery_cycles),
    );
    metrics.insert(
        "enobufs_frames_verified".to_owned(),
        json!(enobufs_res.frames_verified),
    );
    metrics.insert(
        "zero_byte_buf_more_cycles".to_owned(),
        json!(enobufs_res.zero_byte_buf_more_cycles),
    );
    Ok(metrics)
}
