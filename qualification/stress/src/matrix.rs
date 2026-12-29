//! Tiny-ring 4-mode stress matrix and protocol edge-case regressions.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{TcpListener, TcpStream},
    num::NonZeroU32,
    os::{fd::AsRawFd, unix::net::UnixStream},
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
    operation_slab::OperationState,
    ops::{net, poll_time},
    socket_io::{CompletionSocketIo, ReceiveMode, SocketEvent, SocketIoConfig},
};
use serde_json::{Map, Value, json};

use crate::{StressResult, enobufs, err_ctx, pin_owner_and_sq_cpu};

const SUB_MAIN: SubsystemId = SubsystemId::new_unchecked(1);
const IORING_ASYNC_CANCEL_USERDATA: u32 = 1 << 4;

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
            // wait_completions with staged > sq_cap must publish staged work and make progress.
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
            Some(err) if err == -libc::EOPNOTSUPP || err == -libc::EINVAL => {
                Ok(("unsupported_eopnotsupp", 0))
            }
            Some(other) => Err(format!("unexpected IoPoll direct read CQE result {other}")),
            None => Err("missing IoPoll direct read CQE".to_owned()),
        }
    })();

    drop(fs::remove_file(&path));
    outcome
}

/// Exercises RewindSq mixed wide/narrow SQEs, tiny-ring short submit, and mixed wraparound padding.
fn run_rewind_mixed(entries: u32, rounds: usize) -> StressResult<(usize, bool)> {
    let mut ring = match NativeRing::<SqeMixed, Cqe16>::with_params(
        entries,
        IoUringParams {
            flags: IORING_SETUP_SQ_REWIND | IORING_SETUP_NO_SQARRAY,
            ..Default::default()
        },
    ) {
        Ok(r) => r,
        Err(UringError::RingInit(libc::EINVAL | libc::EOPNOTSUPP)) => {
            return Ok((0, false));
        }
        Err(err) => return Err(err_ctx("NativeRing SqeMixed Rewind setup", err)),
    };

    let mut completed = 0usize;
    let wide = |uid: u64| RawSqe128 {
        base: RawSqe {
            opcode: IORING_OP_NOP128,
            user_data: uid,
            ..Default::default()
        },
        ..Default::default()
    };

    for round in 0..rounds {
        let base_uid = (round as u64) * 8 + 1;
        {
            let mut sq = ring.rewind().map_err(|e| err_ctx("ring.rewind", e))?;
            // Invalid opcode at slot 0 forces a kernel short submit (accepted=1), compacting
            // the trailing 128-byte wide NOP and final narrow NOP to offset 0.
            // SAFETY: Invalid opcode and NOP/NOP128 carry no external memory or fd operands.
            unsafe {
                sq.push(&RawSqe {
                    opcode: 255,
                    user_data: base_uid,
                    ..Default::default()
                })
                .map_err(|e| err_ctx("rewind push invalid", e))?;
                sq.reserve_wide(&wide(base_uid + 1))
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

    // Also verify monotonic SqeMixed + CqeMixed wraparound boundary with NOP128 + CQE32.
    if let Ok(mut mixed) =
        NativeRing::<SqeMixed, CqeMixed>::with_params(entries, Default::default())
    {
        for step in 0..(entries as u64 * 2) {
            // SAFETY: Operand-free narrow NOP and wide NOP128.
            unsafe {
                let mut sq = mixed.submission().map_err(|e| err_ctx("mixed sub", e))?;
                sq.push(&RawSqe {
                    user_data: step * 2 + 1,
                    operation_flags: 1 << 5,
                    off: 0x1111,
                    addr: 0x2222,
                    ..Default::default()
                })
                .map_err(|e| err_ctx("mixed push", e))?;
                let (pub_n, _) = sq.publish_and_need_wakeup();
                mixed
                    .enter(pub_n, 1, IORING_ENTER_GETEVENTS)
                    .map_err(|e| err_ctx("mixed enter", e))?;
            }
            let mut cq = mixed.completion();
            cq.refresh_tail();
            let cqe = cq.pop().ok_or_else(|| "missing mixed CQE".to_owned())?;
            if cqe.base.user_data != step * 2 + 1 || cqe.base.flags & IORING_CQE_F_32 == 0 {
                return Err("mixed CQE32 mismatch".to_owned());
            }
            cq.commit_head();
            completed += 1;
        }
    }

    Ok((completed, true))
}

/// Cross-mode `ASYNC_CANCEL_FD | USERDATA` must cancel only the targeted operation on an fd.
fn run_cancel_fd_userdata(mode: ProactorMode, entries: u32) -> StressResult<usize> {
    let mut proactor = Proactor::new(ProactorConfig {
        mode,
        entries,
        cq_entries: Some(entries * 2),
        staged_capacity: 32,
        operation_capacity: 32,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("cancel_fd_userdata proactor", e))?;

    let (reader, mut writer) =
        UnixStream::pair().map_err(|e| err_ctx("cancel_fd_userdata unix pair", e))?;
    let mut buf_a = Box::new([0u8; 32]);
    let mut buf_b = Box::new([0u8; 32]);
    let id_a = op_id(101);
    let id_b = op_id(102);
    let cancel_id = op_id(103);

    let ptr_a = buf_a.as_mut_ptr();
    let ptr_b = buf_b.as_mut_ptr();
    let read_fd = reader.as_raw_fd();

    proactor
        .prepare_sqe_with(id_a, |sqe| {
            // SAFETY: `buf_a` and `reader` outlive final CQE; proactor drains before drop.
            unsafe { net::prep_recv(sqe, read_fd, ptr_a, 32, 0) };
        })
        .map_err(|e| err_ctx("cancel_fd_userdata prep recv A", e))?;
    proactor
        .prepare_sqe_with(id_b, |sqe| {
            // SAFETY: `buf_b` and `reader` outlive final CQE; proactor drains before drop.
            unsafe { net::prep_recv(sqe, read_fd, ptr_b, 32, 0) };
        })
        .map_err(|e| err_ctx("cancel_fd_userdata prep recv B", e))?;
    proactor
        .submit()
        .map_err(|e| err_ctx("cancel_fd_userdata submit", e))?;

    // Target ONLY `id_a` on `read_fd` via ASYNC_CANCEL_FD | ASYNC_CANCEL_USERDATA.
    proactor
        .prepare_sqe_with(cancel_id, |sqe| {
            // SAFETY: `sqe` is initialized stack storage; Proactor translates `id_a` to its key.
            unsafe {
                poll_time::prep_cancel_fd(sqe, read_fd, IORING_ASYNC_CANCEL_USERDATA);
                (*sqe).addr = id_a.raw();
            }
        })
        .map_err(|e| err_ctx("cancel_fd_userdata prep cancel", e))?;
    if proactor
        .operation_state(id_a)
        .map_err(|e| err_ctx("cancel_fd_userdata state A", e))?
        != OperationState::Canceling
    {
        return Err("cancel_fd_userdata: op A did not transition to Canceling".to_owned());
    }
    if proactor
        .operation_state(id_b)
        .map_err(|e| err_ctx("cancel_fd_userdata state B", e))?
        != OperationState::InFlight
    {
        return Err("cancel_fd_userdata: sibling op B must remain InFlight".to_owned());
    }
    proactor
        .submit()
        .map_err(|e| err_ctx("cancel_fd_userdata submit cancel", e))?;

    let mut a_cancelled = false;
    let mut cancel_acked = false;
    let mut b_bytes = 0usize;
    let mut sent = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !(a_cancelled && cancel_acked && b_bytes == 6) {
        if Instant::now() >= deadline {
            let _ignored = proactor.shutdown();
            return Err(format!(
                "cancel_fd_userdata ({}) timed out: a_cancelled={a_cancelled} \
                 cancel_acked={cancel_acked} b_bytes={b_bytes}",
                mode.name()
            ));
        }
        let mut handle = |cqe: Completion, _: &mut SubmissionContext<'_>| {
            if cqe.operation_id == id_a {
                if cqe.result != -libc::ECANCELED {
                    return Err(UringError::InvalidConfig("op A expected -ECANCELED"));
                }
                a_cancelled = true;
            } else if cqe.operation_id == cancel_id {
                cancel_acked = true;
            } else if cqe.operation_id == id_b {
                if cqe.result <= 0 {
                    return Err(UringError::InvalidConfig("sibling op B failed"));
                }
                b_bytes = cqe.result as usize;
            }
            Ok(())
        };
        if mode.allows_blocking_wait() {
            proactor
                .wait_completions(1, Some(Duration::from_millis(20)), &mut handle)
                .map_err(|e| err_ctx("cancel_fd_userdata wait", e))?;
        } else {
            proactor
                .tick(&mut handle)
                .map_err(|e| err_ctx("cancel_fd_userdata tick", e))?;
            core::hint::spin_loop();
        }
        if a_cancelled && cancel_acked && !sent {
            writer
                .write_all(b"alive!")
                .map_err(|e| err_ctx("cancel_fd_userdata write sibling", e))?;
            sent = true;
        }
    }
    if &buf_b[..6] != b"alive!" {
        return Err("cancel_fd_userdata sibling payload corrupted".to_owned());
    }
    proactor
        .shutdown()
        .map_err(|e| err_ctx("cancel_fd_userdata shutdown", e))?;
    drop(buf_a);
    drop(buf_b);
    drop(reader);
    drop(writer);
    Ok(1)
}

#[derive(Default)]
struct CloseZcState {
    received: Vec<u8>,
    send_released: usize,
    closed_count: usize,
    cancelled_count: usize,
}

fn drive_close_zc(
    mode: ProactorMode,
    proactor: &mut Proactor,
    io: &mut CompletionSocketIo,
    state: &mut CloseZcState,
    done: impl Fn(&CloseZcState, &CompletionSocketIo) -> bool,
) -> StressResult<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(state, io) {
        if Instant::now() >= deadline {
            return Err(format!("close_socket_zc ({}) drive timed out", mode.name()));
        }
        let mut dispatch = |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
            io.on_completion(cqe, ctx, |event| {
                match event {
                    SocketEvent::Received { data, .. } => {
                        state.received.extend_from_slice(&data);
                    }
                    SocketEvent::SendReleased { .. } => state.send_released += 1,
                    SocketEvent::Closed { .. } => state.closed_count += 1,
                    SocketEvent::Cancelled { .. } => state.cancelled_count += 1,
                    SocketEvent::Sent { .. } | SocketEvent::ReadClosed { .. } => {}
                    SocketEvent::BufferUnavailable { .. } => {
                        return Err(UringError::InvalidConfig("unexpected BufferUnavailable"));
                    }
                    SocketEvent::Error { errno, .. } => {
                        return Err(UringError::syscalls("close_socket_zc socket", errno));
                    }
                }
                Ok(())
            })
        };
        if mode.allows_blocking_wait() {
            proactor
                .wait_completions(1, Some(Duration::from_millis(20)), &mut dispatch)
                .map_err(|e| err_ctx("close_socket_zc wait", e))?;
        } else {
            proactor
                .tick(&mut dispatch)
                .map_err(|e| err_ctx("close_socket_zc tick", e))?;
            core::hint::spin_loop();
        }
    }
    Ok(())
}

/// `CloseSocket` must drain in-flight I/O before closing fd and deliver `SendReleased`.
fn run_close_socket_and_send_zc(mode: ProactorMode, entries: u32) -> StressResult<usize> {
    let mut proactor = Proactor::new(ProactorConfig {
        mode,
        entries,
        cq_entries: Some(entries * 2),
        staged_capacity: 32,
        operation_capacity: 32,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("close_socket_zc proactor", e))?;
    let mut io = CompletionSocketIo::new(
        &mut proactor,
        SocketIoConfig {
            subsystem: SUB_MAIN,
            sockets: 4,
            operations: 16,
            receive_buffers: 4,
            send_buffers: 4,
            buffer_len: 1024,
            ..SocketIoConfig::default()
        },
    )
    .map_err(|e| err_ctx("close_socket_zc CompletionSocketIo::new", e))?;

    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| err_ctx("close_socket_zc tcp bind", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| err_ctx("close_socket_zc addr", e))?;
    let client = TcpStream::connect(addr).map_err(|e| err_ctx("close_socket_zc connect", e))?;
    let (server, _) = listener
        .accept()
        .map_err(|e| err_ctx("close_socket_zc accept", e))?;
    let server_raw_fd = server.as_raw_fd();

    let sock_tx = io
        .insert(client.into())
        .map_err(|e| err_ctx("close_socket_zc insert tx", e))?;
    let sock_rx = io
        .insert(server.into())
        .map_err(|e| err_ctx("close_socket_zc insert rx", e))?;

    io.receive(&mut proactor, sock_rx, ReceiveMode::Multishot)
        .map_err(|e| err_ctx("close_socket_zc recv", e))?;
    io.send(&mut proactor, sock_tx, b"zero-copy-drain-check", true)
        .map_err(|e| err_ctx("close_socket_zc send_zc", e))?;

    let mut state = CloseZcState::default();
    drive_close_zc(mode, &mut proactor, &mut io, &mut state, |s, _| {
        s.received == b"zero-copy-drain-check" && s.send_released == 1
    })?;

    // Now close `sock_rx` while its multishot receive is still armed: fd MUST stay open until
    // drained.
    io.close(&mut proactor, sock_rx)
        .map_err(|e| err_ctx("close_socket_zc close rx", e))?;
    // SAFETY: `F_GETFD` is a read-only fd validity probe; `sock_rx` retains ownership until final
    // CQE.
    if unsafe { libc::fcntl(server_raw_fd, libc::F_GETFD) } == -1 {
        return Err(
            "close_socket_zc: descriptor closed before in-flight multishot receive drained"
                .to_owned(),
        );
    }

    drive_close_zc(mode, &mut proactor, &mut io, &mut state, |s, io| {
        s.closed_count == 1 && io.operation_count() == 0
    })?;
    // SAFETY: `F_GETFD` checks that the descriptor actually closed after `SocketEvent::Closed`.
    if unsafe { libc::fcntl(server_raw_fd, libc::F_GETFD) } != -1 {
        return Err("close_socket_zc: descriptor leaked open after SocketEvent::Closed".to_owned());
    }
    if state.cancelled_count == 0 {
        return Err("close_socket_zc: expected cancelled multishot receive event".to_owned());
    }
    io.close(&mut proactor, sock_tx)
        .map_err(|e| err_ctx("close_socket_zc close tx", e))?;
    proactor
        .shutdown()
        .map_err(|e| err_ctx("close_socket_zc shutdown", e))?;
    Ok(state.send_released)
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
    let mut rewind_ops = 0usize;
    let mut rewind_supported = false;
    let mut cancel_fd_checks = 0usize;
    let mut close_send_zc_checks = 0usize;
    let mut iopoll_direct_status = "not_run";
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

        let (dir_status, dir_ops) = probe_iopoll_direct(direct_dir, entries)?;
        iopoll_direct_status = dir_status;
        iopoll_direct_ops += dir_ops;

        let (rw_n, rw_ok) = run_rewind_mixed(entries, 16)?;
        rewind_ops += rw_n;
        rewind_supported |= rw_ok;

        for mode in [
            ProactorMode::event_driven(),
            ProactorMode::sq_poll(sq_cpu_u32),
        ] {
            cancel_fd_checks += run_cancel_fd_userdata(mode, entries)?;
            close_send_zc_checks += run_close_socket_and_send_zc(mode, entries)?;
        }
    }

    let enobufs_res = enobufs::run_enobufs_and_buf_more(4)?;

    let mut metrics = Map::new();
    metrics.insert("ring_entries".to_owned(), json!(ring_entries));
    metrics.insert("mode_matrix_ops".to_owned(), json!(total_ops));
    metrics.insert(
        "iopoll_direct_status".to_owned(),
        json!(iopoll_direct_status),
    );
    metrics.insert("iopoll_direct_ops".to_owned(), json!(iopoll_direct_ops));
    metrics.insert("rewind_mixed_supported".to_owned(), json!(rewind_supported));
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
