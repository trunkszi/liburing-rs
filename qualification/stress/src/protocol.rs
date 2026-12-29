//! Cross-mode cancellation and close-drain zero-copy socket protocol regressions.

use std::{
    io::Write,
    net::{TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

use liburing::{
    Completion, OperationId, OperationPayload, Proactor, ProactorConfig, ProactorMode,
    SubmissionContext, SubsystemId, UringError,
    operation_slab::OperationState,
    ops::{net, poll_time},
    socket_io::{CompletionSocketIo, ReceiveMode, SocketEvent, SocketIoConfig},
};

use crate::{StressResult, err_ctx};

const SUB_PROTO: SubsystemId = SubsystemId::new_unchecked(1);
const IORING_ASYNC_CANCEL_USERDATA: u32 = 1 << 4;

fn op_id(seq: u64) -> OperationId {
    OperationId::pack(SUB_PROTO, OperationPayload::new_unchecked(seq))
}

fn run_cancel_direction(
    mode: ProactorMode,
    entries: u32,
    keyed_target: bool,
    keyed_canceler: bool,
) -> StressResult<usize> {
    // Declare socket descriptors and receive buffers BEFORE `proactor` so that Rust's reverse
    // drop order always destroys and drains `proactor` before any kernel-referenced buffer or fd
    // is released on every normal or early-error return path.
    let (reader, mut writer) =
        UnixStream::pair().map_err(|e| err_ctx("cancel_fd_userdata unix pair", e))?;
    let mut buf_a = Box::new([0u8; 32]);
    let mut buf_b = Box::new([0u8; 32]);
    let ptr_a = buf_a.as_mut_ptr();
    let ptr_b = buf_b.as_mut_ptr();
    let read_fd = reader.as_raw_fd();

    let mut proactor = Proactor::new(ProactorConfig {
        mode,
        entries,
        cq_entries: Some(entries * 2),
        staged_capacity: 32,
        operation_capacity: 32,
        ..ProactorConfig::default()
    })
    .map_err(|e| err_ctx("cancel_fd_userdata proactor", e))?;

    let id_a = if keyed_target {
        let key_a = proactor
            .prepare_keyed_sqe_with(SUB_PROTO, |sqe| {
                // SAFETY: `buf_a` and `reader` were declared before `proactor`, so `proactor`
                // shuts down and closes the ring before either is dropped on any path.
                unsafe { net::prep_recv(sqe, read_fd, ptr_a, 32, 0) };
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep keyed recv A", e))?;
        OperationId::pack(SUB_PROTO, key_a.payload())
    } else {
        let caller_a = op_id(101);
        proactor
            .prepare_sqe_with(caller_a, |sqe| {
                // SAFETY: `buf_a` and `reader` were declared before `proactor`, so `proactor`
                // shuts down and closes the ring before either is dropped on any path.
                unsafe { net::prep_recv(sqe, read_fd, ptr_a, 32, 0) };
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep unkeyed recv A", e))?;
        caller_a
    };

    let id_b = if keyed_target {
        let caller_b = op_id(102);
        proactor
            .prepare_sqe_with(caller_b, |sqe| {
                // SAFETY: `buf_b` and `reader` were declared before `proactor`, so `proactor`
                // shuts down and closes the ring before either is dropped on any path.
                unsafe { net::prep_recv(sqe, read_fd, ptr_b, 32, 0) };
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep unkeyed recv B", e))?;
        caller_b
    } else {
        let key_b = proactor
            .prepare_keyed_sqe_with(SUB_PROTO, |sqe| {
                // SAFETY: `buf_b` and `reader` were declared before `proactor`, so `proactor`
                // shuts down and closes the ring before either is dropped on any path.
                unsafe { net::prep_recv(sqe, read_fd, ptr_b, 32, 0) };
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep keyed recv B", e))?;
        OperationId::pack(SUB_PROTO, key_b.payload())
    };

    proactor
        .submit()
        .map_err(|e| err_ctx("cancel_fd_userdata submit", e))?;

    // Target ONLY `id_a` on `read_fd` via ASYNC_CANCEL_FD | ASYNC_CANCEL_USERDATA across
    // keyed <-> unkeyed identity modes.
    let cancel_id = if keyed_canceler {
        let cancel_key = proactor
            .prepare_keyed_sqe_with(SUB_PROTO, |sqe| {
                // SAFETY: `sqe` is initialized stack storage; Proactor translates `id_a`
                // regardless of whether target or canceler is keyed or unkeyed.
                unsafe {
                    poll_time::prep_cancel_fd(sqe, read_fd, IORING_ASYNC_CANCEL_USERDATA);
                    (*sqe).addr = id_a.raw();
                }
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep keyed cancel", e))?;
        OperationId::pack(SUB_PROTO, cancel_key.payload())
    } else {
        let caller_cancel = op_id(103);
        proactor
            .prepare_sqe_with(caller_cancel, |sqe| {
                // SAFETY: `sqe` is initialized stack storage; Proactor translates `id_a`
                // regardless of whether target or canceler is keyed or unkeyed.
                unsafe {
                    poll_time::prep_cancel_fd(sqe, read_fd, IORING_ASYNC_CANCEL_USERDATA);
                    (*sqe).addr = id_a.raw();
                }
            })
            .map_err(|e| err_ctx("cancel_fd_userdata prep unkeyed cancel", e))?;
        caller_cancel
    };

    if proactor
        .operation_state(id_a)
        .map_err(|e| err_ctx("cancel_fd_userdata state A", e))?
        != OperationState::Canceling
    {
        return Err(format!(
            "cancel_fd_userdata(keyed_target={keyed_target}, keyed_canceler={keyed_canceler}): op \
             A did not transition to Canceling"
        ));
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
                "cancel_fd_userdata ({}, keyed_target={keyed_target}, \
                 keyed_canceler={keyed_canceler}) timed out: a_cancelled={a_cancelled} \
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
                if cqe.result < 0 {
                    return Err(UringError::syscalls("cancel_fd_userdata ack", -cqe.result));
                }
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
    Ok(1)
}

/// Exercises cross-mode `ASYNC_CANCEL_FD | USERDATA` in both keyed->unkeyed and unkeyed->keyed
/// directions so identity resolution cannot rely on the canceler's own identity mode.
///
/// # Errors
/// Returns an error if either cancellation direction fails to resolve or corrupts the sibling.
///
/// # Panics
/// Does not panic.
pub fn run_cancel_fd_userdata(mode: ProactorMode, entries: u32) -> StressResult<usize> {
    let mut checks = 0usize;
    checks += run_cancel_direction(mode, entries, true, false)?;
    checks += run_cancel_direction(mode, entries, false, true)?;
    Ok(checks)
}

#[derive(Default)]
struct CloseZcState {
    received: Vec<u8>,
    send_released: usize,
    closed_retry_injected: bool,
    closed_retry_verified: bool,
    closed_count: usize,
    cancelled_count: usize,
}

fn drive_close_zc(
    mode: ProactorMode,
    proactor: &mut Proactor,
    io: &mut CompletionSocketIo,
    state: &mut CloseZcState,
    server_raw_fd: i32,
    inject_closed_retry: bool,
    done: impl Fn(&CloseZcState, &CompletionSocketIo) -> bool,
) -> StressResult<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(state, io) {
        if Instant::now() >= deadline {
            return Err(format!("close_socket_zc ({}) drive timed out", mode.name()));
        }
        let mut dispatch = |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
            let sockets_before = io.socket_count();
            let first_attempt = io.on_completion(cqe, ctx, |event| {
                match event {
                    SocketEvent::Received { data, .. } => {
                        state.received.extend_from_slice(&data);
                    }
                    SocketEvent::SendReleased { .. } => state.send_released += 1,
                    SocketEvent::Closed { .. } => {
                        if inject_closed_retry && !state.closed_retry_injected {
                            state.closed_retry_injected = true;
                            return Err(UringError::SqRingFull);
                        }
                        state.closed_count += 1;
                    }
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
            });
            match first_attempt {
                Ok(()) => Ok(()),
                Err(UringError::SqRingFull)
                    if inject_closed_retry
                        && state.closed_retry_injected
                        && !state.closed_retry_verified =>
                {
                    // After a failed `Closed` delivery, the socket MUST remain retained and its
                    // descriptor MUST remain open until retry succeeds.
                    if io.socket_count() != sockets_before {
                        return Err(UringError::InvalidConfig(
                            "socket retired before Closed delivery succeeded",
                        ));
                    }
                    // SAFETY: Read-only validity probe on retained socket descriptor.
                    if unsafe { libc::fcntl(server_raw_fd, libc::F_GETFD) } == -1 {
                        return Err(UringError::InvalidConfig(
                            "descriptor closed before Closed delivery retry succeeded",
                        ));
                    }
                    // Retry the identical terminal completion to finish close delivery.
                    io.on_completion(cqe, ctx, |event| match event {
                        SocketEvent::Closed { .. } => {
                            state.closed_count += 1;
                            state.closed_retry_verified = true;
                            Ok(())
                        }
                        _ => Err(UringError::InvalidConfig(
                            "unexpected event during Closed delivery retry",
                        )),
                    })?;
                    if !state.closed_retry_verified {
                        return Err(UringError::InvalidConfig(
                            "Closed delivery retry did not emit SocketEvent::Closed",
                        ));
                    }
                    Ok(())
                }
                Err(err) => Err(err),
            }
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

/// Verifies `CloseSocket` drains in-flight I/O before closing fd, delivers `SendReleased`,
/// retains the socket across a failed `Closed` delivery, and retires it only after retry succeeds.
///
/// # Errors
/// Returns an error if drain ordering, `SendReleased`, or `Closed` delivery retry fails.
///
/// # Panics
/// Does not panic.
pub fn run_close_socket_and_send_zc(mode: ProactorMode, entries: u32) -> StressResult<usize> {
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
            subsystem: SUB_PROTO,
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
    drive_close_zc(
        mode,
        &mut proactor,
        &mut io,
        &mut state,
        server_raw_fd,
        false,
        |s, _| s.received == b"zero-copy-drain-check" && s.send_released == 1,
    )?;

    // Close `sock_rx` while its multishot receive is armed: fd MUST stay open until drained.
    io.close(&mut proactor, sock_rx)
        .map_err(|e| err_ctx("close_socket_zc close rx", e))?;
    // SAFETY: `F_GETFD` is a read-only fd validity probe; `sock_rx` retains ownership until final
    // CQE and successful `Closed` delivery.
    if unsafe { libc::fcntl(server_raw_fd, libc::F_GETFD) } == -1 {
        return Err(
            "close_socket_zc: descriptor closed before in-flight multishot receive drained"
                .to_owned(),
        );
    }

    drive_close_zc(
        mode,
        &mut proactor,
        &mut io,
        &mut state,
        server_raw_fd,
        true,
        |s, io| s.closed_count == 1 && s.closed_retry_verified && io.operation_count() == 0,
    )?;
    // SAFETY: `F_GETFD` checks that the descriptor actually closed after `Closed` retry succeeded.
    if unsafe { libc::fcntl(server_raw_fd, libc::F_GETFD) } != -1 {
        return Err(
            "close_socket_zc: descriptor leaked open after Closed delivery retry".to_owned(),
        );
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
