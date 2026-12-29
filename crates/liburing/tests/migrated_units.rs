//! Public routing, resource ownership and completion contracts.
use liburing::{
    Completion, Proactor, ProactorConfig, Result, SubmissionContext, SubsystemId, UringError,
    operation_slab::OperationKey,
};

#[test]
fn checkout_blocks_shutdown_until_returned() -> Result<()> {
    let mut ring = Proactor::new(ProactorConfig::default())?;
    ring.configure_fixed_buffers(1, 64)?;
    // SAFETY: No DMA is submitted and the handle precedes successful shutdown.
    let handle = unsafe { ring.fixed_buffers()? }.checkout()?;
    assert!(matches!(
        ring.shutdown(),
        Err(UringError::Syscall {
            errno: libc::EBUSY,
            ..
        })
    ));
    drop(handle);
    ring.shutdown()
}

#[test]
fn optional_key_fits_one_word() {
    assert_eq!(size_of::<Option<OperationKey>>(), 8);
}

#[path = "migrated_units/id.rs"]
mod id;

#[path = "migrated_units/error.rs"]
mod error;

#[path = "migrated_units/config.rs"]
mod config;

#[test]
fn completion_lends_buffer_once() -> Result<()> {
    for staged in [false, true] {
        let mut ring = Proactor::new(ProactorConfig::default())?;
        ring.configure_fixed_buffers(1, 64)?;
        ring.configure_fixed_files(2)?;
        assert_eq!(ring.fixed_files()?.capacity(), 2);
        assert_eq!(ring.fixed_files_mut()?.capacity(), 2);
        // SAFETY: Only the tracked NOP owns this token until final dispatch.
        let mut handle = unsafe { ring.fixed_buffers()? }.checkout()?;
        handle.as_mut_slice()[0] = 73;
        ring.prepare_keyed_buffer_sqe_with(SubsystemId(4), handle.into_in_flight(), |_| {})?;
        let mut retained = None;
        let mut capture = |c: Completion, ctx: &mut SubmissionContext<'_>| {
            assert_eq!(c.result, if staged { -libc::ECANCELED } else { 0 });
            assert_eq!(ctx.fixed_files()?.capacity(), 2);
            retained = ctx.take_completed_buffer();
            assert!(ctx.take_completed_buffer().is_none());
            Ok(())
        };
        if staged {
            assert!(matches!(
                ring.shutdown_with(&mut capture),
                Err(UringError::Syscall {
                    errno: libc::EBUSY,
                    ..
                })
            ));
        } else {
            assert_eq!(
                ring.wait_completions(1, Some(std::time::Duration::from_secs(2)), &mut capture)?,
                1
            );
        }
        let mut handle = retained.ok_or(UringError::FixedBuffersExhausted)?;
        drop(ring);
        assert_eq!(handle.as_slice()[0], 73);
        assert_eq!(handle.as_mut_ptr(), handle.as_ptr().cast_mut());
    }
    Ok(())
}

#[test]
fn cancel_respects_address_mode() -> Result<()> {
    use liburing::{OperationId, OperationPayload, operation_slab::OperationState};
    for keyed in [true, false] {
        let mut ring = Proactor::new(ProactorConfig::default())?;
        let subsystem = SubsystemId(5);
        let id = if keyed {
            OperationId::pack(
                subsystem,
                ring.prepare_keyed_sqe_with(subsystem, |_| {})?.payload(),
            )
        } else {
            let id = OperationId::pack(subsystem, OperationPayload(77));
            ring.alloc_sqe(id)?;
            id
        };
        for flags in [2, 4, 32, 2 | 16] {
            let prepare = |sqe| {
                // SAFETY: This staged control SQE has no borrowed operands and is discarded.
                unsafe { liburing::ops::net::prep_cancel(sqe, id, flags) };
            };
            if keyed {
                ring.prepare_sqe_with(
                    OperationId::pack(subsystem, OperationPayload(flags as u64)),
                    prepare,
                )?;
            } else {
                ring.prepare_keyed_sqe_with(subsystem, prepare)?;
            }
            assert_eq!(
                ring.operation_state(id)?,
                if flags & 16 != 0 {
                    OperationState::Canceling
                } else {
                    OperationState::InFlight
                }
            );
        }
        ring.shutdown()?;
    }
    Ok(())
}

#[test]
fn wait_publishes_across_sq_batches() -> Result<()> {
    let mut ring = Proactor::new(ProactorConfig {
        entries: 4,
        staged_capacity: 12,
        operation_capacity: 32,
        ..ProactorConfig::default()
    })?;
    for _ in 0..10 {
        ring.prepare_keyed_sqe_with(SubsystemId(3), |_| {})?;
    }
    let mut seen = 0;
    ring.wait_completions(
        1,
        Some(std::time::Duration::from_secs(2)),
        &mut |_: Completion, ctx: &mut SubmissionContext<'_>| {
            assert_eq!(ctx.remaining_capacity(), 12);
            seen += 1;
            Ok(())
        },
    )?;
    assert!(seen > 0);
    ring.shutdown()
}

#[test]
fn harvested_send_retries_release_before_close() -> Result<()> {
    use liburing::socket_io::{CompletionSocketIo, SocketEvent, SocketIoConfig};
    let mut ring = Proactor::new(ProactorConfig::default())?;
    let mut io = CompletionSocketIo::new(
        &mut ring,
        SocketIoConfig {
            send_buffers: 1,
            receive_buffers: 1,
            sockets: 1,
            operations: 1,
            buffer_len: 64,
            ..SocketIoConfig::default()
        },
    )?;
    let (local, _peer) = std::os::unix::net::UnixStream::pair()?;
    let socket = io.insert(local.into())?;
    let id = io.send(&mut ring, socket, b"hello", true)?;
    assert!(ring.operation_key(id).is_err());
    ring.shutdown_with(&mut |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
        assert_eq!(cqe.operation_id, id);
        io.close_with_context(ctx, socket)?;
        let failure = UringError::InvalidConfig("delivery failed");
        let mut events = Vec::new();
        assert_eq!(
            io.on_completion(cqe, ctx, |event| {
                match event {
                    SocketEvent::Cancelled { .. } => events.push("cancel"),
                    SocketEvent::SendReleased { .. } => return Err(failure),
                    _ => panic!("premature close"),
                }
                Ok(())
            }),
            Err(failure)
        );
        assert_eq!(io.socket_count(), 1);
        io.on_completion(cqe, ctx, |event| {
            match event {
                SocketEvent::SendReleased { .. } => events.push("released"),
                SocketEvent::Closed { .. } => events.push("closed"),
                _ => panic!("replayed cancellation"),
            }
            Ok(())
        })?;
        assert_eq!(events, ["cancel", "released", "closed"]);
        Ok(())
    })?;
    assert_eq!(io.socket_count(), 0);
    Ok(())
}

#[test]
fn batched_reads_preserve_distinct_payloads() -> Result<()> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open("/dev/zero")?;
    let mut ring = Proactor::new(ProactorConfig::default())?;
    ring.configure_fixed_buffers(2, 64)?;
    for tag in [1, 2] {
        // SAFETY: Both checkouts become tracked reads completed before file drop.
        let mut handle = unsafe { ring.fixed_buffers()? }.checkout()?;
        handle.as_mut_slice().fill(tag);
        let addr = handle.as_mut_ptr();
        let index = handle.id();
        ring.prepare_keyed_buffer_sqe_with(SubsystemId(tag), handle.into_in_flight(), |sqe| {
            // SAFETY: This registered range and descriptor survive the final CQE.
            unsafe { liburing::ops::prep_read_fixed(sqe, file.as_raw_fd(), addr, 4, 0, index) };
        })?;
    }
    let mut reads = Vec::new();
    let mut capture = |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
        assert_eq!(cqe.result, 4);
        // SAFETY: A count query cannot detach any handles.
        assert_eq!(unsafe { ctx.fixed_buffers()? }.available(), 0);
        let handle = ctx
            .take_completed_buffer()
            .ok_or(UringError::FixedBuffersExhausted)?;
        assert_eq!(&handle.as_slice()[..4], &[0; 4]);
        assert_eq!(handle.as_slice()[4], cqe.operation_id.subsystem_id().raw());
        reads.push(handle);
        Ok(())
    };
    assert_eq!(
        ring.wait_completions(2, Some(std::time::Duration::from_secs(2)), &mut capture)?,
        2
    );
    assert_ne!(reads[0].id(), reads[1].id());
    drop(reads);
    ring.shutdown()
}
