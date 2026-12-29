//! Dispatcher follow-up sends and receives on the same caller-owned socket state.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use liburing::{
    Completion, Proactor, ProactorConfig, Result, SubmissionContext,
    socket_io::{CompletionSocketIo, ReceiveMode, SocketEvent, SocketIoConfig},
};

#[test]
fn dispatcher_sends_a_response_and_rearms_receive_after_returning_the_lease() -> Result<()> {
    let mut ring = Proactor::new(ProactorConfig {
        ..ProactorConfig::default()
    })?;
    let mut sockets = CompletionSocketIo::new(
        &mut ring,
        SocketIoConfig {
            sockets: 1,
            operations: 8,
            receive_buffers: 2,
            send_buffers: 1,
            buffer_len: 64,
            ..SocketIoConfig::default()
        },
    )?;
    let (receiver, mut peer) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let socket = sockets.insert(receiver.into())?;
    sockets.receive(&mut ring, socket, ReceiveMode::Once)?;
    peer.write_all(b"first")?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let (mut received, mut sent) = (0, false);
    while received < 2 || !sent {
        assert!(
            Instant::now() < deadline,
            "context follow-up socket work did not complete"
        );
        ring.tick(
            &mut |cqe: Completion, context: &mut SubmissionContext<'_>| {
                let mut rearm = false;
                sockets.on_completion(cqe, context, |event| {
                    match event {
                        SocketEvent::Received { data, .. } => {
                            if received == 0 {
                                assert_eq!(&*data, b"first");
                                rearm = true;
                            } else {
                                assert_eq!(&*data, b"second");
                            }
                            received += 1;
                        }
                        SocketEvent::Sent { bytes, .. } => {
                            assert_eq!(bytes, 5);
                            sent = true;
                        }
                        SocketEvent::BufferUnavailable { .. } => {
                            panic!("unexpected buffer depletion")
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
                // The selecting lease has returned before the next receive is armed.
                if rearm {
                    sockets.send_with_context(context, socket, b"reply", false)?;
                    sockets.receive_with_context(context, socket, ReceiveMode::Once)?;
                    peer.write_all(b"second")?;
                }
                Ok(())
            },
        )?;
    }
    let mut reply = [0; 5];
    peer.read_exact(&mut reply)?;
    assert_eq!(&reply, b"reply");
    assert_eq!(sockets.operation_count(), 0);
    sockets.close(&mut ring, socket)?;
    assert_eq!(sockets.socket_count(), 0);
    assert!(ring.is_idle());
    ring.shutdown()
}

#[test]
fn send_before_handoff_preserves_receive() -> Result<()> {
    let mut ring = Proactor::new(ProactorConfig {
        operation_capacity: 1,
        ..Default::default()
    })?;
    let mut io = CompletionSocketIo::new(
        &mut ring,
        SocketIoConfig {
            sockets: 1,
            operations: 2,
            receive_buffers: 2,
            send_buffers: 1,
            buffer_len: 64,
            ..Default::default()
        },
    )?;
    let (local, mut peer) = UnixStream::pair()?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let socket = io.insert(local.into())?;
    let request = io.receive(&mut ring, socket, ReceiveMode::Once)?;
    peer.write_all(b"request")?;
    let mut reply = None;
    let mut events = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while events.len() < 2 {
        assert!(Instant::now() < deadline);
        ring.wait_completions(
            1,
            Some(Duration::from_millis(20)),
            &mut |cqe: Completion, ctx: &mut SubmissionContext<'_>| {
                if cqe.operation_id == request {
                    reply = Some(io.send_with_context(ctx, socket, b"reply", false)?);
                    assert_eq!(io.operation_count(), 2);
                }
                io.on_completion(cqe, ctx, |event| {
                    match event {
                        SocketEvent::Received {
                            operation, data, ..
                        } => {
                            assert_eq!(operation, request);
                            assert_eq!(&*data, b"request");
                            events.push("receive");
                        }
                        SocketEvent::Sent {
                            operation, bytes, ..
                        } => {
                            assert_eq!(Some(operation), reply);
                            assert_ne!(operation, request);
                            assert_eq!(bytes, 5);
                            events.push("send");
                        }
                        _ => panic!("unexpected socket event"),
                    }
                    Ok(())
                })
            },
        )?;
    }
    assert_eq!(events, ["receive", "send"]);
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes)?;
    assert_eq!(&bytes, b"reply");
    assert_eq!(io.operation_count(), 0);
    io.close(&mut ring, socket)?;
    assert!(ring.is_idle());
    ring.shutdown()
}
