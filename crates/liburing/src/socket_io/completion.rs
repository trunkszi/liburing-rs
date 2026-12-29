//! Authenticate a CQE before transferring a receive lease or releasing send storage.

use super::*;

impl CompletionSocketIo {
    /// Handles an already-completed kernel receive/send and hands over leases.
    /// Drop receive leases before rearming. If operation delivery fails on a closing
    /// socket, retry the same completion to deliver its pending release and close events.
    /// # Errors
    /// Returns invalid CQE, lease, operation-state, or callback errors.
    /// # Panics
    /// Propagates a callback panic after accounting for the current completion.
    #[inline]
    pub fn on_completion<F>(
        &mut self,
        completion: Completion,
        context: &mut SubmissionContext<'_>,
        mut deliver: F,
    ) -> Result<()>
    where
        F: FnMut(SocketEvent<'_>) -> Result<()>,
    {
        self.check_owner(context.owner_id())?;
        let key = OperationKey::from_payload(completion.operation_id.payload())?;
        if completion.operation_id.subsystem_id() != self.config.subsystem {
            return Err(UringError::InvalidSubsystemId(
                completion.operation_id.subsystem_id().raw(),
            ));
        }
        let Some(metadata) = self
            .operations
            .get(key.slot())
            .and_then(Option::as_ref)
            .filter(|op| op.key == key)
        else {
            return self
                .retry_closed(completion, &mut deliver)
                .unwrap_or(Err(UringError::InvalidPayload(key.payload().0)));
        };
        if context.current_key != Some(key)
            || (matches!(metadata.kind, SocketOperationKind::Receive)
                && context.selected_buffer_group() != Some(self.config.receive_group))
        {
            return Err(socket_error(
                "completion does not belong to this socket operation",
            ));
        }
        context.claim_completion(completion)?;
        let (socket, kind) = (metadata.socket, metadata.kind);
        let terminal = context.operations.get(key).is_err();
        if terminal {
            if matches!(kind, SocketOperationKind::Send { .. }) {
                drop(context.take_completed_buffer());
            }
            let operation = self.operations[key.slot()]
                .take()
                .ok_or(UringError::InvalidPayload(key.payload().0))?;
            self.active_operations -= 1;
            self.unlink_op(operation)?;
            let record = Self::record_mut(&mut self.sockets, socket)?;
            record.active = record.active.saturating_sub(1);
            if matches!(kind, SocketOperationKind::Receive) {
                record.receive = None;
            }
            if record.phase == SocketSlotPhase::DrainingInFlight && record.active == 0 {
                record.phase = SocketSlotPhase::Closed;
                record.closed_completion = Some(completion);
                if matches!(kind, SocketOperationKind::Send { zero_copy: true }) {
                    record.pending_release = Some(completion.operation_id);
                }
            }
        }
        let closed = self.record(socket)?.phase == SocketSlotPhase::Closed;
        if completion.flags & backend::IORING_CQE_F_NOTIF != 0 {
            // Notification usage reports are not errno-bearing send results.
        } else if completion.result < 0 {
            if matches!(kind, SocketOperationKind::Receive)
                && completion.flags & backend::IORING_CQE_F_BUFFER != 0
            {
                let pool = context.buffer_ring(self.config.receive_group)?;
                // SAFETY: The one-shot context claim authenticates this actual
                // selecting CQE. Negative results must return selected inventory.
                match unsafe { pool.lease_from_cqe(completion.flags, completion.result) } {
                    Err(UringError::Syscall {
                        operation: "buffer ring",
                        errno,
                    }) if errno == completion.result.saturating_neg() => {}
                    Err(error) => return Err(error),
                    Ok(lease) => {
                        drop(lease);
                        return Err(socket_error("negative CQE unexpectedly yielded a payload"));
                    }
                }
            }
            match completion.result.saturating_neg() {
                libc::ECANCELED => deliver(SocketEvent::Cancelled {
                    socket,
                    operation: completion.operation_id,
                })?,
                libc::ENOBUFS if matches!(kind, SocketOperationKind::Receive) => {
                    deliver(SocketEvent::BufferUnavailable { socket })?
                }
                errno => deliver(SocketEvent::Error {
                    socket,
                    operation: completion.operation_id,
                    errno,
                })?,
            }
        } else {
            match kind {
                SocketOperationKind::Receive => {
                    if completion.flags & backend::IORING_CQE_F_BUFFER != 0 {
                        let pool = context.buffer_ring(self.config.receive_group)?;
                        // SAFETY: This is the selecting receive's actual CQE;
                        // the kernel has handed off its selected initialized bytes.
                        let lease =
                            unsafe { pool.lease_from_cqe(completion.flags, completion.result) }?;
                        if completion.result > 0 {
                            deliver(SocketEvent::Received {
                                socket,
                                operation: completion.operation_id,
                                data: lease,
                            })?;
                        } else {
                            drop(lease);
                        }
                    } else if completion.result > 0 {
                        return Err(socket_error("receive CQE has no selected buffer"));
                    }
                    if completion.result == 0 {
                        deliver(SocketEvent::ReadClosed { socket })?;
                    }
                }
                SocketOperationKind::Send { .. } => {
                    deliver(SocketEvent::Sent {
                        socket,
                        operation: completion.operation_id,
                        bytes: completion.result as usize,
                    })?;
                }
            }
        }
        if closed {
            return self.finish_close(socket, &mut deliver);
        }
        if terminal && matches!(kind, SocketOperationKind::Send { zero_copy: true }) {
            deliver(SocketEvent::SendReleased {
                socket,
                operation: completion.operation_id,
            })?;
        }
        Ok(())
    }
}
