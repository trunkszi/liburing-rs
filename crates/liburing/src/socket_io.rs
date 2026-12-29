//! Completion-driven socket operations backed by proactor-owned DMA pools.

use std::{
    os::fd::{AsRawFd, OwnedFd},
    rc::Rc,
};

use uarch::prelude::{cold_path, cold_sink, hot_inline};

use crate::{
    BufferGroupId, Completion, OperationId, Proactor, Result, SubmissionContext, SubsystemId,
    UringError, backend,
    buffer_ring::BufferLease,
    operation_slab::{OperationKey, SLOT_MASK},
    ops::net,
};

/// Generation-checked socket identity, independent of descriptor recycling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketId {
    slot: u32,
    generation: u32,
}

impl SocketId {
    /// Encodes the slot and its current generation.
    /// # Errors
    /// Does not return errors.
    /// # Panics
    /// Does not panic.
    pub const fn raw(self) -> u64 {
        ((self.generation as u64) << 32) | self.slot as u64
    }
}

/// Preallocated socket, operation, and DMA budgets.
#[derive(Debug, Clone, Copy)]
pub struct SocketIoConfig {
    pub subsystem: SubsystemId,
    pub sockets: usize,
    pub operations: usize,
    pub receive_group: BufferGroupId,
    pub receive_buffers: u16,
    pub send_buffers: u16,
    pub buffer_len: usize,
}

impl Default for SocketIoConfig {
    fn default() -> Self {
        Self {
            subsystem: SubsystemId::new_unchecked(1),
            sockets: 256,
            operations: 1024,
            receive_group: BufferGroupId(1),
            receive_buffers: 64,
            send_buffers: 64,
            buffer_len: 8192,
        }
    }
}

/// Receive completion shape chosen at submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveMode {
    Once,
    Multishot,
}

/// A completion whose received payload is already in a kernel-selected lease.
pub enum SocketEvent<'a> {
    Received {
        socket: SocketId,
        operation: OperationId,
        data: BufferLease<'a>,
    },
    ReadClosed {
        socket: SocketId,
    },
    Sent {
        socket: SocketId,
        operation: OperationId,
        bytes: usize,
    },
    SendReleased {
        socket: SocketId,
        operation: OperationId,
    },
    BufferUnavailable {
        socket: SocketId,
    },
    Cancelled {
        socket: SocketId,
        operation: OperationId,
    },
    Error {
        socket: SocketId,
        operation: OperationId,
        errno: i32,
    },
    Closed {
        socket: SocketId,
    },
}

#[derive(Clone, Copy)]
enum SocketOperationKind {
    Receive,
    Send { zero_copy: bool },
}
struct SocketOperation {
    key: OperationKey,
    prev_op: Option<OperationKey>,
    next_op: Option<OperationKey>,
    socket: SocketId,
    kind: SocketOperationKind,
}

struct SocketOperations {
    slots: Box<[Option<SocketOperation>]>,
    // Dispatch cannot nest. Only the current terminal CQE can overlap a
    // follow-up submission reusing its slot before the socket handoff.
    retiring: Option<SocketOperation>,
}

impl SocketOperations {
    #[hot_inline]
    fn entry(&mut self, key: OperationKey) -> Option<&mut Option<SocketOperation>> {
        let slot = self.slots.get_mut(key.slot())?;
        if slot.as_ref().is_some_and(|op| op.key == key) {
            return Some(slot);
        }
        cold_path();
        self.retiring
            .as_ref()
            .is_some_and(|op| op.key == key)
            .then_some(&mut self.retiring)
    }

    #[hot_inline]
    fn get_mut(&mut self, key: OperationKey) -> Result<&mut SocketOperation> {
        self.entry(key)
            .and_then(Option::as_mut)
            .ok_or(UringError::InvalidPayload(key.payload().0))
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocketSlotPhase {
    Active = 0,
    DrainingInFlight = 1,
    Closed = 2,
}

struct SocketRecord {
    fd: Rc<OwnedFd>,
    active: usize,
    head_op: Option<OperationKey>,
    closed_completion: Option<Completion>,
    pending_release: Option<OperationId>,
    receive: Option<OperationId>,
    phase: SocketSlotPhase,
}
struct SocketSlot {
    generation: u32,
    record: Option<SocketRecord>,
}

/// Caller-owned completion I/O retaining descriptors and DMA through final CQEs.
/// Registration allocates; receive/send progress uses fixed slots and selected leases.
pub struct CompletionSocketIo {
    proactor_owner_id: u64,
    config: SocketIoConfig,
    sockets: Box<[SocketSlot]>,
    free: Vec<usize>,
    operations: SocketOperations,
    active_operations: usize,
}

impl CompletionSocketIo {
    /// Registers proactor-owned fixed send memory and a provided receive group.
    /// # Errors
    /// Returns mode, invalid budget, group conflict, allocation, or kernel errors.
    /// # Panics
    /// May panic on allocation failure.
    pub fn new(proactor: &mut Proactor, config: SocketIoConfig) -> Result<Self> {
        if !proactor.mode().supports_sockets_and_timers() {
            return Err(UringError::OpcodeNotAdmitted {
                opcode: crate::backend::opcode::Recv::CODE,
                mode: proactor.mode().name(),
            });
        }
        if config.subsystem == SubsystemId::INTERNAL
            || config.sockets == 0
            || config.sockets > u32::MAX as usize
        {
            return Err(socket_error("socket identity and capacity must be valid"));
        }
        if config.send_buffers == 0
            || !config.receive_buffers.is_power_of_two()
            || config.receive_buffers > 32768
            || config.buffer_len == 0
            || config.buffer_len > i32::MAX as usize
        {
            return Err(socket_error(
                "socket DMA budgets must fit kernel buffer limits",
            ));
        }
        if config.operations == 0 || config.operations > SLOT_MASK as usize {
            return Err(socket_error("invalid socket operation capacity"));
        }
        let operations = SocketOperations {
            slots: (0..proactor.operation_capacity()).map(|_| None).collect(),
            retiring: None,
        };
        proactor.configure_socket_buffers(
            config.send_buffers,
            config.receive_group,
            config.receive_buffers,
            config.buffer_len,
        )?;
        Ok(Self {
            proactor_owner_id: proactor.owner_id(),
            config,
            sockets: (0..config.sockets)
                .map(|_| SocketSlot {
                    generation: 1,
                    record: None,
                })
                .collect(),
            free: (0..config.sockets).rev().collect(),
            operations,
            active_operations: 0,
        })
    }
    /// Transfers a connected TCP or Unix descriptor to a generation-checked slot.
    /// # Errors
    /// Returns a capacity error when all sockets are occupied.
    /// # Panics
    /// May panic if allocating the shared descriptor owner fails.
    pub fn insert(&mut self, fd: OwnedFd) -> Result<SocketId> {
        let index = self.free.pop().ok_or(UringError::FixedFileSlotsExhausted)?;
        let slot = &mut self.sockets[index];
        slot.record = Some(SocketRecord {
            fd: Rc::new(fd),
            active: 0,
            head_op: None,
            closed_completion: None,
            pending_release: None,
            receive: None,
            phase: SocketSlotPhase::Active,
        });
        Ok(SocketId {
            slot: index as u32,
            generation: slot.generation,
        })
    }
    /// Submits buffer-select Recv or RecvMulti directly to the kernel.
    /// # Errors
    /// Returns stale socket, duplicate receive, capacity, or preparation errors.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn receive(
        &mut self,
        proactor: &mut Proactor,
        socket: SocketId,
        mode: ReceiveMode,
    ) -> Result<OperationId> {
        self.check_owner(proactor.owner_id())?;
        proactor.with_submission_context(|context| self.receive_with_context(context, socket, mode))
    }
    /// Stages a selecting receive from the current completion dispatcher.
    /// # Errors
    /// Returns stale socket, duplicate receive, capacity, or preparation errors.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn receive_with_context(
        &mut self,
        context: &mut SubmissionContext<'_>,
        socket: SocketId,
        mode: ReceiveMode,
    ) -> Result<OperationId> {
        self.check_owner(context.owner_id())?;
        let record = self.record(socket)?;
        if record.phase != SocketSlotPhase::Active || record.receive.is_some() {
            return Err(socket_error("socket is closing or already receiving"));
        }
        let fd = self.submission_fd(context, record)?;
        let group = self.config.receive_group;
        let length = self.config.buffer_len;
        let raw_fd = fd.as_raw_fd();
        let key = context.prepare_keyed_owned_sqe_with(self.config.subsystem, fd, None, |sqe| {
            // SAFETY: Proactor owns the registered group and retains the socket
            // until this receive's final CQE. Selected leases control reuse.
            unsafe {
                if mode == ReceiveMode::Multishot {
                    net::prep_recv_multishot(sqe, raw_fd, group, 0);
                } else {
                    net::prep_recv(sqe, raw_fd, std::ptr::null_mut(), length, 0);
                    (*sqe).buf_index = group.raw();
                    (*sqe).flags |= backend::IOSQE_BUFFER_SELECT as u8;
                }
            }
        })?;
        self.link_op(key, socket, SocketOperationKind::Receive)
    }
    /// Copies one bounded payload into fixed memory and submits Send or SendZc.
    /// # Errors
    /// Returns stale socket, buffer/operation capacity, or preparation errors.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn send(
        &mut self,
        proactor: &mut Proactor,
        socket: SocketId,
        bytes: &[u8],
        zero_copy: bool,
    ) -> Result<OperationId> {
        self.check_owner(proactor.owner_id())?;
        proactor.with_submission_context(|context| {
            self.send_with_context(context, socket, bytes, zero_copy)
        })
    }
    /// Copies and stages a fixed-buffer send from the current completion dispatcher.
    /// # Errors
    /// Returns stale socket, buffer/operation capacity, or preparation errors.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn send_with_context(
        &mut self,
        context: &mut SubmissionContext<'_>,
        socket: SocketId,
        bytes: &[u8],
        zero_copy: bool,
    ) -> Result<OperationId> {
        self.check_owner(context.owner_id())?;
        let record = self.record(socket)?;
        if record.phase != SocketSlotPhase::Active {
            return Err(socket_error("socket is closing"));
        }
        if bytes.len() > self.config.buffer_len {
            return Err(socket_error("send exceeds fixed buffer length"));
        }
        let fd = self.submission_fd(context, record)?;
        // SAFETY: The handle is consumed by Proactor's tracked DMA metadata before
        // this method returns, or released before any SQE is published on error.
        let mut buffer = unsafe { context.fixed_buffers() }?.checkout()?;
        buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
        let pointer = buffer.as_ptr();
        let index = buffer.id();
        let raw_fd = fd.as_raw_fd();
        let key = context.prepare_keyed_owned_sqe_with(
            self.config.subsystem,
            fd,
            Some(buffer.into_in_flight()),
            |sqe| {
                // SAFETY: Proactor retains the descriptor and exact registered DMA
                // token until final send completion and any required ZC notification.
                unsafe {
                    if zero_copy {
                        net::prep_send_zc_fixed(
                            sqe,
                            raw_fd,
                            pointer,
                            bytes.len(),
                            libc::MSG_NOSIGNAL,
                            0,
                            index,
                        );
                    } else {
                        net::prep_send_fixed(sqe, raw_fd, pointer, bytes.len(), libc::MSG_NOSIGNAL);
                    }
                }
            },
        )?;
        self.link_op(key, socket, SocketOperationKind::Send { zero_copy })
    }
    /// Requests cancellation and defers descriptor reuse through every final CQE.
    /// # Errors
    /// Returns stale identity, operation-budget, or submission errors. Retry is safe.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn close(&mut self, proactor: &mut Proactor, socket: SocketId) -> Result<()> {
        self.check_owner(proactor.owner_id())?;
        self.close_with(socket, |target| {
            let before = proactor.pending_cancel_count();
            Ok(proactor.cancel_key(target)? && before != proactor.pending_cancel_count())
        })
    }
    /// Cancels a socket directly from a statically dispatched sibling subsystem.
    /// # Errors
    /// Returns stale identity or bounded staging errors; retrying is safe.
    /// # Panics
    /// Does not intentionally panic.
    #[inline]
    pub fn close_with_context(
        &mut self,
        context: &mut SubmissionContext<'_>,
        socket: SocketId,
    ) -> Result<()> {
        self.check_owner(context.owner_id())?;
        self.close_with(socket, |target| {
            let before = *context.pending_cancels;
            Ok(context.cancel_key(target)? && before != *context.pending_cancels)
        })
    }

    #[inline]
    fn close_with(
        &mut self,
        socket: SocketId,
        mut cancel: impl FnMut(OperationKey) -> Result<bool>,
    ) -> Result<()> {
        let record = Self::record_mut(&mut self.sockets, socket)?;
        if record.closed_completion.is_some() {
            return Ok(());
        }
        if record.active == 0 {
            record.phase = SocketSlotPhase::Closed;
            return self.retire_socket(socket);
        }
        let mut cursor = record.head_op;
        while let Some(key) = cursor {
            cursor = self.operations.get_mut(key)?.next_op;
            // A partial batch must stay closed to new work. Already harvested
            // targets and outstanding notifications consume no cancel credit.
            if cancel(key)? {
                record.phase = SocketSlotPhase::DrainingInFlight;
            }
        }
        record.phase = SocketSlotPhase::DrainingInFlight;
        Ok(())
    }
    /// Counts retained socket descriptors.
    /// # Errors
    /// Does not return errors.
    /// # Panics
    /// Does not panic.
    #[inline]
    pub fn socket_count(&self) -> usize {
        self.sockets
            .iter()
            .filter(|slot| slot.record.is_some())
            .count()
    }
    /// Counts targets retained through their required notifications.
    /// # Errors
    /// Does not return errors.
    /// # Panics
    /// Does not panic.
    #[inline]
    pub fn operation_count(&self) -> usize {
        self.active_operations
    }
    #[inline]
    fn check_owner(&self, owner_id: u64) -> Result<()> {
        if owner_id != self.proactor_owner_id {
            return Err(socket_error(
                "socket resources belong to a different Proactor",
            ));
        }
        Ok(())
    }
    #[cold_sink]
    fn retry_closed<F>(&mut self, completion: Completion, deliver: &mut F) -> Option<Result<()>>
    where
        F: FnMut(SocketEvent<'_>) -> Result<()>,
    {
        // Only a previously authenticated terminal CQE can retry its pending close notification.
        let (index, slot) = self.sockets.iter().enumerate().find(|(_, slot)| {
            slot.record
                .as_ref()
                .is_some_and(|record| record.closed_completion == Some(completion))
        })?;
        let socket = SocketId {
            slot: index as u32,
            generation: slot.generation,
        };
        Some(self.finish_close(socket, deliver))
    }
    fn finish_close(
        &mut self,
        socket: SocketId,
        deliver: &mut impl FnMut(SocketEvent<'_>) -> Result<()>,
    ) -> Result<()> {
        let record = Self::record_mut(&mut self.sockets, socket)?;
        if let Some(operation) = record.pending_release {
            deliver(SocketEvent::SendReleased { socket, operation })?;
            record.pending_release = None;
        }
        deliver(SocketEvent::Closed { socket })?;
        self.retire_socket(socket)
    }
    #[hot_inline]
    fn submission_fd(
        &self,
        context: &SubmissionContext<'_>,
        record: &SocketRecord,
    ) -> Result<Rc<OwnedFd>> {
        if self.active_operations >= self.config.operations {
            return Err(UringError::SqRingFull);
        }
        if let Some(Some(op)) = self.operations.slots.get(context.operations.next_slot())
            && (self.operations.retiring.is_some() || context.current_key != Some(op.key))
        {
            return Err(UringError::SqRingFull);
        }
        Ok(Rc::clone(&record.fd))
    }
    #[hot_inline]
    fn link_op(
        &mut self,
        key: OperationKey,
        socket: SocketId,
        kind: SocketOperationKind,
    ) -> Result<OperationId> {
        let record = Self::record_mut(&mut self.sockets, socket)?;
        if let Some(head) = record.head_op {
            self.operations.get_mut(head)?.prev_op = Some(key);
        }
        let id = OperationId::pack(self.config.subsystem, key.payload());
        if let Some(previous) = self.operations.slots[key.slot()].replace(SocketOperation {
            key,
            socket,
            kind,
            prev_op: None,
            next_op: record.head_op,
        }) {
            cold_path();
            self.operations.retiring = Some(previous);
        }
        self.active_operations += 1;
        if matches!(kind, SocketOperationKind::Receive) {
            record.receive = Some(id);
        }
        record.head_op = Some(key);
        record.active += 1;
        Ok(id)
    }
    #[hot_inline]
    fn unlink_op(&mut self, operation: SocketOperation) -> Result<()> {
        if let Some(prev) = operation.prev_op {
            self.operations.get_mut(prev)?.next_op = operation.next_op;
        } else {
            Self::record_mut(&mut self.sockets, operation.socket)?.head_op = operation.next_op;
        }
        if let Some(next) = operation.next_op {
            self.operations.get_mut(next)?.prev_op = operation.prev_op;
        }
        Ok(())
    }
    #[inline]
    fn record(&self, id: SocketId) -> Result<&SocketRecord> {
        self.sockets
            .get(id.slot as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.record.as_ref())
            .ok_or(UringError::InvalidPayload(id.raw()))
    }
    #[inline]
    fn record_mut(sockets: &mut [SocketSlot], id: SocketId) -> Result<&mut SocketRecord> {
        sockets
            .get_mut(id.slot as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.record.as_mut())
            .ok_or(UringError::InvalidPayload(id.raw()))
    }
    #[inline]
    fn retire_socket(&mut self, id: SocketId) -> Result<()> {
        if self.record(id)?.active != 0 {
            return Err(socket_error("socket still has DMA operations"));
        }
        let slot = &mut self.sockets[id.slot as usize];
        drop(slot.record.take());
        if let Some(next) = slot.generation.checked_add(1) {
            slot.generation = next;
            self.free.push(id.slot as usize);
        }
        Ok(())
    }
}
#[cold_sink]
fn socket_error(message: &'static str) -> UringError {
    UringError::InvalidConfig(message)
}

impl Drop for CompletionSocketIo {
    fn drop(&mut self) {
        for slot in &self.sockets {
            if let Some(record) = &slot.record {
                // SAFETY: The descriptor is owned here or retained by Proactor's
                // tracked metadata. Shutdown wakes pending I/O without fd reuse.
                unsafe { libc::shutdown(record.fd.as_raw_fd(), libc::SHUT_RDWR) };
            }
        }
    }
}

#[cfg(test)]
mod tests;

mod completion;
