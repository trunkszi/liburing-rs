//! Staging and cancellation for generation keys and caller-owned identifiers.

use super::*;

impl Proactor {
    /// Allocates a generation identity without hashing a caller payload.
    /// Completions carry `OperationId::pack(subsystem, key.payload())`.
    /// Use `cancel_key` for direct generation cancellation.
    /// # Errors
    /// Returns closed-ring, reserved-subsystem, invalid-SQE, or capacity errors.
    /// # Panics
    /// Propagates preparation panics before publication.
    pub fn prepare_keyed_sqe_with<F>(
        &mut self,
        subsystem: SubsystemId,
        prepare: F,
    ) -> Result<OperationKey>
    where
        F: FnOnce(*mut RawSqe),
    {
        self.ensure_open()?;
        self.context()?.prepare_keyed_sqe_with(subsystem, prepare)
    }

    /// Retains a fixed DMA token under a hash-free generation until final CQE.
    /// # Errors
    /// Returns closed-ring, reserved-subsystem, invalid-SQE, or capacity errors.
    /// # Panics
    /// Propagates preparation panics, returning unsubmitted tokens safely.
    pub fn prepare_keyed_buffer_sqe_with<F>(
        &mut self,
        subsystem: SubsystemId,
        buffer: InFlightWaitingBuffer,
        prepare: F,
    ) -> Result<OperationKey>
    where
        F: FnOnce(*mut RawSqe),
    {
        let mut pending = PendingBuffer(Some(buffer), None);
        self.ensure_open()?;
        let mut context = self.context()?;
        let buffer = pending
            .0
            .take()
            .ok_or(UringError::InvalidConfig("missing DMA token"))?;
        context.prepare_keyed_buffer_sqe_with(subsystem, buffer, prepare)
    }

    /// Retains a descriptor and optional DMA token under a hash-free generation.
    /// # Errors
    /// Returns closed-ring, reserved-subsystem, invalid-SQE, or capacity errors.
    /// # Panics
    /// Propagates preparation panics before publication.
    pub fn prepare_keyed_owned_sqe_with<F>(
        &mut self,
        subsystem: SubsystemId,
        socket: Rc<std::os::fd::OwnedFd>,
        buffer: Option<InFlightWaitingBuffer>,
        prepare: F,
    ) -> Result<OperationKey>
    where
        F: FnOnce(*mut RawSqe),
    {
        let mut pending = PendingBuffer(buffer, Some(socket));
        self.ensure_open()?;
        let mut context = self.context()?;
        let socket = pending
            .1
            .take()
            .ok_or(UringError::InvalidConfig("missing descriptor owner"))?;
        context.prepare_keyed_owned_sqe_with(subsystem, socket, pending.0.take(), prepare)
    }

    /// Returns the ring's current generation key for a caller operation identity.
    /// Save this key for cancellation that may race identity reuse.
    /// # Errors
    /// Returns InvalidPayload if the operation is not currently tracked.
    /// # Panics
    /// Does not panic.
    pub fn operation_key(&self, id: OperationId) -> Result<OperationKey> {
        self.identities
            .get(&id)
            .copied()
            .ok_or(UringError::InvalidPayload(id.raw()))
    }

    /// Cancels exactly one generation, rejecting stale keys without side effects.
    /// # Errors
    /// Returns mode, staging, submission, or closed-ring errors for a current target.
    /// # Panics
    /// Does not panic.
    pub fn cancel_key(&mut self, key: OperationKey) -> Result<bool> {
        if self
            .operations
            .as_ref()
            .is_none_or(|operations| operations.get(key).is_err())
        {
            return Ok(false);
        }
        if !self.mode.supports_cancellation() {
            return Err(UringError::CancellationUnavailable {
                mode: self.mode.name(),
            });
        }
        self.ensure_open()?;
        if self
            .operations
            .as_ref()
            .ok_or(UringError::InvalidConfig("operation table is closed"))?
            .state(key)?
            != OperationState::InFlight
        {
            return Ok(true);
        }
        if self.staged.len() == self.config.staged_capacity {
            self.submit()?;
        }
        self.context()?.cancel_key(key)
    }

    /// Cancels a tracked target without consuming its DMA-operation slot credit.
    /// Internal control acknowledgments never retire the target or reach business
    /// dispatch. This remains usable when every application operation is occupied.
    /// # Errors
    /// Returns mode, submission, staging-capacity, or closed-ring errors.
    /// # Panics
    /// Does not panic.
    pub fn cancel(&mut self, target: OperationId) -> Result<bool> {
        let Some(key) = self
            .operations
            .as_ref()
            .and_then(|ops| crate::operation::resolve(target, &self.identities, ops))
        else {
            return Ok(false);
        };
        self.cancel_key(key)
    }

    /// Retains a descriptor and DMA token until the operation's terminal CQE.
    /// # Errors
    /// Returns closed-ring, identity, flag, or fixed-capacity errors.
    /// # Panics
    /// Propagates preparation panics before publishing an operation.
    pub fn prepare_owned_sqe_with<F>(
        &mut self,
        id: OperationId,
        socket: std::rc::Rc<std::os::fd::OwnedFd>,
        buffer: Option<InFlightWaitingBuffer>,
        prepare: F,
    ) -> Result<()>
    where
        F: FnOnce(*mut RawSqe),
    {
        let mut pending = PendingBuffer(buffer, Some(socket));
        self.ensure_open()?;
        let mut context = self.context()?;
        let socket = pending
            .1
            .take()
            .ok_or(UringError::InvalidConfig("missing descriptor owner"))?;
        context.prepare_owned_sqe_with(id, socket, pending.0.take(), prepare)
    }
}
