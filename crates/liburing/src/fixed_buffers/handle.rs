use super::*;
/// Exclusive user-space access to a registered buffer that is not in flight.
///
/// Dropping this handle returns its slot to the pool. Submission must consume it
/// through [`Self::into_in_flight`] before the kernel can access its bytes.
pub struct FixedBufferHandle {
    pub(super) inner: Rc<Inner>,
    pub(super) id: BufferId,
    pub(super) generation: u64,
}

impl FixedBufferHandle {
    /// Return the fixed-buffer index to write into a fixed I/O SQE.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    #[inline]
    pub const fn id(&self) -> BufferId {
        self.id
    }

    /// Borrow initialized bytes while no kernel operation owns this slot.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    #[hot_inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: A non-cloneable handle exclusively owns a CheckedOut slot;
        // no kernel operation or mutable borrow can coexist with this borrow.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.inner.buffer_size) }
    }

    /// Mutably borrow bytes before submission or after final completion.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[hot_inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: The non-cloneable handle has exclusive CheckedOut ownership,
        // and its mutable borrow prevents any other user-space access.
        unsafe {
            std::slice::from_raw_parts_mut(
                self.inner
                    .base_ptr
                    .add(usize::from(self.id.0) * self.inner.stride),
                self.inner.buffer_size,
            )
        }
    }

    /// Return the stable address used when preparing a fixed write request.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    #[hot_inline]
    pub fn as_ptr(&self) -> *const u8 {
        // SAFETY: This handle's validated ID selects its disjoint initialized
        // range in the slab retained by its Rc owner.
        unsafe {
            self.inner
                .base_ptr
                .add(usize::from(self.id.0) * self.inner.stride)
        }
    }

    /// Return the stable address used when preparing a fixed read request.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.as_ptr().cast_mut()
    }

    /// Transfer byte access to an operation until its own final CQE arrives.
    ///
    /// Call this before publishing the SQE. Dropping the returned token does
    /// not recycle memory, even if the cancellation control request completed.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    #[hot_inline]
    pub fn into_in_flight(self) -> InFlightWaitingBuffer {
        self.inner.slots[usize::from(self.id.0)].set_state(State::InFlight);
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: The consumed handle will not drop; its one Rc owner is moved exactly once into
        // the token.
        let inner = unsafe { std::ptr::read(&this.inner) };
        InFlightWaitingBuffer {
            inner,
            id: this.id,
            generation: this.generation,
        }
    }
}

impl Drop for FixedBufferHandle {
    #[inline]
    fn drop(&mut self) {
        let slot = &self.inner.slots[usize::from(self.id.0)];
        if slot.generation(&self.inner.high[usize::from(self.id.0)]) == self.generation
            && slot.word.get().matches(pattern!(SlotWord { STATE == 2 }))
        {
            self.inner.release(self.id);
        }
    }
}

/// A submitted buffer whose memory remains inaccessible until final completion.
///
/// Dropping this token changes `InFlight` to `Quarantined`. The pool continues
/// retaining its backing memory until `reclaim_completed` is explicitly called.
pub struct InFlightWaitingBuffer {
    inner: Rc<Inner>,
    id: BufferId,
    generation: u64,
}

impl InFlightWaitingBuffer {
    /// Return the slot whose original operation must complete before reuse.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    #[inline]
    pub const fn id(&self) -> BufferId {
        self.id
    }

    /// Return the checkout generation to retain with the operation's completion ID.
    ///
    /// Use it with [`FixedBufferPool::reclaim_completed_generation`] if this
    /// waiting token must be dropped before the target's final completion.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the stable base address of the registered allocation.
    ///
    /// Forming the pointer does not borrow the bytes. Do not dereference it
    /// while the kernel owns the buffer.
    ///
    /// # Panics
    /// Does not panic.
    #[must_use]
    #[hot_inline]
    pub fn as_ptr(&self) -> *mut u8 {
        // SAFETY: The token retains the slab and its validated ID; computing
        // the address does not borrow any bytes accessed by the kernel.
        unsafe {
            self.inner
                .base_ptr
                .add(usize::from(self.id.0) * self.inner.stride)
        }
    }

    /// Returns the registered allocation length in bytes.
    ///
    /// # Panics
    /// Does not panic.
    #[must_use]
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.buffer_size
    }

    /// Reports whether the registered allocation is empty.
    ///
    /// Pool construction rejects a zero length, so a live token is never empty.
    ///
    /// # Panics
    /// Does not panic.
    #[must_use]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Mark cancellation or abandonment without authorizing memory reuse.
    ///
    /// Repeated calls on the same quarantined operation succeed.
    ///
    /// # Errors
    /// Returns an error if this token's checkout has already been reclaimed.
    ///
    /// # Panics
    /// This function does not panic.
    pub fn quarantine(&mut self) -> Result<()> {
        let slot = &self.inner.slots[usize::from(self.id.0)];
        if slot.generation(&self.inner.high[usize::from(self.id.0)]) != self.generation
            || !matches!(slot.state(), State::InFlight | State::Quarantined)
        {
            return Err(not_in_flight(self.id.0));
        }
        slot.set_state(State::Quarantined);
        Ok(())
    }

    /// Recover exclusive byte access after this operation has fully completed.
    ///
    /// Dropping the returned handle then returns its slot to the free stack.
    ///
    /// # Errors
    /// Returns an error if this token's checkout has already been reclaimed.
    ///
    /// # Panics
    /// This function does not panic.
    ///
    /// # Safety
    /// The caller must establish the same final-CQE and no-further-DMA contract
    /// as [`FixedBufferPool::reclaim_completed`]. An operation never submitted
    /// may also be completed here after removing every staged SQE reference.
    #[hot_inline]
    pub unsafe fn complete(self) -> Result<FixedBufferHandle> {
        let slot = &self.inner.slots[usize::from(self.id.0)];
        if slot.generation(&self.inner.high[usize::from(self.id.0)]) != self.generation
            || !matches!(slot.state(), State::InFlight | State::Quarantined)
        {
            return Err(not_in_flight(self.id.0));
        }
        slot.set_state(State::CheckedOut);
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: Validation succeeded before suppressing Drop; this moves the token's sole Rc
        // owner once.
        let inner = unsafe { std::ptr::read(&this.inner) };
        Ok(FixedBufferHandle {
            inner,
            id: this.id,
            generation: this.generation,
        })
    }
}

impl Drop for InFlightWaitingBuffer {
    #[inline]
    fn drop(&mut self) {
        let slot = &self.inner.slots[usize::from(self.id.0)];
        if slot.generation(&self.inner.high[usize::from(self.id.0)]) == self.generation
            && slot.state() == State::InFlight
        {
            slot.set_state(State::Quarantined);
        }
    }
}
