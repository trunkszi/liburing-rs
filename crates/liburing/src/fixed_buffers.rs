//! Registered, stable-address buffers with explicit completion ownership.
//!
//! Cancellation only quarantines a buffer. Its original operation's final CQE,
//! rather than the cancellation request's CQE, authorizes reuse.

use std::{
    cell::{Cell, UnsafeCell},
    os::fd::AsRawFd,
    ptr::NonNull,
    rc::Rc,
};

use uarch::prelude::*;

use crate::{
    backend::register::{self, RegisterTarget},
    error::{Result, UringError},
    id::BufferId,
};

mod aligned;
pub(crate) use aligned::DEFAULT_ALIGNMENT;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Free = 0,
    Retired = 1,
    CheckedOut = 2,
    InFlight = 4,
    Quarantined = 5,
}

bitword! {
    struct SlotWord(u64) {
        [0..=2] STATE: u8,
        [3..=63] GENERATION: u64,
    }
}
assert_layout!(SlotWord, size = 8, align = 8);

struct Slot {
    word: Cell<SlotWord>,
}

assert_layout!(Slot, size = 8, align = 8);
impl Slot {
    fn new() -> Self {
        Self {
            word: Cell::new(SlotWord::new(0).patch(patch!(SlotWord { STATE: 0 }))),
        }
    }
    #[hot_inline]
    fn generation(&self, high: &Cell<u8>) -> u64 {
        self.word.get().get(SlotWord::GENERATION) | (u64::from(high.get()) << 61)
    }
    #[hot_inline]
    fn set_generation(&self, high: &Cell<u8>, generation: u64) {
        self.word.set(
            self.word
                .get()
                .patch(SlotWord::GENERATION.patch(generation & ((1 << 61) - 1))),
        );
        let upper = (generation >> 61) as u8;
        if high.get() != upper {
            cold_path();
            high.set(upper);
        }
    }
    #[hot_inline]
    fn state(&self) -> State {
        match self.word.get().get(SlotWord::STATE) {
            0 => State::Free,
            1 => State::Retired,
            2 => State::CheckedOut,
            4 => State::InFlight,
            _ => State::Quarantined,
        }
    }
    #[hot_inline]
    fn set_state(&self, state: State) {
        self.word
            .set(self.word.get().patch(SlotWord::STATE.patch(state as u8)));
    }
}

struct Inner {
    ring: RegisterTarget,
    slots: Vec<Slot>,
    // The public generation spans 64 bits. Keep its overflow bits out of the hot word.
    high: Box<[Cell<u8>]>,
    storage: UnsafeCell<aligned::AlignedBytes>,
    base_ptr: *mut u8,
    stride: usize,
    buffer_size: usize,
    free: Box<[Cell<u16>]>,
    free_len: Cell<usize>,
    registered: Cell<bool>,
    #[cfg(test)]
    mock_registration: bool,
}

#[cold_sink]
fn error(errno: i32) -> UringError {
    std::io::Error::from_raw_os_error(errno).into()
}

impl Inner {
    #[hot_inline]
    fn release(&self, id: BufferId) {
        let len = self.free_len.get();
        self.free[len].set(id.0);
        self.free_len.set(len + 1);
        self.slots[usize::from(id.0)].set_state(State::Free);
    }

    fn unregister_kernel(&self) -> Result<()> {
        #[cfg(test)]
        if self.mock_registration {
            return Ok(());
        }
        // SAFETY: Construction requires the live ring to outlast every pool
        // lease. This registration belongs exclusively to this owner thread.
        unsafe { register::unregister_buffers(self.ring) }.map(|_| ())
    }
}

impl Drop for Inner {
    #[inline]
    fn drop(&mut self) {
        let outstanding = self
            .slots
            .iter()
            .any(|slot| matches!(slot.state(), State::InFlight | State::Quarantined));
        let unregister_failed = if self.registered.get() {
            self.unregister_kernel().is_err()
        } else {
            false
        };
        if outstanding || unregister_failed {
            // Unregistering does not prove that requests already holding kernel
            // references have stopped DMA. Retain their physical allocations;
            // returning them to the allocator could corrupt unrelated objects.
            std::mem::forget(std::mem::take(self.storage.get_mut()));
        }
    }
}

/// A single-threaded pool registered as one ring's fixed-buffer table.
///
/// Handles retain storage even after owner-driven unregistration. If final
/// completions are never reclaimed, teardown retains the allocations instead
/// of freeing memory that the kernel may still access.
pub struct FixedBufferPool {
    inner: Rc<Inner>,
}

impl FixedBufferPool {
    pub(crate) fn force_unregister_for_drop(&mut self) -> bool {
        let mut borrowed = false;
        for slot in &self.inner.slots {
            match slot.state() {
                State::InFlight | State::Quarantined => return false,
                State::CheckedOut => borrowed = true,
                _ => {}
            }
        }
        if borrowed && self.inner.registered.replace(false) {
            // Closing the ring also releases registration. Never retry on a reused FD.
            let _result = self.inner.unregister_kernel();
        }
        borrowed
    }

    /// Allocate and register `buffer_count` zeroed buffers of `buffer_len` bytes.
    ///
    /// Each buffer is aligned to 4096 bytes. Construction allocates memory;
    /// checkout and completion transitions do not.
    ///
    /// # Errors
    /// Returns an error for a null ring, zero dimensions, lengths above `u32::MAX`,
    /// allocation failure, or a failed kernel buffer registration.
    ///
    /// # Panics
    /// This function does not intentionally panic.
    ///
    /// # Safety
    /// `ring` must identify an initialized ring owned by this thread and stay
    /// open until unregistration or the last pool or handle drop. No other owner may register,
    /// update, or unregister its fixed buffers during that lifetime. Ring access
    /// must remain serialized on this thread, including while handles are dropped.
    pub unsafe fn new(
        ring: *mut crate::backend::IoUring,
        buffer_count: u16,
        buffer_len: usize,
    ) -> Result<Self> {
        // SAFETY: The caller upholds the ring lifetime required by `with_alignment`.
        unsafe { Self::with_alignment(ring, buffer_count, buffer_len, DEFAULT_ALIGNMENT) }
    }

    /// Allocate and register buffers aligned to a power-of-two `alignment`.
    ///
    /// Use the file's `statx` `stx_dio_mem_align` for `O_DIRECT`.
    ///
    /// # Errors
    /// Returns an error for a null ring, a non-power-of-two alignment, zero
    /// dimensions, lengths above `u32::MAX`, allocation failure, or a failed
    /// kernel buffer registration.
    ///
    /// # Panics
    /// This function does not intentionally panic.
    ///
    /// # Safety
    /// `ring` must identify an initialized ring owned by this thread and stay
    /// open until unregistration or the last pool or handle drop. No other owner may register,
    /// update, or unregister its fixed buffers during that lifetime. Ring access
    /// must remain serialized on this thread, including while handles are dropped.
    pub unsafe fn with_alignment(
        ring: *mut crate::backend::IoUring,
        buffer_count: u16,
        buffer_len: usize,
        alignment: usize,
    ) -> Result<Self> {
        let ring = NonNull::new(ring).ok_or_else(|| error(libc::EINVAL))?;
        // SAFETY: The caller guarantees the live ring descriptor and exclusive registration
        // lifetime.
        unsafe {
            Self::with_target(
                RegisterTarget::VfsFd(ring.as_ref().as_raw_fd()),
                buffer_count,
                buffer_len,
                alignment,
            )
        }
    }

    /// Allocates and registers aligned buffers on a native VFS or task-local ring target.
    /// # Errors
    /// Rejects zero dimensions or invalid alignment and propagates allocation/registration errors.
    /// # Panics
    /// Does not intentionally panic.
    /// # Safety
    /// The target must stay live on this thread through unregistration, including
    /// any delayed by handles. Own its buffer registration exclusively and retain
    /// all submitted allocations until final completion, including zero-copy notifications.
    pub unsafe fn with_target(
        ring: RegisterTarget,
        buffer_count: u16,
        buffer_len: usize,
        alignment: usize,
    ) -> Result<Self> {
        if !alignment.is_power_of_two()
            || buffer_count == 0
            || buffer_len == 0
            || buffer_len > u32::MAX as usize
        {
            return Err(error(libc::EINVAL));
        }
        let count = usize::from(buffer_count);
        let stride = buffer_len
            .checked_next_multiple_of(alignment)
            .ok_or_else(allocation_overflow)?;
        let total_bytes = stride.checked_mul(count).ok_or_else(allocation_overflow)?;
        let storage = aligned::AlignedBytes::allocate(total_bytes, alignment)?;
        let base_ptr = storage.as_ptr();
        let mut high = Vec::new();
        high.try_reserve_exact(count)
            .map_err(|_| error(libc::ENOMEM))?;
        high.resize(count, Cell::new(0_u8));
        let mut slots = Vec::new();
        let mut free = Vec::new();
        let mut iovecs = Vec::new();
        slots
            .try_reserve_exact(count)
            .map_err(|_| error(libc::ENOMEM))?;
        free.try_reserve_exact(count)
            .map_err(|_| error(libc::ENOMEM))?;
        iovecs
            .try_reserve_exact(count)
            .map_err(|_| error(libc::ENOMEM))?;
        for id in 0..buffer_count {
            // SAFETY: Checked stride and total size bound each aligned buffer
            // inside the single allocation retained by the pool.
            let pointer = unsafe { base_ptr.add(usize::from(id) * stride) };
            iovecs.push(libc::iovec {
                iov_base: pointer.cast(),
                iov_len: buffer_len,
            });
            slots.push(Slot::new());
            free.push(Cell::new(buffer_count - id - 1));
        }
        // SAFETY: The ring is initialized by the caller. All iovecs refer to
        // initialized, disjoint stable ranges retained in `storage`.
        // Registration copies the iovec descriptors before returning.
        unsafe { register::register_buffers(ring, &iovecs)? };

        Ok(Self {
            inner: Rc::new(Inner {
                ring,
                slots,
                high: high.into_boxed_slice(),
                storage: UnsafeCell::new(storage),
                base_ptr,
                stride,
                buffer_size: buffer_len,
                free: free.into_boxed_slice(),
                free_len: Cell::new(count),
                registered: Cell::new(true),
                #[cfg(test)]
                mock_registration: false,
            }),
        })
    }

    /// Lease one free buffer, removing it from the available stack in O(1).
    ///
    /// # Errors
    /// Returns an error if unregistered, exhausted, or a slot generation is spent.
    /// A spent slot is permanently retired; later calls can use remaining slots.
    ///
    /// # Panics
    /// This function does not panic.
    #[hot_inline]
    pub fn checkout(&self) -> Result<FixedBufferHandle> {
        if !self.inner.registered.get() {
            return Err(error(libc::ENXIO));
        }
        let len = self
            .inner
            .free_len
            .get()
            .checked_sub(1)
            .ok_or_else(exhausted)?;
        let id = self.inner.free[len].get();
        self.inner.free_len.set(len);
        let slot = &self.inner.slots[usize::from(id)];
        let Some(generation) = slot
            .generation(&self.inner.high[usize::from(id)])
            .checked_add(1)
        else {
            slot.set_state(State::Retired);
            return Err(error(libc::EOVERFLOW));
        };
        slot.set_generation(&self.inner.high[usize::from(id)], generation);
        slot.set_state(State::CheckedOut);
        Ok(FixedBufferHandle {
            inner: Rc::clone(&self.inner),
            id: BufferId(id),
            generation,
        })
    }

    /// Return the total number of registered slots.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.slots.len()
    }

    /// Return the number of buffers immediately available for checkout.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Panics
    /// This function does not panic.
    #[must_use]
    pub fn available(&self) -> usize {
        self.inner.free_len.get()
    }

    /// Release a submitted or quarantined buffer after its final completion.
    ///
    /// This ID-only operation cannot detect an earlier checkout's completion.
    /// Prefer [`Self::reclaim_completed_generation`] with a generation retained
    /// from [`InFlightWaitingBuffer::generation`] when completions can arrive late.
    ///
    /// # Errors
    /// Returns an error for an unknown, free, or checked-out buffer ID.
    ///
    /// # Panics
    /// This function does not panic.
    ///
    /// # Safety
    /// The caller must have received this buffer's original operation's final
    /// CQE without `IORING_CQE_F_MORE`, including `-ECANCELED`, and established
    /// that the kernel no longer accesses the memory. A cancel control CQE is
    /// insufficient. Zero-copy operations must also have delivered any required
    /// notification CQE. The ID must refer to that exact outstanding checkout,
    /// never an earlier operation that reused the same buffer ID.
    pub unsafe fn reclaim_completed(&self, id: BufferId) -> Result<()> {
        let slot = self
            .inner
            .slots
            .get(usize::from(id.0))
            .ok_or_else(|| error(libc::EINVAL))?;
        if !matches!(slot.state(), State::InFlight | State::Quarantined) {
            return Err(not_in_flight(id.0));
        }
        self.inner.release(id);
        Ok(())
    }

    /// Release the exact submitted checkout identified by its ID and generation.
    ///
    /// Retain [`InFlightWaitingBuffer::generation`] alongside the operation's
    /// completion identity before abandoning its waiting token. A stale
    /// completion cannot release a buffer checked out for another operation.
    ///
    /// # Errors
    /// Returns an error for an unknown ID, a stale generation, or a slot that is
    /// not submitted or quarantined. Rejection leaves the current owner intact.
    ///
    /// # Panics
    /// This function does not panic.
    ///
    /// # Safety
    /// The matching operation must satisfy the final-CQE and no-further-DMA
    /// contract of [`Self::reclaim_completed`]. A generation check does not prove
    /// that a completion is final or that zero-copy notifications have arrived.
    pub unsafe fn reclaim_completed_generation(&self, id: BufferId, generation: u64) -> Result<()> {
        let slot = self
            .inner
            .slots
            .get(usize::from(id.0))
            .ok_or_else(|| error(libc::EINVAL))?;
        if slot.generation(&self.inner.high[usize::from(id.0)]) != generation {
            return Err(not_in_flight(id.0));
        }
        // SAFETY: The caller establishes final completion for this generation,
        // and the check above excludes reclaiming a later checkout of the slot.
        unsafe { self.reclaim_completed(id) }
    }

    /// Unregister an idle pool while reporting kernel errors to its owner.
    ///
    /// A successful call permanently disables checkout. Calling again succeeds.
    ///
    /// # Errors
    /// Returns `EBUSY` while any handle or operation owns a buffer, or the kernel
    /// registration error. Failure leaves the pool registered and usable.
    ///
    /// # Panics
    /// This function does not panic.
    pub fn unregister(&mut self) -> Result<()> {
        if !self.inner.registered.get() {
            return Ok(());
        }
        if self
            .inner
            .slots
            .iter()
            .any(|slot| !matches!(slot.state(), State::Free | State::Retired))
        {
            return Err(error(libc::EBUSY));
        }
        self.inner.unregister_kernel()?;
        self.inner.registered.set(false);
        Ok(())
    }
}

mod handle;
pub use handle::{FixedBufferHandle, InFlightWaitingBuffer};
#[cold_sink]
fn allocation_overflow() -> UringError {
    UringError::syscalls("aligned_alloc", libc::EINVAL)
}

#[cold_sink]
fn exhausted() -> UringError {
    UringError::FixedBuffersExhausted
}

#[cold_sink]
fn not_in_flight(id: u16) -> UringError {
    UringError::BufferNotInFlight(id)
}

#[cfg(test)]
mod unit_lifecycle_scenario;
