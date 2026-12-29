use core::num::NonZeroU64;

use super::*;

/// A slot and a nonzero generation encoded into the 56-bit operation payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct OperationKey(NonZeroU64);

// SAFETY: repr(transparent) over one unsigned scalar has no implicit padding.
unsafe impl uarch::layout::NoPadding for OperationKey {}
// SAFETY: This transparent scalar wrapper contributes exactly one native ABI leaf.
unsafe impl uarch::layout::RegisterLeaf for OperationKey {
    const LEAVES: u8 = 1;
}
const _: () = uarch::layout::assert_register_leaf::<OperationKey>();
uarch::layout::assert_layout!(OperationKey, size = 8, align = 8);

bitword! {
    struct KeyWord(u64) {
        [0..=23] SLOT: u32,
        [24..=55] GENERATION: u32,
    }
}

impl OperationKey {
    #[hot_inline]
    pub(super) const fn pack(slot: u32, generation: NonZeroU32) -> Self {
        let raw = KeyWord::new(0)
            .patch(
                uarch::bits::BitPatch::EMPTY
                    .with_field(KeyWord::SLOT, (slot as u64) & SLOT_MASK)
                    .with_field(KeyWord::GENERATION, generation.get() as u64),
            )
            .raw();
        // SAFETY: Bits 24..=55 retain all 32 bits of the nonzero generation.
        Self(unsafe { NonZeroU64::new_unchecked(raw) })
    }

    /// Returns the payload suitable for an operation identifier.
    ///
    /// # Errors
    /// Does not return errors.
    ///
    /// # Panics
    /// Does not panic.
    #[hot_inline]
    pub const fn payload(self) -> OperationPayload {
        OperationPayload(self.0.get())
    }

    /// Validates the payload width and rejects the reserved zero generation.
    ///
    /// # Errors
    /// Returns [`UringError::InvalidPayload`] for an invalid encoding.
    ///
    /// # Panics
    /// Does not panic.
    #[hot_inline]
    pub const fn from_payload(payload: OperationPayload) -> Result<Self> {
        if payload.0 > OperationPayload::MAX_RAW
            || KeyWord::new(payload.0).get(KeyWord::GENERATION) == 0
        {
            return Err(UringError::InvalidPayload(payload.0));
        }
        // SAFETY: The generation check above excludes an all-zero payload.
        Ok(Self(unsafe { NonZeroU64::new_unchecked(payload.0) }))
    }

    /// Returns the fixed-capacity table index.
    ///
    /// # Errors
    /// Does not return errors.
    ///
    /// # Panics
    /// Does not panic.
    #[hot_inline]
    pub const fn slot(self) -> usize {
        KeyWord::new(self.0.get()).get(KeyWord::SLOT) as usize
    }

    /// Returns the nonzero reuse generation.
    ///
    /// # Errors
    /// Does not return errors.
    ///
    /// # Panics
    /// Does not panic.
    #[hot_inline]
    pub const fn generation(self) -> u32 {
        KeyWord::new(self.0.get()).get(KeyWord::GENERATION)
    }
}
