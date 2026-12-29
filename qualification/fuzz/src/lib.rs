//! Input decoding and reference models shared by the fuzz targets.
use std::collections::BTreeMap;

use liburing::{
    backend::cqueue,
    operation_slab::{OperationKey, OperationKind, OperationState},
};

/// Sequential byte cursor over fuzzer-supplied inputs.
pub struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteCursor<'a> {
    /// Creates a cursor positioned at the start of `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Remaining unread bytes.
    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes.split_at(self.offset).1
    }

    /// Reads the next byte, or `None` at end of input.
    pub fn next_u8(&mut self) -> Option<u8> {
        let &byte = self.bytes.get(self.offset)?;
        self.offset += 1;
        Some(byte)
    }

    /// Reads a little-endian `u16`, padding trailing bytes with zero only when requested.
    pub fn next_u16_or(&mut self, default: u16) -> u16 {
        let Some(slice) = self.bytes.get(self.offset..self.offset + 2) else {
            return default;
        };
        self.offset += 2;
        u16::from_le_bytes([slice[0], slice[1]])
    }

    /// Reads a little-endian `u32`, returning `default` if fewer than 4 bytes remain.
    pub fn next_u32_or(&mut self, default: u32) -> u32 {
        let Some(slice) = self.bytes.get(self.offset..self.offset + 4) else {
            return default;
        };
        self.offset += 4;
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
    }

    /// Reads a little-endian `i32`, returning `default` if fewer than 4 bytes remain.
    pub fn next_i32_or(&mut self, default: i32) -> i32 {
        self.next_u32_or(default as u32) as i32
    }

    /// Reads a little-endian `u64`, returning `default` if fewer than 8 bytes remain.
    pub fn next_u64_or(&mut self, default: u64) -> u64 {
        let Some(slice) = self.bytes.get(self.offset..self.offset + 8) else {
            return default;
        };
        self.offset += 8;
        u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelPhase {
    InFlight,
    Canceling,
    AwaitingZeroCopyNotif,
    Completed,
    InFlightNotifSeen,
    CancelingNotifSeen,
}

impl ModelPhase {
    const fn state(self) -> OperationState {
        match self {
            Self::InFlight | Self::InFlightNotifSeen => OperationState::InFlight,
            Self::Canceling | Self::CancelingNotifSeen => OperationState::Canceling,
            Self::AwaitingZeroCopyNotif => OperationState::AwaitingZeroCopyNotification,
            Self::Completed => OperationState::Completed,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ModelEntry {
    kind: OperationKind,
    phase: ModelPhase,
    meta: u64,
}

/// Pure reference model for [`liburing::operation_slab::OperationSlab`].
pub struct SlabModel {
    capacity: usize,
    live: BTreeMap<u64, ModelEntry>,
    generations: Vec<u32>,
    retired: usize,
}

impl SlabModel {
    /// Initializes an empty model with `capacity` slots.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            live: BTreeMap::new(),
            generations: vec![0; capacity],
            retired: 0,
        }
    }

    /// Occupied slot count, including completed slots awaiting `remove`.
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Reports whether no slots are occupied.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Reusable slot count.
    pub fn available(&self) -> usize {
        self.capacity - self.live.len() - self.retired
    }

    /// Validates an insertion produced `key` with the expected generation increment.
    pub fn record_insert(&mut self, key: OperationKey, kind: OperationKind, meta: u64) {
        let slot = key.slot();
        assert!(slot < self.capacity, "slab returned out-of-range slot");
        let expected_gen = self.generations[slot].checked_add(1);
        assert_eq!(
            expected_gen,
            Some(key.generation()),
            "slab generation did not advance monotonically"
        );
        self.generations[slot] = key.generation();
        assert!(
            self.live
                .insert(
                    key.payload().0,
                    ModelEntry {
                        kind,
                        phase: ModelPhase::InFlight,
                        meta,
                    },
                )
                .is_none(),
            "slab reused an active key"
        );
    }

    /// Returns the modeled metadata for `key`.
    pub fn get(&self, key: OperationKey) -> Option<u64> {
        self.live.get(&key.payload().0).map(|entry| entry.meta)
    }

    /// Updates modeled metadata for `key` if occupied.
    pub fn set_meta(&mut self, key: OperationKey, meta: u64) -> bool {
        if let Some(entry) = self.live.get_mut(&key.payload().0) {
            entry.meta = meta;
            true
        } else {
            false
        }
    }

    /// Returns the modeled public state for `key`.
    pub fn state(&self, key: OperationKey) -> Option<OperationState> {
        self.live
            .get(&key.payload().0)
            .map(|entry| entry.phase.state())
    }

    /// Models `OperationSlab::mark_canceling`.
    pub fn mark_canceling(&mut self, key: OperationKey) -> bool {
        let Some(entry) = self.live.get_mut(&key.payload().0) else {
            return false;
        };
        entry.phase = match entry.phase {
            ModelPhase::InFlight => ModelPhase::Canceling,
            ModelPhase::InFlightNotifSeen => ModelPhase::CancelingNotifSeen,
            ModelPhase::Completed => return false,
            other => other,
        };
        true
    }

    /// Models `OperationSlab::complete`, returning `Some(is_completed)` or `None` on rejection.
    pub fn complete(&mut self, key: OperationKey, flags: u32) -> Option<bool> {
        let entry = self.live.get_mut(&key.payload().0)?;
        if entry.phase == ModelPhase::Completed {
            return None;
        }
        let more = cqueue::more(flags);
        let notif = cqueue::notif(flags);
        let next = if entry.kind != OperationKind::ZeroCopy {
            if notif {
                return None;
            }
            if more {
                entry.phase
            } else {
                ModelPhase::Completed
            }
        } else if notif {
            match entry.phase {
                ModelPhase::AwaitingZeroCopyNotif if !more => ModelPhase::Completed,
                ModelPhase::InFlight if !more => ModelPhase::InFlightNotifSeen,
                ModelPhase::Canceling if !more => ModelPhase::CancelingNotifSeen,
                _ => return None,
            }
        } else {
            match entry.phase {
                ModelPhase::InFlight | ModelPhase::Canceling => {
                    if more {
                        ModelPhase::AwaitingZeroCopyNotif
                    } else {
                        ModelPhase::Completed
                    }
                }
                ModelPhase::InFlightNotifSeen | ModelPhase::CancelingNotifSeen => {
                    ModelPhase::Completed
                }
                ModelPhase::AwaitingZeroCopyNotif | ModelPhase::Completed => return None,
            }
        };
        entry.phase = next;
        Some(next == ModelPhase::Completed)
    }

    /// Models `OperationSlab::remove`.
    pub fn remove(&mut self, key: OperationKey) -> Option<u64> {
        if self
            .live
            .get(&key.payload().0)
            .is_none_or(|entry| entry.phase != ModelPhase::Completed)
        {
            return None;
        }
        self.recycle(key.payload().0, key.generation())
            .map(|entry| entry.meta)
    }

    /// Models `OperationSlab::complete_and_remove`.
    pub fn complete_and_remove(&mut self, key: OperationKey) -> Option<(OperationKind, u64)> {
        let raw = key.payload().0;
        let saved = *self.live.get(&raw)?;
        match self.complete(key, 0) {
            Some(true) => self
                .recycle(raw, key.generation())
                .map(|entry| (entry.kind, entry.meta)),
            Some(false) => {
                // Restore entry; complete_and_remove with flags=0 cannot stay non-terminal.
                self.live.insert(raw, saved);
                None
            }
            None => None,
        }
    }

    /// Models `OperationSlab::discard_unsubmitted`.
    pub fn discard_unsubmitted(&mut self, key: OperationKey) -> Option<u64> {
        self.recycle(key.payload().0, key.generation())
            .map(|entry| entry.meta)
    }

    /// Models `OperationSlab::retire_after_ring_close`.
    pub fn retire_all(&mut self) {
        let keys: Vec<u64> = self.live.keys().copied().collect();
        for raw in keys {
            let generation = (raw >> 24) as u32;
            let _ = self.recycle(raw, generation);
        }
    }

    /// Returns a snapshot of `(raw_key_payload, meta)` for set comparison with `slab.iter()`.
    pub fn snapshot(&self) -> BTreeMap<u64, u64> {
        self.live
            .iter()
            .map(|(&raw, entry)| (raw, entry.meta))
            .collect()
    }

    fn recycle(&mut self, raw: u64, generation: u32) -> Option<ModelEntry> {
        let entry = self.live.remove(&raw)?;
        if generation == u32::MAX {
            self.retired += 1;
        }
        Some(entry)
    }
}
