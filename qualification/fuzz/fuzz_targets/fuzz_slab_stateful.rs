//! Operation slab transitions verified against an independent reference model.
#![no_main]
#![feature(cfg_sanitize)]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use liburing::{
    OperationPayload,
    backend::sys::cqe::{IORING_CQE_F_MORE, IORING_CQE_F_NOTIF},
    operation_slab::{OperationKey, OperationKind, OperationSlab},
};
use qual_fuzz::{ByteCursor, SlabModel};

// AddressSanitizer must own the heap to see invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MAX_STEPS: usize = 128;

fn pick_kind(byte: u8) -> OperationKind {
    match byte & 3 {
        0 => OperationKind::Single,
        1 => OperationKind::Multishot,
        2 => OperationKind::ZeroCopy,
        _ => OperationKind::CancelControl,
    }
}

fn pick_cqe_flags(byte: u8) -> u32 {
    let mut flags = 0u32;
    if byte & 1 != 0 {
        flags |= IORING_CQE_F_MORE;
    }
    if byte & 2 != 0 {
        flags |= IORING_CQE_F_NOTIF;
    }
    if byte & 4 != 0 {
        // Unrelated CQE flag bits must not affect slab state transitions.
        flags |= 1 << 20;
    }
    flags
}

fn pick_key(cursor: &mut ByteCursor<'_>, pool: &[OperationKey]) -> Option<OperationKey> {
    let sel = cursor.next_u8()?;
    if pool.is_empty() || sel & 0x80 != 0 {
        let slot = u64::from(sel & 0x3f);
        let generation = u64::from(cursor.next_u8().unwrap_or(1).max(1));
        OperationKey::from_payload(OperationPayload::new_unchecked(slot | (generation << 24))).ok()
    } else {
        Some(pool[usize::from(sel) % pool.len()])
    }
}

fuzz_target!(|input: &[u8]| {
    let mut cursor = ByteCursor::new(input);
    let Some(cap_byte) = cursor.next_u8() else {
        return;
    };
    let capacity = usize::from(cap_byte % 32) + 1;
    let Ok(mut slab) = OperationSlab::<u64>::new(capacity) else {
        panic!("valid capacity {capacity} failed to construct");
    };
    let mut model = SlabModel::new(capacity);
    let mut history: Vec<OperationKey> = Vec::with_capacity(64);
    let mut next_meta: u64 = 1;

    for _ in 0..MAX_STEPS {
        let Some(op) = cursor.next_u8() else {
            break;
        };
        match op % 10 {
            // Insert
            0 | 1 => {
                let kind = pick_kind(cursor.next_u8().unwrap_or(0));
                let meta = next_meta;
                next_meta = next_meta.wrapping_add(1);
                let had_space = model.available() > 0;
                match slab.insert(meta, kind) {
                    Ok(key) => {
                        assert!(had_space, "slab inserted with zero available slots");
                        model.record_insert(key, kind, meta);
                        if history.len() < 64 {
                            history.push(key);
                        } else {
                            let idx = usize::from(op) % history.len();
                            history[idx] = key;
                        }
                    }
                    Err(_) => {
                        assert!(!had_space, "slab rejected insert despite available space");
                    }
                }
            }
            // Complete with CQE flags & signed result
            2 | 3 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                let flags = pick_cqe_flags(cursor.next_u8().unwrap_or(0));
                let res = cursor.next_i32_or(0);
                let actual = slab.complete(key, res, flags);
                let expected = model.complete(key, flags);
                assert_eq!(actual.ok(), expected);
            }
            // Mark canceling
            4 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                let actual = slab.mark_canceling(key).is_ok();
                let expected = model.mark_canceling(key);
                assert_eq!(actual, expected);
            }
            // Remove completed slot
            5 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                let actual = slab.remove(key).ok();
                let expected = model.remove(key);
                assert_eq!(actual, expected);
            }
            // Complete and remove in one step
            6 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                let actual = slab.complete_and_remove(key).ok();
                let expected = model.complete_and_remove(key);
                assert_eq!(actual, expected);
            }
            // Discard unsubmitted reservation
            7 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                // SAFETY: Pure in-memory fuzz model; no kernel ring or DMA owns this slot.
                let actual = unsafe { slab.discard_unsubmitted(key) }.ok();
                let expected = model.discard_unsubmitted(key);
                assert_eq!(actual, expected);
            }
            // Get, GetMut, State queries
            8 => {
                let Some(key) = pick_key(&mut cursor, &history) else {
                    continue;
                };
                assert_eq!(slab.get(key).ok().copied(), model.get(key));
                assert_eq!(slab.state(key).ok(), model.state(key));
                let updated = next_meta;
                next_meta = next_meta.wrapping_add(1);
                let actual_mut = match slab.get_mut(key) {
                    Ok(slot) => {
                        *slot = updated;
                        true
                    }
                    Err(_) => false,
                };
                assert_eq!(actual_mut, model.set_meta(key, updated));
            }
            // Retire after ring close
            _ => {
                // SAFETY: Pure in-memory fuzz model; no live ring references these slots.
                unsafe { slab.retire_after_ring_close() };
                model.retire_all();
            }
        }

        assert_eq!(slab.len(), model.len());
        assert_eq!(slab.is_empty(), model.is_empty());
        assert_eq!(slab.available(), model.available());
        assert_eq!(slab.capacity(), capacity);
    }

    let actual_live: BTreeMap<u64, u64> = slab
        .iter()
        .map(|(key, &meta)| (key.payload().0, meta))
        .collect();
    assert_eq!(actual_live, model.snapshot());
    // Dropping a slab with Copy metadata exercises Drop cleanup without leaking heap memory.
});
