//! Provided buffer ring selection, incremental consumption, wraparound, and recovery boundaries.
#![no_main]
#![feature(cfg_sanitize)]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use liburing::{
    BufferGroupId, OperationId,
    backend::{
        IoUring,
        sys::cqe::{IORING_CQE_BUFFER_SHIFT, IORING_CQE_F_BUF_MORE, IORING_CQE_F_BUFFER},
    },
    buffer_ring::{BufferLease, BufferRing},
};
use qual_fuzz::ByteCursor;

// AddressSanitizer must own the heap to see invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const MAX_STEPS: usize = 64;

#[derive(Clone, Copy, Default)]
struct SlotModel {
    leased: bool,
    cursor: u32,
    done: bool,
    active_leases: u32,
}

fn cqe_flags(bid: u16, has_buffer: bool, buf_more: bool, extra_more: bool) -> u32 {
    let mut flags = u32::from(bid) << IORING_CQE_BUFFER_SHIFT;
    if has_buffer {
        flags |= IORING_CQE_F_BUFFER;
    }
    if buf_more {
        flags |= IORING_CQE_F_BUF_MORE;
    }
    if extra_more {
        flags |= liburing::backend::IORING_CQE_F_MORE;
    }
    flags
}

thread_local! {
    static FUZZ_RING: RefCell<Option<IoUring>> = const { RefCell::new(None) };
}

fuzz_target!(|input: &[u8]| {
    let mut cursor = ByteCursor::new(input);
    let Some(cfg) = cursor.next_u8() else {
        return;
    };

    // Exercise invalid dimension validation before setting up a real kernel group.
    let bad_entries = cursor.next_u16_or(3);
    if !bad_entries.is_power_of_two() || bad_entries > 32768 {
        // SAFETY: Null pointer is rejected before dereference; exercises error path.
        assert!(
            unsafe { BufferRing::new(std::ptr::null_mut(), bad_entries, 64, BufferGroupId(1)) }
                .is_err()
        );
    }

    let entries: u16 = 1u16 << (cfg & 3); // 1, 2, 4, or 8 slots
    let buffer_len: usize = usize::from(cursor.next_u8().unwrap_or(31) % 64) + 16; // 16..=79
    let incremental = (cfg & 4) != 0;
    let group_id = BufferGroupId(u16::from(cfg >> 3) + 1);

    FUZZ_RING.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let Ok(ring) = IoUring::new(2) else {
                return;
            };
            *slot = Some(ring);
        }
        let Some(ring) = slot.as_mut() else {
            return;
        };
        let group_res = if incremental {
            // SAFETY: `ring` stays alive and pinned to this thread until `group` drops below;
            // no kernel SQE ever references `group_id`.
            unsafe { BufferRing::new_incremental(ring, entries, buffer_len, group_id) }
        } else {
            // SAFETY: `ring` stays alive and pinned to this thread until `group` drops below;
            // no kernel SQE ever references `group_id`.
            unsafe { BufferRing::new(ring, entries, buffer_len, group_id) }
        };
        let group = match group_res {
            Ok(g) => g,
            Err(err) => panic!(
                "BufferRing registration failed for group {}: {err}",
                group_id.0
            ),
        };

        let mut slots = vec![SlotModel::default(); usize::from(entries)];
        let mut leases: Vec<(usize, usize, usize, BufferLease<'_>)> = Vec::new();
        let mut expected_returned: u64 = 0;

        for _ in 0..MAX_STEPS {
            let Some(action) = cursor.next_u8() else {
                break;
            };
            match action % 6 {
                // Lease from synthetic CQE (normal, incremental BUF_MORE, 0B segment, negative, or
                // out-of-range)
                0 | 1 | 2 => {
                    let raw_bid = cursor.next_u8().unwrap_or(0);
                    let bid = if raw_bid & 0x80 != 0 {
                        // Out-of-range bid boundary probe
                        entries.saturating_add(u16::from(raw_bid & 7))
                    } else {
                        u16::from(raw_bid) % entries
                    };
                    let flag_bits = cursor.next_u8().unwrap_or(1);
                    let has_buffer = flag_bits & 1 != 0;
                    let buf_more = flag_bits & 2 != 0;
                    let extra_more = flag_bits & 4 != 0;
                    let raw_len = cursor.next_i32_or(0);
                    let result = match flag_bits & 0x18 {
                        0x00 => (raw_len.unsigned_abs() % (buffer_len as u32 + 4)) as i32,
                        0x08 => 0, // 0-byte segment / EOF boundary
                        0x10 => -(i32::from((raw_len & 0x3f).abs().max(1))), // negative errno CQE
                        _ => (buffer_len as i32).saturating_add(1), // oversized payload boundary
                    };
                    let flags = cqe_flags(bid, has_buffer, buf_more, extra_more);

                    // SAFETY: No kernel request ever targets this isolated group; every buffer byte
                    // was zero-initialized at registration, and `group` outlives all leases below.
                    let outcome = unsafe { group.lease_from_cqe(flags, result) };

                    // Compare against reference state model for valid buffer IDs.
                    let in_range = has_buffer && bid < entries;
                    if !has_buffer {
                        assert!(outcome.is_err());
                    } else if buf_more && !incremental {
                        assert!(outcome.is_err());
                    } else if !in_range {
                        assert!(outcome.is_err());
                    } else {
                        let model = &mut slots[usize::from(bid)];
                        let already_unavailable = model.leased && (!incremental || model.done);
                        let offset = if incremental { model.cursor } else { 0 };
                        let oversized =
                            result > 0 && (result as u32) > (buffer_len as u32 - offset);
                        let neg_with_more = result < 0 && buf_more;
                        if already_unavailable || neg_with_more {
                            assert!(outcome.is_err());
                        } else if oversized {
                            assert!(outcome.is_err());
                            if !incremental {
                                expected_returned = expected_returned.wrapping_add(1);
                            }
                        } else if result < 0 {
                            assert!(outcome.is_err());
                            // Negative result with valid selected buffer marks slot DONE and drops
                            // its temporary lease immediately, recycling when no prior leases live.
                            model.done = true;
                            model.leased = true;
                            if model.active_leases == 0 {
                                model.leased = false;
                                model.cursor = 0;
                                model.done = false;
                                expected_returned = expected_returned.wrapping_add(1);
                            }
                        } else {
                            let Ok(mut lease) = outcome else {
                                panic!("valid lease_from_cqe unexpectedly failed");
                            };
                            assert_eq!(lease.buffer_id().raw(), bid);
                            assert_eq!(lease.len(), result as usize);
                            // Verify disjointness against every active lease on the same buffer.
                            let start = offset as usize;
                            let end = start + lease.len();
                            for (other_bid, other_start, other_end, _) in &leases {
                                if *other_bid == usize::from(bid)
                                    && start < end
                                    && *other_start < *other_end
                                {
                                    assert!(
                                        end <= *other_start || *other_end <= start,
                                        "overlapping incremental buffer leases"
                                    );
                                }
                            }
                            if !lease.is_empty() {
                                let tag = action;
                                lease.as_mut_slice()[0] = tag;
                                assert_eq!(lease.as_slice()[0], tag);
                            }
                            model.leased = true;
                            model.active_leases += 1;
                            if buf_more {
                                model.cursor = offset + result as u32;
                                model.done = false;
                            } else {
                                model.done = true;
                            }
                            leases.push((usize::from(bid), start, end, lease));
                        }
                    }
                }
                // Drop one active lease (tests out-of-order release and wraparound republication)
                3 => {
                    if !leases.is_empty() {
                        let idx = usize::from(cursor.next_u8().unwrap_or(0)) % leases.len();
                        let (bid, _, _, lease) = leases.swap_remove(idx);
                        drop(lease);
                        let model = &mut slots[bid];
                        model.active_leases -= 1;
                        if model.active_leases == 0 && model.done {
                            model.leased = false;
                            model.cursor = 0;
                            model.done = false;
                            expected_returned = expected_returned.wrapping_add(1);
                        }
                    }
                }
                // Exercise DepletedRecvs mark / forget / rearm boundaries
                4 => {
                    let op_id =
                        OperationId::from_raw(u64::from(cursor.next_u8().unwrap_or(1) % 6) + 1);
                    let sub_op = cursor.next_u8().unwrap_or(0) % 3;
                    match sub_op {
                        0 => {
                            let fd = if action & 0x20 != 0 { -1 } else { 3 };
                            let _ = group.mark_depleted_recv(fd, 0, op_id);
                        }
                        1 => {
                            let _ = group.forget_depleted_recv(op_id);
                        }
                        _ => {
                            let fail_cb = action & 0x40 != 0;
                            let _ = group.rearm_depleted_recvs(|_, _, _, bgid| {
                                assert_eq!(bgid, group_id);
                                if fail_cb {
                                    Err(liburing::UringError::SqRingFull)
                                } else {
                                    Ok(())
                                }
                            });
                        }
                    }
                }
                // Bundle lease boundary check on non-incremental groups
                _ => {
                    if !incremental {
                        let bid = u16::from(cursor.next_u8().unwrap_or(0)) % entries;
                        let flags = cqe_flags(bid, true, false, false);
                        let len = i32::from(cursor.next_u8().unwrap_or(0) % 32);
                        let mut out: [Option<BufferLease<'_>>; 4] = [None, None, None, None];
                        // SAFETY: Isolated group with no in-flight kernel operations.
                        if let Ok(count) =
                            unsafe { group.lease_bundle_from_cqe(flags, len, &mut out) }
                        {
                            for item in out.into_iter().take(count).flatten() {
                                let id = usize::from(item.buffer_id().raw());
                                drop(item);
                                slots[id] = SlotModel::default();
                                expected_returned = expected_returned.wrapping_add(1);
                            }
                        }
                    }
                }
            }
            assert_eq!(group.returned_count(), expected_returned);
        }

        // Release every held lease and finalize any open incremental buffer before drop so
        // `BufferRing::drop` unregisters `group_id` and frees all storage cleanly.
        drop(leases);
        for (bid, model) in slots.iter_mut().enumerate() {
            if model.leased && !model.done {
                // SAFETY: Isolated group; zero-byte terminal completion closes incremental buffer.
                let final_lease =
                    unsafe { group.lease_from_cqe(cqe_flags(bid as u16, true, false, false), 0) };
                drop(final_lease);
            }
        }
        drop(group);
    });
});
