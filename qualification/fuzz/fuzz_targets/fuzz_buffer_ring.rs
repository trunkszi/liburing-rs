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
    base_ptr: Option<usize>,
}

struct ActiveLease<'a> {
    bid: usize,
    ptr_start: usize,
    ptr_end: usize,
    canary: u8,
    lease: BufferLease<'a>,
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

    let bad_entries = cursor.next_u16_or(3);
    let entries: u16 = 1u16 << (cfg & 3); // 1, 2, 4, or 8 slots
    let buffer_len: usize = usize::from(cursor.next_u8().unwrap_or(31) % 64) + 16; // 16..=79
    let incremental = (cfg & 4) != 0;
    let group_id = BufferGroupId(u16::from(cfg >> 3) + 1);

    FUZZ_RING.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            match IoUring::new(2) {
                Ok(ring) => *slot = Some(ring),
                Err(err) => panic!("fuzz_buffer_ring: IoUring::new(2) failed: {err}"),
            }
        }
        let ring = match slot.as_mut() {
            Some(r) => r,
            None => panic!("fuzz_buffer_ring: thread-local IoUring missing"),
        };

        // Exercise dimension validation with a valid non-null ring pointer so validation actually
        // reaches power-of-two/cap and zero-length checks rather than stopping at null-pointer.
        if !bad_entries.is_power_of_two() || bad_entries > 32768 {
            // SAFETY: `ring` is a live thread-confined ring; invalid dimensions fail before
            // registering anything with the kernel.
            assert!(unsafe { BufferRing::new(ring, bad_entries, 64, group_id) }.is_err());
        }
        // SAFETY: `ring` is live; zero buffer length is rejected before registration.
        assert!(unsafe { BufferRing::new(ring, 2, 0, group_id) }.is_err());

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
        let mut leases: Vec<ActiveLease<'_>> = Vec::new();
        let mut expected_returned: u64 = 0;

        for step in 0..MAX_STEPS {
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
                        0x08 => 0, // 0-byte segment / EOF
                        0x10 => -(i32::from((raw_len & 0x3f).abs().max(1))), // negative errno CQE
                        _ => (buffer_len as i32).saturating_add(1), // oversized payload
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

                            // Verify ACTUAL lease pointer address and offset against slot base
                            // pointer and against every live lease's real memory interval.
                            let ptr_start = lease.as_ptr() as usize;
                            let ptr_end = ptr_start + lease.len();
                            if offset == 0 {
                                if let Some(known_base) = model.base_ptr {
                                    assert_eq!(
                                        ptr_start, known_base,
                                        "offset-0 lease base pointer drifted for bid {bid}"
                                    );
                                } else {
                                    model.base_ptr = Some(ptr_start);
                                }
                            } else if let Some(known_base) = model.base_ptr {
                                assert_eq!(
                                    ptr_start,
                                    known_base + offset as usize,
                                    "incremental lease pointer did not advance by cursor offset"
                                );
                            }
                            for other in &leases {
                                if ptr_start < ptr_end && other.ptr_start < other.ptr_end {
                                    assert!(
                                        ptr_end <= other.ptr_start || other.ptr_end <= ptr_start,
                                        "overlapping buffer lease addresses: \
                                         [{ptr_start:#x}..{ptr_end:#x}) vs [{:#x}..{:#x})",
                                        other.ptr_start,
                                        other.ptr_end
                                    );
                                }
                            }

                            let canary = ((step as u8).wrapping_mul(37)).wrapping_add(1);
                            if !lease.is_empty() {
                                lease.as_mut_slice().fill(canary);
                                assert!(lease.as_slice().iter().all(|&b| b == canary));
                            }
                            // Verify writing into the new lease did not corrupt any existing lease.
                            for other in &leases {
                                if !other.lease.is_empty() {
                                    assert!(
                                        other.lease.as_slice().iter().all(|&b| b == other.canary),
                                        "new lease aliased and overwrote an active lease"
                                    );
                                }
                            }
                            model.leased = true;
                            model.active_leases += 1;
                            if buf_more {
                                model.cursor = offset + result as u32;
                                model.done = false;
                            } else {
                                model.done = true;
                            }
                            leases.push(ActiveLease {
                                bid: usize::from(bid),
                                ptr_start,
                                ptr_end,
                                canary,
                                lease,
                            });
                        }
                    }
                }
                // Drop one active lease (tests out-of-order release and wraparound republication)
                3 => {
                    if !leases.is_empty() {
                        let idx = usize::from(cursor.next_u8().unwrap_or(0)) % leases.len();
                        let active = leases.swap_remove(idx);
                        if !active.lease.is_empty() {
                            assert!(
                                active.lease.as_slice().iter().all(|&b| b == active.canary),
                                "active lease bytes mutated before release"
                            );
                        }
                        let bid = active.bid;
                        drop(active.lease);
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
                                let saved_base = slots[id].base_ptr;
                                slots[id] = SlotModel {
                                    base_ptr: saved_base,
                                    ..SlotModel::default()
                                };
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
