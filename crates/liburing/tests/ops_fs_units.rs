use std::mem::MaybeUninit;

use liburing::{backend::RawSqe, id::UringFileSlot, ops::fs::prep_close_direct};

#[test]
fn close_direct_encodes_first_slot() {
    // SAFETY: An all-zero SQE is valid initialized storage; the helper
    // initializes the fields read below.
    let mut sqe = unsafe { MaybeUninit::<RawSqe>::zeroed().assume_init() };
    // SAFETY: Exclusive initialized SQE storage.
    unsafe { prep_close_direct(&mut sqe, UringFileSlot(0)) };
    assert_eq!(sqe.fd, 0);
    assert_eq!(sqe.splice_fd_in, 1);
}

#[test]
#[should_panic(expected = "u32::MAX")]
fn close_direct_rejects_invalid_slot() {
    // SAFETY: An all-zero SQE is valid initialized storage; the slot is
    // rejected before any field is encoded.
    let mut sqe = unsafe { MaybeUninit::<RawSqe>::zeroed().assume_init() };
    // SAFETY: Exclusive initialized SQE storage; the input is deliberately
    // unrepresentable and must panic.
    unsafe { prep_close_direct(&mut sqe, UringFileSlot(u32::MAX)) };
}
