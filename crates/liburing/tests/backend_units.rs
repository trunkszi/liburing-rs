use liburing::backend::{RawSqe, opcode, sys, types};

#[test]
fn native_builder_fields_match_uapi() {
    assert_eq!(std::mem::size_of::<RawSqe>(), 64);
    assert_eq!(std::mem::align_of::<RawSqe>(), 8);
    let entry = opcode::RecvMulti::new(types::Fd(17), 23)
        .build()
        .user_data(0x1234);
    let raw = entry;
    assert_eq!(
        (raw.fd, raw.buf_index, raw.ioprio, raw.user_data),
        (17, 23, 2, 0x1234)
    );
    assert_eq!(raw.get_opcode(), u32::from(opcode::Recv::CODE));
}

#[test]
fn sqe_union_aliases_preserve_bytes() {
    let mut sqe: sys::sqe::RawSqe = RawSqe::default();
    sqe.set_off_or_addr2(0x1122_3344_5566_7788);
    assert_eq!(sqe.off, sqe.off_or_addr2());
    sqe.set_cmd_op(0xaabb_ccdd);
    assert_eq!(sqe.off_or_addr2(), 0x1122_3344_aabb_ccdd);
    sqe.set_addr_or_splice_off_in(0x1122_3344_5566_7788);
    assert_eq!(sqe.addr, sqe.addr_or_splice_off_in());
    sqe.set_level(0xaabb_ccdd);
    assert_eq!(sqe.addr_or_splice_off_in(), 0x1122_3344_aabb_ccdd);
    sqe.set_optname(0x9876_5432);
    assert_eq!(sqe.addr_or_splice_off_in(), 0x9876_5432_aabb_ccdd);
    sqe.set_op_flags(u32::MAX);
    assert_eq!((sqe.operation_flags, sqe.op_flags()), (u32::MAX, u32::MAX));
    sqe.set_buf_index_or_group(u16::MAX);
    assert_eq!(
        (sqe.buf_index, sqe.buf_index_or_group()),
        (u16::MAX, u16::MAX)
    );
    sqe.set_splice_fd_in_or_file_index(u32::MAX);
    assert_eq!(sqe.splice_fd_in, -1);
    assert_eq!(sqe.splice_fd_in_or_file_index(), u32::MAX);
    sqe.set_file_index(0x8000_1234);
    assert_eq!(sqe.file_index(), 0x8000_1234);
    sqe.set_addr_len(0xabcd);
    assert_eq!(sqe.file_index(), 0x8000_abcd);
    sqe.set_write_stream(0x12);
    assert_eq!(sqe.file_index(), 0x8000_ab12);
    sqe.set_addr3_or_cmd([0x1234, 0x5678]);
    assert_eq!((sqe.addr3, sqe.pad2), (0x1234, 0x5678));
    assert_eq!(sqe.addr3_or_cmd(), [0x1234, 0x5678]);
    sqe.set_attr_ptr(0xabcd);
    sqe.set_attr_type_mask(0xef01);
    assert_eq!(sqe.addr3_or_cmd(), [0xabcd, 0xef01]);
    sqe.set_optval(0x2345);
    assert_eq!(sqe.addr3_or_cmd(), [0x2345, 0xef01]);
    let _: RawSqe = sqe;
}

#[test]
fn maximal_timeout_stays_positive() {
    let ts = sys::params::KernelTimespec::from(std::time::Duration::MAX);
    assert_eq!((ts.tv_sec, ts.tv_nsec), (i64::MAX, 999_999_999));
}

#[test]
fn zero_copy_preserves_buffer_selection() {
    let sqe = opcode::SendZc::new(types::Fd(1), std::ptr::null(), 0)
        .buf_index(Some(5))
        .zc_flags(8)
        .zc_flags(1)
        .build();
    assert_eq!((sqe.buf_index, sqe.ioprio), (5, 13));
    let recv = opcode::RecvMulti::new(types::Fd(1), 9).zc_flags(1).build();
    assert_eq!(recv.ioprio, 3);
}

#[test]
fn rewind_requires_two_mixed_units() {
    use liburing::backend::{
        ring::{
            NativeRing,
            geometry::{Cqe16, SqeMixed},
        },
        sys::params::*,
    };
    let params = IoUringParams {
        flags: IORING_SETUP_NO_SQARRAY | IORING_SETUP_SQ_REWIND,
        ..Default::default()
    };
    assert!(matches!(
        NativeRing::<SqeMixed, Cqe16>::with_params(1, params),
        Err(liburing::UringError::InvalidTopology(_))
    ));
}

#[test]
fn submit_flushes_overflow_without_waiting() -> std::io::Result<()> {
    let mut ring = liburing::backend::IoUring::new(1)?;
    let capacity = ring.params().raw().cq_entries;
    for n in 0..=capacity {
        // SAFETY: NOP has no external operands.
        unsafe {
            ring.submission()
                .push(&RawSqe::default().user_data(u64::from(n)))
                .unwrap();
        }
        ring.submit()?;
    }
    assert!(ring.submission().cq_overflow());
    assert_eq!(ring.completion().count(), capacity as usize);
    ring.submitter().submit_and_wait(0)?;
    assert_eq!(
        ring.completion().next().map(|e| e.user_data()),
        Some(u64::from(capacity))
    );
    Ok(())
}

#[test]
fn extended_submit_drives_deferred_work() -> std::io::Result<()> {
    deferred_completion(false)
}

#[test]
fn taskrun_drives_deferred_work() -> std::io::Result<()> {
    deferred_completion(true)
}

fn deferred_completion(taskrun: bool) -> std::io::Result<()> {
    let mut builder = liburing::backend::IoUring::builder();
    builder.setup_single_issuer().setup_defer_taskrun();
    if taskrun {
        builder.setup_taskrun_flag();
    }
    let mut ring = builder.build(2)?;
    // Without TASKRUN_FLAG, only extended arguments request a nonblocking event flush.
    let nop = RawSqe {
        flags: sys::sqe::IOSQE_ASYNC,
        user_data: 7,
        ..Default::default()
    };
    // SAFETY: The NOP has no pointer operands.
    unsafe {
        ring.submission().push(&nop).unwrap();
    }
    ring.submit()?;
    let start = std::time::Instant::now();
    while ring.completion().is_empty() && start.elapsed() < std::time::Duration::from_secs(2) {
        if taskrun {
            ring.submit()?;
        } else {
            ring.submitter()
                .submit_with_args(0, &liburing::backend::SubmitArgs::new())?;
        }
        std::thread::yield_now();
    }
    assert_eq!(
        ring.completion().next().map(|entry| entry.user_data()),
        Some(7)
    );
    Ok(())
}

#[test]
fn idle_poller_refreshes_wakeup_flag() -> std::io::Result<()> {
    use std::time::{Duration, Instant};
    let mut ring = liburing::backend::IoUring::builder()
        .setup_sqpoll(10)
        .build(2)?;
    // SAFETY: The first NOP wakes an initially parked thread.
    unsafe {
        ring.submission().push(&RawSqe::default()).unwrap();
    }
    ring.submit()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while ring.completion().is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    let mut sq = ring.submission();
    // SAFETY: The NOP has no operands and only advances the shared tail.
    unsafe {
        sq.push(&RawSqe::default()).unwrap();
    }
    sq.sync();
    let start = Instant::now();
    while !sq.need_wakeup() && start.elapsed() < Duration::from_secs(2) {
        std::thread::yield_now();
    }
    assert!(sq.need_wakeup());
    Ok(())
}

#[test]
fn parked_poller_flushes_overflow() -> std::io::Result<()> {
    use std::time::{Duration, Instant};
    let mut ring = liburing::backend::IoUring::builder()
        .setup_sqpoll(10)
        .build(2)?;
    let capacity = ring.params().raw().cq_entries;
    let deadline = Instant::now() + Duration::from_secs(2);
    for n in 0..=capacity {
        // SAFETY: Each NOP has no pointer operands.
        unsafe {
            ring.submission()
                .push(&RawSqe::default().user_data(u64::from(n)))
                .unwrap();
        }
        ring.submit()?;
        while !ring.submission().is_empty() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
    }
    // No pending SQEs can wake the thread or trigger an enter for us.
    while !ring.submission().cq_overflow() || !ring.submission().need_wakeup() {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert_eq!(ring.completion().count(), capacity as usize);
    ring.submit()?;
    assert_eq!(
        ring.completion().next().map(|e| e.user_data()),
        Some(u64::from(capacity))
    );
    Ok(())
}
