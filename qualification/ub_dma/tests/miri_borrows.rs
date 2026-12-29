//! Pure memory paths only. No mapped rings or kernel registration.
use liburing::{
    OperationId, OperationPayload, SubsystemId,
    backend::sys::{
        cqe::{CompletionWords, RawCqe},
        sqe::RawSqe,
    },
    operation_slab::{OperationKey, OperationKind, OperationSlab},
    ops,
};
use qual_harness::{
    frame::{crc32c, decode_frame, encode_frame},
    latency::LatencyRecorder,
};

#[test]
fn retiring_generation_preserves_new_owner() -> liburing::Result<()> {
    let mut slab = OperationSlab::new(1)?;
    let old = slab.insert(Box::new(17), OperationKind::Single)?;
    let id = OperationId::pack(SubsystemId(7), old.payload());
    let (route, OperationPayload(bits)) = id.unpack();
    assert_eq!(route, SubsystemId(7));
    assert_eq!(OperationKey::from_payload(OperationPayload(bits))?, old);
    slab.mark_canceling(old)?;
    assert!(slab.remove(old).is_err());
    assert!(slab.complete(old, -libc::ECANCELED, 0)?);
    assert_eq!(*slab.remove(old)?, 17);
    let next = slab.insert(Box::new(23), OperationKind::Single)?;
    assert_eq!(old.slot(), next.slot());
    assert_ne!(old.generation(), next.generation());
    assert!(slab.complete(old, 0, 0).is_err());
    assert!(slab.remove(old).is_err());
    assert!(slab.complete(next, 1, 0)?);
    assert_eq!(*slab.remove(next)?, 23);
    assert!(slab.is_empty());
    Ok(())
}

#[test]
fn pointer_encoding_keeps_original_owner() {
    assert_eq!((size_of::<RawSqe>(), size_of::<RawCqe>()), (64, 16));
    let mut bytes = [1u8; 32];
    let ptr = bytes[1..].as_mut_ptr();
    let mut sqe = RawSqe::default();
    // SAFETY: The slice remains live and no operation is submitted.
    unsafe { ops::prep_read(&mut sqe, 4, ptr, 31, u64::MAX) };
    assert_eq!(sqe.addr_or_splice_off_in(), ptr.addr() as u64);
    assert_eq!(sqe.off_or_addr2(), u64::MAX);
    // SAFETY: The pointer retains the provenance of the original slice.
    unsafe { ptr.add(30).write(2) };
    assert_eq!(bytes[31], 2);
    // SAFETY: This SQE encodes the full live array and never reaches the kernel.
    unsafe { ops::prep_write(&mut sqe, 5, bytes.as_ptr(), 32, 0) };
    assert_eq!(sqe.addr_or_splice_off_in(), bytes.as_ptr().addr() as u64);
    assert_eq!((sqe.off_or_addr2(), sqe.len), (0, 32));
    let cqe = RawCqe {
        user_data: u64::MAX,
        res: -libc::EFAULT,
        flags: u32::MAX,
    };
    assert_eq!(RawCqe::from(CompletionWords::from(cqe)), cqe);
}

#[test]
fn frame_boundaries_and_latency() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    let mut bytes = [0; 25];
    assert!(encode_frame(&mut bytes[..24], 9, b"123456789").is_err());
    assert_eq!(encode_frame(&mut bytes, 9, b"123456789")?, 25);
    let frame = decode_frame(&bytes)?;
    assert_eq!((frame.seq, frame.payload), (9, b"123456789".as_slice()));
    bytes[24] ^= 1;
    assert!(decode_frame(&bytes).is_err());
    let mut latency = LatencyRecorder::new()?;
    latency.record(123);
    let summary = latency.summary(std::time::Duration::from_secs(1))?;
    assert_eq!(summary.max_ns, 123);
    Ok(())
}
