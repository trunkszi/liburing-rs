use liburing::{OperationId, OperationPayload, SubsystemId, UringError};

#[test]
fn every_routing_byte_preserves_payload_boundaries() -> Result<(), UringError> {
    for route in 0..=u8::MAX {
        for raw in [0, 1, 0x0023_4567_89ab_cdef, OperationPayload::MAX_RAW] {
            let payload = OperationPayload::new(raw).ok_or(UringError::InvalidPayload(raw))?;
            let subsystem = SubsystemId::new_unchecked(route);
            let packed = OperationId::pack(subsystem, payload);
            assert_eq!(packed.unpack(), (subsystem, payload));
            assert_eq!(packed.subsystem(), packed.subsystem_id());
            assert_eq!(OperationId::from_raw(packed.raw()), packed);
        }
    }
    Ok(())
}

#[test]
fn invalid_payload_cannot_overwrite_routing_byte() {
    assert_eq!(OperationPayload::new(OperationPayload::MAX_RAW + 1), None);
    let route = SubsystemId::new_unchecked(7);
    let packed = OperationId::pack(route, OperationPayload::new_unchecked(u64::MAX));
    assert_eq!(packed.subsystem_id(), route);
    assert_eq!(packed.payload().raw(), OperationPayload::MAX_RAW);
    assert_eq!(SubsystemId::new(0), None);
}
