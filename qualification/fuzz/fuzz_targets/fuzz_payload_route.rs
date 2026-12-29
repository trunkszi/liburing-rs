//! Operation identifiers, payload codecs, and static subsystem routing.
#![no_main]
#![feature(cfg_sanitize)]

use libfuzzer_sys::fuzz_target;
use liburing::{
    OperationId, OperationPayload, OperationPayloadCodec, SubsystemId, UringError,
    define_subsystems,
};
use qual_fuzz::ByteCursor;

// AddressSanitizer must own the heap to see invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
struct FullWidthHeader {
    kind: u8,
    flags: u16,
    seq: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
struct NarrowTag(u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
struct UnitTag;

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
enum SparseOp {
    Read = 1,
    Write = 2,
    Sync = 7,
    Close = 19,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
enum RouteFrame {
    Empty,
    Short(u16),
    Detailed { channel: u8, length: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, OperationPayloadCodec)]
enum SingleWide {
    Full { kind: u8, flags: u16, seq: u32 },
}

define_subsystems! {
    enum FuzzRoutes {
        Network = 1,
        Storage = 17,
        Control = 128,
        Telemetry = 255,
    }
}

fn check_trait_roundtrip<T: OperationPayloadCodec + PartialEq + core::fmt::Debug>(
    raw: u64,
    value: &T,
) {
    let encoded = value.encode_payload();
    assert!(encoded.raw() <= OperationPayload::MAX_RAW);
    assert_eq!(T::decode_payload(encoded).as_ref(), Ok(value));

    let payload = OperationPayload::new_unchecked(raw);
    match T::decode_payload(payload) {
        Ok(decoded) => {
            assert!(raw <= OperationPayload::MAX_RAW);
            assert_eq!(decoded.encode_payload().raw(), raw);
        }
        Err(UringError::InvalidPayload(bad)) => {
            assert_eq!(bad, raw);
        }
        Err(other) => panic!("unexpected payload decode error: {other:?}"),
    }
    if raw > OperationPayload::MAX_RAW {
        assert_eq!(
            T::decode_payload(payload),
            Err(UringError::InvalidPayload(raw))
        );
    }
}

fuzz_target!(|input: &[u8]| {
    let mut cursor = ByteCursor::new(input);
    let raw = cursor.next_u64_or(0);
    let kind = cursor.next_u8().unwrap_or(0);
    let flags = cursor.next_u16_or(0);
    let seq = cursor.next_u32_or(0);

    // 1. Struct and single-variant 56-bit boundary codecs.
    let header = FullWidthHeader { kind, flags, seq };
    assert_eq!(FullWidthHeader::PAYLOAD_BITS, 56);
    assert_eq!(
        FullWidthHeader::decode_payload(header.encode_payload()),
        Ok(header)
    );
    check_trait_roundtrip(raw, &header);

    let wide = SingleWide::Full { kind, flags, seq };
    assert_eq!(SingleWide::PAYLOAD_BITS, 56);
    assert_eq!(SingleWide::decode_payload(wide.encode_payload()), Ok(wide));
    check_trait_roundtrip(raw, &wide);

    // 2. Narrow and unit codecs must reject stray upper bits.
    let narrow = NarrowTag(kind);
    assert_eq!(NarrowTag::PAYLOAD_BITS, 8);
    assert_eq!(NarrowTag::decode_payload(raw).is_ok(), raw <= 0xFF);
    check_trait_roundtrip(raw, &narrow);

    assert_eq!(UnitTag::PAYLOAD_BITS, 0);
    assert_eq!(UnitTag::decode_payload(raw).is_ok(), raw == 0);
    check_trait_roundtrip(raw, &UnitTag);

    // 3. Fieldless sparse enum rejects unknown discriminants and high bits.
    let sparse = match kind & 3 {
        0 => SparseOp::Read,
        1 => SparseOp::Write,
        2 => SparseOp::Sync,
        _ => SparseOp::Close,
    };
    let valid_sparse = matches!(raw, 1 | 2 | 7 | 19);
    assert_eq!(SparseOp::decode_payload(raw).is_ok(), valid_sparse);
    check_trait_roundtrip(raw, &sparse);

    // 4. Tagged data enum packs variant tag then fields and rejects invalid tags/stray bits.
    let frame = match kind % 3 {
        0 => RouteFrame::Empty,
        1 => RouteFrame::Short(flags),
        _ => RouteFrame::Detailed {
            channel: kind,
            length: seq,
        },
    };
    assert_eq!(
        RouteFrame::decode_payload(frame.encode_payload()),
        Ok(frame)
    );
    check_trait_roundtrip(raw, &frame);

    // 5. Static subsystem table routing and OperationId packing invariants.
    let route_byte = cursor.next_u8().unwrap_or(kind);
    let expected = match route_byte {
        1 => Some(FuzzRoutes::Network),
        17 => Some(FuzzRoutes::Storage),
        128 => Some(FuzzRoutes::Control),
        255 => Some(FuzzRoutes::Telemetry),
        _ => None,
    };
    assert_eq!(FuzzRoutes::from_id(route_byte), expected);
    assert_eq!(FuzzRoutes::try_from(route_byte).ok(), expected);
    if let Some(route) = expected {
        assert_eq!(route.id(), route_byte);
        assert_eq!(u8::from(route), route_byte);
        let sub = SubsystemId::new(route.id());
        assert_eq!(sub, Some(SubsystemId::new_unchecked(route_byte)));
        if let Some(sub) = sub {
            let encoded = <RouteFrame as OperationPayloadCodec>::encode_payload(&frame);
            let op_id = OperationId::pack(sub, encoded);
            assert_eq!(op_id.subsystem_id(), sub);
            assert_eq!(
                <RouteFrame as OperationPayloadCodec>::decode_payload(op_id.payload()),
                Ok(frame)
            );
        }
    } else {
        assert_eq!(FuzzRoutes::try_from(route_byte), Err(route_byte));
    }
});
