use uring_macros::OperationPayloadCodec;
use uring_runtime::{OperationPayload, OperationPayloadCodec as Codec, UringError};

// A caller macro with a prelude name must not capture the generated width check.
#[allow(unused_macros)]
macro_rules! assert {
    ($($tokens:tt)*) => {
        compile_error!("generated code used a caller macro")
    };
}

#[derive(Debug, PartialEq, OperationPayloadCodec)]
struct Header {
    kind: u16,
    len: u32,
}

#[derive(Debug, PartialEq, OperationPayloadCodec)]
enum Message {
    Ping(u16),
    Body { len: u32 },
}

#[derive(Debug, PartialEq, OperationPayloadCodec)]
struct Marker;

fn roundtrip<T: Codec + core::fmt::Debug + PartialEq>(value: T, raw: u64) {
    let encoded = Codec::encode_payload(&value);
    assert_eq!(encoded.raw(), raw);
    assert_eq!(T::decode_payload(encoded), Ok(value));
}

fn main() {
    roundtrip(Header { kind: 7, len: 9 }, 7 | (9 << 16));
    roundtrip(Message::Ping(3), 3 << 1);
    roundtrip(Message::Body { len: 5 }, 1 | (5 << 1));
    roundtrip(Marker, 0);
    let stray = OperationPayload::new_unchecked(1);
    assert_eq!(
        <Marker as Codec>::decode_payload(stray),
        Err(UringError::InvalidPayload(1))
    );
}
