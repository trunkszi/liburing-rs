use uring_macros::OperationPayloadCodec;

#[derive(OperationPayloadCodec)]
union Overlay {
    value: u8,
}

#[derive(OperationPayloadCodec)]
struct Generic<T> {
    value: T,
}

#[derive(OperationPayloadCodec)]
enum Empty {}

#[derive(OperationPayloadCodec)]
struct Borrowed {
    valid: u8,
    text: &'static str,
}

#[derive(OperationPayloadCodec)]
struct WideInteger {
    value: u64,
}

fn main() {}
