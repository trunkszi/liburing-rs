use uring_macros::OperationPayloadCodec;

#[derive(OperationPayloadCodec)]
enum Computed {
    Value = 1 + 1,
}

#[derive(OperationPayloadCodec)]
enum Negative {
    Value = -1,
}

#[derive(OperationPayloadCodec)]
#[repr(u8)]
enum TaggedDiscriminant {
    Empty = 1,
    Fields(u8),
}

fn main() {}
