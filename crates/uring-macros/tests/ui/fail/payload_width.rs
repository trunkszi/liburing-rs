use uring_macros::OperationPayloadCodec;

#[derive(OperationPayloadCodec)]
struct TooWide {
    high: u32,
    low: u32,
}

#[derive(OperationPayloadCodec)]
enum TooWideVariant {
    Empty,
    Fields { high: u32, low: u32 },
}

#[derive(OperationPayloadCodec)]
enum TooWideWithTag {
    Empty,
    Fields { raw: u8, body: u16, tag: u32 },
}

#[derive(OperationPayloadCodec)]
enum TooWideDiscriminant {
    Limit = 0x00FF_FFFF_FFFF_FFFF,
    Overflow,
}

fn main() {}
