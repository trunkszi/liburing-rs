//! Decoding of arbitrary completion entries, identifiers, and recvmsg headers.
#![no_main]
#![feature(cfg_sanitize)]

use libfuzzer_sys::fuzz_target;
use liburing::{
    BufferId, Completion, OperationId, OperationPayload, SubsystemId,
    backend::{
        cqueue,
        sys::{
            cqe::{
                CompletionWords, CqeWord, IORING_CQE_BUFFER_SHIFT, IORING_CQE_F_32,
                IORING_CQE_F_BUF_MORE, IORING_CQE_F_BUFFER, IORING_CQE_F_MORE, IORING_CQE_F_NOTIF,
                IORING_CQE_F_SKIP, IORING_CQE_F_SOCK_NONEMPTY, RawCqe, RawCqe32,
            },
            register::{IORING_REGISTER_LAST, RegisterOpcode},
            sqe::{IORING_OP_LAST, Opcode},
        },
    },
    buffer_ring::BufferRing,
    operation_slab::OperationKey,
    ops::net::parse_recvmsg,
};
use qual_fuzz::ByteCursor;

// AddressSanitizer must own the heap to see invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fuzz_target!(|input: &[u8]| {
    let mut cursor = ByteCursor::new(input);
    let user_data = cursor.next_u64_or(0);
    let res = cursor.next_i32_or(0);
    let flags = cursor.next_u32_or(0);
    let big0 = cursor.next_u64_or(0);
    let big1 = cursor.next_u64_or(0);

    // 1. RawCqe <-> CompletionWords bit-exact roundtrip and CqeWord flag projection.
    let raw = RawCqe {
        user_data,
        res,
        flags,
    };
    let words = CompletionWords::from(raw);
    assert_eq!(words.user_data, user_data);
    assert_eq!(words.result(), res);
    assert_eq!(words.flags(), flags);
    assert_eq!(RawCqe::from(words), raw);

    assert_eq!(
        words.word.test(CqeWord::BUFFER),
        flags & IORING_CQE_F_BUFFER != 0
    );
    assert_eq!(
        words.word.test(CqeWord::MORE),
        flags & IORING_CQE_F_MORE != 0
    );
    assert_eq!(
        words.word.test(CqeWord::SOCK_NONEMPTY),
        flags & IORING_CQE_F_SOCK_NONEMPTY != 0
    );
    assert_eq!(
        words.word.test(CqeWord::NOTIF),
        flags & IORING_CQE_F_NOTIF != 0
    );
    assert_eq!(
        words.word.test(CqeWord::BUF_MORE),
        flags & IORING_CQE_F_BUF_MORE != 0
    );
    assert_eq!(
        words.word.test(CqeWord::SKIP),
        flags & IORING_CQE_F_SKIP != 0
    );
    assert_eq!(words.word.test(CqeWord::BIG), flags & IORING_CQE_F_32 != 0);
    assert_eq!(
        words.word.get(CqeWord::BID),
        (flags >> IORING_CQE_BUFFER_SHIFT) as u16
    );
    assert_eq!(words.word.get(CqeWord::RESULT) as i32, res);

    assert_eq!(cqueue::more(flags), flags & IORING_CQE_F_MORE != 0);
    assert_eq!(cqueue::notif(flags), flags & IORING_CQE_F_NOTIF != 0);

    let wide = RawCqe32 {
        base: raw,
        big_cqe: [big0, big1],
    };
    assert_eq!(wide.base, raw);

    // 2. BufferId extraction from CQE flags.
    let expected_bid = if flags & IORING_CQE_F_BUFFER != 0 {
        Some(BufferId((flags >> IORING_CQE_BUFFER_SHIFT) as u16))
    } else {
        None
    };
    assert_eq!(BufferRing::buffer_id_from_flags(flags), expected_bid);

    // 3. OperationId / SubsystemId / OperationPayload / OperationKey boundaries.
    let id = OperationId::from_raw(user_data);
    let (sub, payload) = id.unpack();
    assert_eq!(sub, id.subsystem_id());
    assert_eq!(sub, id.subsystem());
    assert_eq!(payload, id.payload());
    assert_eq!(OperationId::pack(sub, payload), id);
    assert!(payload.raw() <= OperationPayload::MAX_RAW);
    assert_eq!(OperationPayload::new(payload.raw()), Some(payload));
    assert_eq!(
        SubsystemId::new(sub.raw()).is_some(),
        sub != SubsystemId::INTERNAL
    );

    let raw_payload = OperationPayload::new_unchecked(user_data);
    assert_eq!(
        OperationPayload::new(user_data).is_some(),
        user_data <= OperationPayload::MAX_RAW
    );
    match OperationKey::from_payload(raw_payload) {
        Ok(key) => {
            assert!(user_data <= OperationPayload::MAX_RAW);
            assert_ne!(key.generation(), 0);
            assert_eq!(key.payload(), raw_payload);
            assert_eq!(key.slot(), (user_data & 0x00FF_FFFF) as usize);
            assert_eq!(key.generation(), (user_data >> 24) as u32);
        }
        Err(_) => {
            assert!(user_data > OperationPayload::MAX_RAW || (user_data >> 24) == 0);
        }
    }

    let completion = Completion {
        operation_id: id,
        result: res,
        flags,
    };
    assert_eq!(completion.id(), id);
    assert_eq!(completion.result(), res);
    assert_eq!(completion.flags(), flags);
    assert_eq!(completion.has_more(), cqueue::more(flags));

    // 4. Opcode & RegisterOpcode TryFrom boundary checks.
    let op_byte = cursor.next_u8().unwrap_or(0);
    assert_eq!(Opcode::try_from(op_byte).is_ok(), op_byte < IORING_OP_LAST);
    let reg_op = cursor.next_u32_or(0);
    assert_eq!(
        RegisterOpcode::try_from(reg_op).is_ok(),
        reg_op < IORING_REGISTER_LAST
    );

    // 5. Multishot recvmsg buffer header parser bounds safety.
    let name_cap = usize::from(cursor.next_u16_or(0));
    let ctrl_cap = usize::from(cursor.next_u16_or(0));
    let tail = cursor.remaining();
    if let Some(parsed) = parse_recvmsg(tail, name_cap, ctrl_cap) {
        assert!(parsed.name.len() <= name_cap);
        assert!(parsed.control.len() <= ctrl_cap);
        let total = 16usize.saturating_add(name_cap).saturating_add(ctrl_cap);
        assert!(total <= tail.len());
        assert!(parsed.payload.len() <= tail.len() - total);
    }
});
