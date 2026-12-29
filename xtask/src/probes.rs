//! Audited hot-path symbols, their code budgets and their reference results.
//!
//! Each probe wraps one public `liburing` operation in an exported symbol that
//! is never inlined. Its [`Probe`] row states what the generated code may
//! contain and gives an arithmetic model that does not call `liburing`.

#[cfg(feature = "gates")]
pub mod guest;

use std::ptr::NonNull;

use liburing::{
    Completion, OperationId, OperationPayload, OperationPayloadCodec, SubsystemId, UringError,
    backend::RawSqe,
    define_subsystems,
    operation_slab::{OperationKind, OperationSlab},
    ops,
};
use uarch::prelude::cold_sink;

const PAYLOAD_RANGE: u64 = 1 << 56;
const REJECTED: u64 = u64::MAX;
/// Entries in the simulated queues. A slot is read only after a full lap, when
/// the stores that filled it have left the reorder buffer, as in a real ring.
const RING: usize = 64;

#[derive(Clone, Copy, OperationPayloadCodec)]
struct Header {
    kind: u8,
    flags: u16,
    len: u32,
}

define_subsystems! {
    enum Route { Network = 1, Storage = 2, Timer = 3 }
}

/// Packs a routing byte and payload into an operation identifier.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_id_pack(subsystem: SubsystemId, payload: OperationPayload) -> OperationId {
    OperationId::pack(subsystem, payload)
}

/// Extracts the routing byte of an identifier.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_id_subsystem(id: OperationId) -> SubsystemId {
    id.subsystem_id()
}

/// Extracts the payload of an identifier.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_id_payload(id: OperationId) -> OperationPayload {
    id.payload()
}

/// Encodes three fields through the derived payload codec.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_payload_encode(kind: u8, flags: u16, len: u32) -> OperationPayload {
    OperationPayloadCodec::encode_payload(&Header { kind, flags, len })
}

/// Decodes a payload and folds its fields, or returns `u64::MAX` when invalid.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_payload_decode(payload: OperationPayload) -> u64 {
    match <Header as OperationPayloadCodec>::decode_payload(payload) {
        Ok(header) => u64::from(header.kind) + u64::from(header.flags) + u64::from(header.len),
        Err(_) => REJECTED,
    }
}

/// Resolves a routing byte to a declared subsystem, or zero when unknown.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_route(raw: u8) -> u8 {
    Route::from_id(raw).map_or(0, Route::id)
}

/// Tests the continuation flag of a completion.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_completion_more(completion: &Completion) -> bool {
    completion.has_more()
}

/// Prepares a no-op submission entry.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_sqe_nop(sqe: &mut RawSqe) {
    // SAFETY: The exclusive reference proves live, initialized, writable storage.
    unsafe { ops::prep_nop(sqe) }
}

/// Prepares a read submission entry that is never submitted.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_sqe_read(sqe: &mut RawSqe, fd: i32, buffer: NonNull<u8>, len: u32, offset: u64) {
    // SAFETY: The exclusive reference proves live, initialized, writable storage.
    // The entry is only read back as integers, so no kernel accesses `buffer`.
    unsafe { ops::prep_read(sqe, fd, buffer.as_ptr(), len, offset) }
}

/// Inserts one operation, completes it and returns its metadata.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn uring_probe_slab_cycle(slab: &mut OperationSlab<u64>, meta: u64) -> u64 {
    let Ok(key) = slab.insert(meta, OperationKind::Single) else {
        return REJECTED;
    };
    match slab.complete_and_remove(key) {
        Ok((_, meta)) => meta,
        Err(_) => REJECTED,
    }
}

/// Builds a submission error on the cold path.
#[unsafe(no_mangle)]
#[cold_sink]
pub fn uring_probe_cold_submit(errno: i32) -> bool {
    UringError::cold_submit(errno) == UringError::Submit(errno)
}

/// Exported symbols that must be placed in `.text.unlikely`.
pub const COLD_SYMBOLS: [&str; 1] = ["uring_probe_cold_submit"];

/// Where a probe may load a 64-bit immediate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WideImmediate {
    /// Every constant must fit a 32-bit immediate.
    Never,
    /// The 56-bit payload mask needs one only where BMI2 `bzhi` is unavailable.
    WithoutBmi2,
    /// The slot generation test compares against a 33-bit constant.
    Always,
}

/// One audited symbol with its code budget and workload.
#[derive(Debug, Clone, Copy)]
pub struct Probe {
    /// Exported symbol name.
    pub name: &'static str,
    /// Arguments and results stay in registers.
    pub registers_only: bool,
    /// The body neither spills registers nor touches the stack.
    pub leaf: bool,
    /// Allowed use of `movabs`.
    pub wide_immediate: WideImmediate,
    /// Conditional jumps kept for highly predictable guards.
    pub max_jumps: usize,
    /// Guards whose expected direction must reach LLVM as a branch weight.
    pub min_weighted_guards: usize,
    /// Native size budget in bytes.
    pub max_bytes: u64,
    /// Reciprocal throughput budget in cycles for every modeled CPU.
    pub max_rthroughput: f64,
    workload: fn(u64) -> u64,
    model: fn(u64) -> u64,
}

/// An SQE is written with up to ten stores, and the Zen models issue about one
/// store per cycle.
const SQE_RTHROUGHPUT: f64 = 10.0;

const VALUE: Probe = Probe {
    name: "",
    registers_only: true,
    leaf: true,
    wide_immediate: WideImmediate::Never,
    max_jumps: 0,
    min_weighted_guards: 0,
    max_bytes: 24,
    max_rthroughput: 2.0,
    workload: |_| 0,
    model: |_| 0,
};

/// Every hot symbol checked by the gates.
pub const PROBES: [Probe; 10] = [
    Probe {
        name: "uring_probe_id_pack",
        wide_immediate: WideImmediate::WithoutBmi2,
        workload: |count| {
            fold(count, |index| {
                let payload = OperationPayload::new_unchecked(scramble(index));
                uring_probe_id_pack(SubsystemId::new_unchecked(index as u8), payload).raw()
            })
        },
        model: |index| (index % 256) * PAYLOAD_RANGE + scramble(index) % PAYLOAD_RANGE,
        ..VALUE
    },
    Probe {
        name: "uring_probe_id_subsystem",
        workload: |count| {
            fold(count, |index| {
                let id = OperationId::from_raw(scramble(index));
                u64::from(uring_probe_id_subsystem(id).raw())
            })
        },
        model: |index| scramble(index) / PAYLOAD_RANGE,
        ..VALUE
    },
    Probe {
        name: "uring_probe_id_payload",
        wide_immediate: WideImmediate::WithoutBmi2,
        workload: |count| {
            fold(count, |index| {
                uring_probe_id_payload(OperationId::from_raw(scramble(index))).raw()
            })
        },
        model: |index| scramble(index) % PAYLOAD_RANGE,
        ..VALUE
    },
    Probe {
        name: "uring_probe_payload_encode",
        workload: |count| {
            fold(count, |index| {
                let bits = scramble(index);
                uring_probe_payload_encode(bits as u8, (bits >> 8) as u16, (bits >> 24) as u32)
                    .raw()
            })
        },
        model: |index| scramble(index) % PAYLOAD_RANGE,
        ..VALUE
    },
    Probe {
        name: "uring_probe_payload_decode",
        max_jumps: 1,
        max_bytes: 48,
        max_rthroughput: 3.0,
        workload: |count| {
            fold(count, |index| {
                let raw = scramble(index) >> 8;
                uring_probe_payload_decode(OperationPayload::new_unchecked(raw))
            })
        },
        model: |index| {
            let bytes = scramble(index).to_le_bytes();
            u64::from(bytes[1])
                + u64::from(u16::from_le_bytes([bytes[2], bytes[3]]))
                + u64::from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
        },
        ..VALUE
    },
    Probe {
        name: "uring_probe_route",
        workload: |count| fold(count, |index| u64::from(uring_probe_route(index as u8 & 7))),
        model: |index| match index % 8 {
            known @ 1..=3 => known,
            _ => 0,
        },
        ..VALUE
    },
    Probe {
        name: "uring_probe_completion_more",
        registers_only: false,
        workload: |count| {
            let ring: [Completion; RING] = std::array::from_fn(|slot| Completion {
                operation_id: OperationId::from_raw(slot as u64),
                result: 0,
                flags: scramble(slot as u64) as u32,
            });
            fold(count, |index| {
                u64::from(uring_probe_completion_more(&ring[index as usize % RING]))
            })
        },
        model: |index| scramble(index % RING as u64) / 2 % 2,
        ..VALUE
    },
    Probe {
        name: "uring_probe_sqe_nop",
        registers_only: false,
        max_bytes: 64,
        max_rthroughput: SQE_RTHROUGHPUT,
        workload: |count| {
            fold_ring(count, |_, sqe| {
                let previous = u64::from(sqe.opcode) ^ u64::from(sqe.fd as u32);
                uring_probe_sqe_nop(sqe);
                previous
            })
        },
        model: |index| if index < RING as u64 { 0 } else { 0xffff_ffff },
        ..VALUE
    },
    Probe {
        name: "uring_probe_sqe_read",
        registers_only: false,
        max_bytes: 72,
        max_rthroughput: SQE_RTHROUGHPUT,
        workload: |count| {
            let mut buffer = 0_u8;
            let address = NonNull::from(&mut buffer);
            fold_ring(count, |index, sqe| {
                let fields = u64::from(sqe.opcode) + u64::from(sqe.fd as u32) + u64::from(sqe.len);
                let same_buffer = u64::from(sqe.addr == address.addr().get() as u64);
                let previous = (fields + same_buffer) ^ sqe.off;
                uring_probe_sqe_read(sqe, 7, address, index as u32 & 0xff, scramble(index));
                previous
            })
        },
        model: |index| match index.checked_sub(RING as u64) {
            None => 0,
            Some(written) => (22 + 7 + written % 256 + 1) ^ scramble(written),
        },
        ..VALUE
    },
    Probe {
        name: "uring_probe_slab_cycle",
        registers_only: false,
        leaf: false,
        wide_immediate: WideImmediate::Always,
        max_jumps: 8,
        min_weighted_guards: 2,
        max_bytes: 352,
        max_rthroughput: 20.0,
        workload: |count| {
            let Ok(mut slab) = OperationSlab::new(64) else {
                return REJECTED;
            };
            fold(count, |index| {
                uring_probe_slab_cycle(&mut slab, scramble(index))
            })
        },
        model: scramble,
    },
];

/// Finds a hot probe by its exported name.
#[must_use]
pub fn find(name: &str) -> Option<&'static Probe> {
    static TABLE: [Probe; PROBES.len()] = PROBES;
    TABLE.iter().find(|probe| probe.name == name)
}

impl Probe {
    /// Returns the guest line predicted by the arithmetic model.
    #[must_use]
    pub fn expected(&self, count: u64) -> String {
        signature(self.name, count, fold(count, self.model))
    }
}

fn signature(name: &str, count: u64, checksum: u64) -> String {
    format!("probe={name} iterations={count:010} checksum={checksum:016x}")
}

/// Runs `step` for each index and combines the results.
///
/// Probes are never inlined and each index gives a new input, so the calls
/// survive optimization without `black_box`, whose stack round trips would add
/// store forwarding to every measured operation. A wrong, missing or reordered
/// result changes the sum.
fn fold(count: u64, mut step: impl FnMut(u64) -> u64) -> u64 {
    let mut sum = 0_u64;
    for index in 0..count {
        sum = (sum.rotate_left(5) ^ step(index)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    sum
}

/// Folds over a ring of submission entries that are reused lap after lap.
fn fold_ring(count: u64, mut step: impl FnMut(u64, &mut RawSqe) -> u64) -> u64 {
    let mut ring = [RawSqe::default(); RING];
    fold(count, |index| step(index, &mut ring[index as usize % RING]))
}

/// Spreads an index over all 64 bits.
const fn scramble(index: u64) -> u64 {
    (index ^ 0x5bd1_e995).wrapping_mul(0xbf58_476d_1ce4_e5b9)
}
