# liburing-rs

A single-threaded Linux `io_uring` foundation for completion-driven applications.
The backend is pure Rust targeting the native Linux `>= 6.16` UAPI (`io_uring_setup`,
`io_uring_enter`, `io_uring_register`, and `futex2` `sys_futex_{wait,wake,requeue,waitv}`)
and `trunkszi/uarch-rs` microarchitectural primitives to operate submission and
completion rings. Building the `liburing` library, the default workspace member,
requires no native library source, C compiler, generated bindings, or shim
library. Building the whole workspace with `cargo build --workspace`, or running
`cargo xtask`, also builds the `xtask` gates. Their `mimalloc` allocator compiles
C source through `libmimalloc-sys` and needs a C compiler.

## Why liburing-rs?

Much of Rust's networking ecosystem is built around `async`/`await`, so using
its I/O libraries often means adopting an asynchronous runtime too. That model
works well for servers handling large numbers of concurrent connections. For a
latency-sensitive client, however, executor scheduling, task queues, and waker
handoffs can add variability between an I/O completion and the business code
that needs to act on it. Controlling that path matters when predictable tail
latency is more valuable than general-purpose task scheduling.

Such clients often need nonblocking I/O without a coroutine state machine around
every operation. `liburing-rs` takes a Proactor approach: submit work to the
kernel, collect completions, and advance application state directly. The I/O
remains nonblocking while the application follows ordinary synchronous control
flow. The caller decides when to submit, harvest, and dispatch work, keeping
completion handling close to the decision it enables.

This fits shared-nothing and thread-per-core designs. Each worker owns its own
`Proactor`, which is `!Send + !Sync`, together with its business state. Neither
has to migrate through a work-stealing scheduler or satisfy the
`Send + Sync + 'static` bounds that some multithreaded task APIs impose. Workers
can process local I/O without cross-thread synchronization; applications still
choose how to communicate between workers when communication is needed.

Keeping that ownership model synchronous also avoids function coloring.
Introducing a runtime-bound dependency into a synchronous stack can force
callers to propagate asynchronous signatures or build bridges between two
execution models. Here, submission and completion dispatch use ordinary
function calls throughout the stack. Breakpoints follow those calls and the
explicit state transitions, without stepping through an executor's scheduling
machinery or compiler-generated coroutine resume paths.

The same explicit structure helps with AI-assisted development. Lifetimes
across `.await`, pinning, future types, and task-transfer bounds can make mixed
synchronous and asynchronous code difficult for both engineers and language
models to reason about. A caller-owned Proactor keeps the relevant state,
operation lifetimes, and completion transitions visible at the API boundary.
That gives human reviewers and coding tools a smaller, clearer set of contracts
to check when building and maintaining low-latency clients.

## Design

- One thread owns each `Proactor`, its bounded submission queue, operation slab,
  and registered resources. Worker state and dispatchers remain caller-owned.
- `CompletionDispatcher` uses generic static dispatch. Completion harvesting
  acknowledges each batch with one completion-queue synchronization. Mutable
  borrows of custom dispatchers forward dispatch, including trait objects.
  Closures infer `ClosureDispatch`; wrappers accepting both forms use a
  `D: CompletionDispatcher<Kind>` bound with an inferred `Kind` parameter.
- `OperationSlab<Meta>` holds generation-checked operation metadata through
  cancellation, multishot receives, and zero-copy send notifications.
- `CompletionSocketIo` submits real receives and sends. Received bytes already
  occupy a kernel-selected buffer when the completion reaches the dispatcher.
- Each `Proactor` is an ordinary owned value confined to its creating thread,
  with `!Send + !Sync` enforced by its type. Applications drive it directly.

## Crates

| Crate | Purpose |
| --- | --- |
| `liburing` | Proactor, operation lifetimes, registered resources, completion socket I/O, and static dispatch. |
| `uring-macros` | `OperationPayloadCodec` derive and validated `define_subsystems!` static routing. |
| `xtask` | Unpublished microarchitecture gates for the hot path, run as `cargo xtask`. |

Source, integration tests, and runnable examples live under
`crates/liburing/{src,tests,examples}/`. Read the crate rustdoc for public
safety and ownership contracts.

Both macros are re-exported by `liburing` and available with the runtime dependency.

## Quick Start

Borrow worker state through a static dispatcher and submit a NOP:

```rust
use std::time::Duration;
use liburing::{OperationId, OperationPayload, Proactor, Result, SubsystemId, UringError};
use liburing::define_subsystems;

define_subsystems! {
    enum Routes { Network = 1, Storage = 2 }
}

struct Worker { counts: [usize; 2] }

fn main() -> Result<()> {
    let mut proactor = Proactor::builder().entries(16).build()?;
    let mut worker = Worker { counts: [0; 2] };
    let subsystem = SubsystemId::new(Routes::Network.id())
        .ok_or(UringError::InvalidSubsystemId(0))?;
    proactor.alloc_sqe(OperationId::pack(subsystem, OperationPayload::new_unchecked(7)))?;
    {
        let mut dispatcher =
            Routes::dispatcher(&mut worker, |route, state, cqe, _| {
                state.counts[usize::from(route.id() - 1)] += 1;
                assert_eq!(cqe.result, 0);
                Ok(())
            });
        proactor.wait_completions(1, Some(Duration::from_secs(1)), &mut dispatcher)?;
        proactor.shutdown_with(&mut dispatcher)?;
    }
    assert_eq!(worker.counts, [1, 0]);
    Ok(())
}
```

The macro's `dispatcher(&mut state, callback)` returns a concrete dispatcher that
implements `CompletionDispatcher`. Every declared route shares the same
exclusive state borrow. The callback receives its enum route, worker state,
completion, and `SubmissionContext`; follow-up SQEs enter bounded staging.
Undeclared routes return `InvalidSubsystemId`. Subsystem zero is internal.

`OperationId` preserves `[8-bit SubsystemId | 56-bit OperationPayload]`. Raw
preparation helpers continue accepting `*mut backend::RawSqe`, a checked 64-byte
Rust SQE layout.
Referenced buffers and descriptors must outlive the operation's final CQE.
The standard `Proactor` and `backend::IoUring` use 64-byte SQEs and 16-byte CQEs.
`backend::ring::NativeRing` exposes compile-time SQE/CQE geometries and the rewind
cursor protocol. Wide operations use its `reserve_wide` interface; standard
proactor preparation rejects wide opcodes before consuming operation capacity.

`prepare_keyed_sqe_with(subsystem, prepare)`, `prepare_keyed_buffer_sqe_with`,
and `prepare_keyed_owned_sqe_with` are available on both `Proactor` and
`SubmissionContext`. They return an `operation_slab::OperationKey` and dispatch
`Completion::operation_id = OperationId::pack(subsystem, key.payload())`.
These paths allocate a slab slot without inserting or deleting a caller identity
in the hash table. Retain the returned key for `cancel_key`; caller-identity
lookup APIs apply to the payload-preserving preparation methods.

## Futex operations (Linux 6.7+)

`ops::futex` prepares `IORING_OP_FUTEX_WAIT`, `IORING_OP_FUTEX_WAKE`, and
`IORING_OP_FUTEX_WAITV`. The helpers, `FutexWaitV` descriptor type, and futex2
constants are also re-exported from `ops` and the crate root.

| Helper | Operands | Successful CQE |
| --- | --- | --- |
| `prep_futex_wait` | Aligned atomic u32 address, expected u64, wake mask, futex2 flags | `0` after wake; a value mismatch reports `-EAGAIN`. |
| `prep_futex_wake` | Aligned atomic u32 address, maximum wake count, wake mask, futex2 flags | Number of waiters woken. |
| `prep_futex_waitv` | Immutable `FutexWaitV` array and count (1..=128) | Zero-based index of an awakened descriptor. |

Use `FUTEX2_SIZE_U32` (`0x02`) for 32-bit words and
`FUTEX_BITSET_MATCH_ANY` for the full u32 wake bitset. `FUTEX2_PRIVATE` (`128`)
selects private keys. These are futex2 modifier flags, distinct from legacy
`FUTEX_WAIT` command bits and SQE submission flags. Shared-memory users, including
two mappings of one memfd, must use shared keys and omit `FUTEX2_PRIVATE`.

For example, an unpublished vector SQE can be prepared without a syscall:

```rust
use std::sync::atomic::AtomicU32;
use liburing::{FutexWaitV, FUTEX2_SIZE_U32, backend::RawSqe, prep_futex_waitv};

let word = AtomicU32::new(0);
let waiters = [FutexWaitV::new()
    .uaddr(word.as_ptr() as u64)
    .val(0)
    .flags(FUTEX2_SIZE_U32)];
let mut sqe = RawSqe::default();
// SAFETY: SQE is initialized and exclusive; operands remain live and nothing is
// published.
unsafe { prep_futex_waitv(&mut sqe, waiters.as_ptr(), 1) };
```

For submission, call a helper inside `Proactor::prepare_sqe_with` or
`SubmissionContext::prepare_sqe_with`. Preparation preserves caller-assigned
`user_data`, SQE `flags`, and `personality`. Retain the descriptor array and every
referenced word/mapping through the wait's final target CQE, including staging,
SQPOLL consumption, and cancellation. A wake CQE or cancellation-control CQE does
not release a separate wait's operands. Publish and observe application state
using the caller's atomic memory-ordering protocol; notification alone supplies
no Rust shared-state synchronization.

Event-driven rings can combine these waits with other operations in their normal
completion loop. Warm `SqPoll` rings can submit futex wakes and harvest their CQEs
without another owner-thread `io_uring_enter`; a sleeping SQ thread still requires
the normal `IORING_SQ_NEED_WAKEUP` handling. Blocking `wait_completions` remains
unavailable in polling modes, and IOPOLL modes reject these non-storage opcodes.
Unsupported kernels report negative CQE results; required kernel tests do not skip
missing capabilities. The [ring progress tests](crates/liburing/tests/ring_progress.rs)
exercise shared/private waits, vector index delivery, and warm SQPOLL enter counts.

For words contended from different cores, `futex2::IsolatedFutexWord` and
`futex2::IsolatedFutexNumaU32` wrap `FutexWord` and `FutexNumaU32` in 128-byte
aligned, 128-byte sized storage, which prevents false sharing between neighbors.
The plain types keep their 4-byte and 8-byte layouts.

The Criterion preparation microbenchmarks include a zero-allocation preflight:

```bash
cargo bench -p liburing --bench uring_hotpath_bench -- \
  prep_futex --sample-size 10
```

## Ring modes

`ProactorMode` is chosen once, when the ring opens.

| Mode | Negotiated setup | Owner loop |
| --- | --- | --- |
| `EventDriven(EventDrivenConfig)` | `SINGLE_ISSUER\|COOP_TASKRUN\|DEFER_TASKRUN\|TASKRUN_FLAG`, then `SI\|COOP\|TASKRUN_FLAG`, then `COOP\|TASKRUN_FLAG`, then none | `wait_completions` blocks in the kernel. `no_iowait` skips iowait accounting on Linux 6.15+. `batch_wait_usec` coalesces wakeups on Linux 6.12+. |
| `SqPoll(SqPollConfig)` | `SQPOLL\|SQ_AFF\|SINGLE_ISSUER` only | Spin on `tick`. Kernel thread `iou-sqp-<pid>` consumes SQEs. |
| `IoPoll` | `IOPOLL\|SINGLE_ISSUER\|DEFER_TASKRUN\|TASKRUN_FLAG`, then `IOPOLL\|SINGLE_ISSUER`, then `IOPOLL` | Spin on `tick` for polled `O_DIRECT` reads and writes. |
| `SqPollIoPoll(SqPollConfig)` | `SQPOLL\|SQ_AFF\|IOPOLL\|SINGLE_ISSUER` only | The SQ thread submits and reaps polled block I/O. |

Caller `setup_flags` may add only `CLAMP`, `SUBMIT_ALL`, and `NO_SQARRAY`. The mode
owns the polling and task-run bits. Polling modes require `enable_optimizations`.
SQPOLL modes do not fall back to another mode. Each attempt tries
`SUBMIT_ALL|NO_SQARRAY` first. A successful ring must advertise `EXT_ARG` and
`NODROP`. A `SqPoll` ring must also advertise `SQPOLL_NONFIXED`.

Pin the owner thread to one CPU and set `SqPollConfig::thread_cpu` to a different
CPU. Construction fails when the owner's allowed set is exactly that SQ CPU. The
library does not change the owner's affinity.

The example and benchmark select the first two CPUs in the calling thread's
allowed affinity mask, pin the owner to the first, and place the SQ thread on the
second. An RAII guard restores the original mask. They report a clear error when
fewer than two CPUs are allowed. The library leaves owner affinity to the caller.

| Method | `EventDriven` | `SqPoll` | `IoPoll` | `SqPollIoPoll` |
| --- | --- | --- | --- | --- |
| `submit()` | Publish bounded batches and enter to flush SQEs until blocked. | Publish one bounded pass; wake the SQ thread if needed. | Publish bounded batches and enter with `GETEVENTS` to submit and poll block I/O. | Publish one bounded pass; the SQ thread submits and polls block I/O. |
| `poll_completions()` | Flush flagged task work/overflow and harvest a CQ batch. | Harvest a CQ batch; service flagged task work/overflow. | Enter with `GETEVENTS` when pending I/O has no ready CQE, then harvest. | Harvest a CQ batch while the SQ thread polls; service flagged work/overflow. |
| `wait_completions()` | Publish, wait in the kernel as requested, and harvest. | Only `(0, None)` is allowed and delegates to `tick()`. | Only `(0, None)` is allowed and delegates to `tick()`. | Only `(0, None)` is allowed and delegates to `tick()`. |
| `tick()` | Submit, then harvest one bounded CQ batch. | Publish/wake as needed, then harvest. | Submit and poll pending block I/O, then harvest. | Publish/wake as needed, then harvest while the SQ thread polls. |

In every mode, `submit()` returns the count of SQEs newly published from staging
into the SQ ring during that call. Kernel consumption and previously published
SQEs do not contribute to this count. `EINTR`, `EAGAIN`, and `EBUSY` from
`io_uring_enter` preserve `Ok(published)` and pending SQ entries. They do not
trigger an error-retry loop: bounded batching continues only with visible SQ-head
progress; otherwise flushing is deferred to a later `submit()`, `tick()`, or
eligible wait. An SQ thread reads descriptors and operand bytes after publication,
so those operands remain alive until their terminal CQEs.

`poll_completions()` advances kernel completion work without submitting pending
application SQEs on owner-driven rings. After harvesting, it publishes staging,
including callback follow-up SQEs, in all four modes. In `SqPoll` and
`SqPollIoPoll`, publication also wakes a sleeping SQ thread as needed. In
`EventDriven` and `IoPoll`, call `submit()`, `tick()`, or an eligible wait to flush
those published follow-ups. `DEFER_TASKRUN` is paired with `TASKRUN_FLAG` so
flagged deferred work and CQ overflow are flushed before harvesting.

Calling `wait_completions(min_complete, timeout, ...)` in any busy-polling mode
with `min_complete > 0` or `timeout.is_some()` returns
`Err(UringError::BlockingWaitUnavailable { mode })` before publication or dispatch.
`wait_completions(0, None, ...)` performs a nonblocking tick in every mode.

A fully idle `tick()` performs zero syscalls in `EventDriven` and `SqPoll`
(and in both IOPOLL modes), with no SQ-tail store or `SeqCst` fence. Pending
kernel work or overflow can require an enter even with empty staging. In `IoPoll`,
when `operation_count() > 0`, the CQ is empty, and no SQE needs submission, `tick()`
issues `io_uring_enter(0, 0, IORING_ENTER_GETEVENTS)` to poll the block driver's
completion queues. Private drive strategies are `Interrupt`, `SqThread`, and
`SyscallPoll` for event-driven, SQ-thread, and owner-polled modes respectively.

`OpcodeSet::IOPOLL` admits NOP and polled read/write opcodes. `IoPoll` and
`SqPollIoPoll` reject sockets, timers, and cancellation. An `IOPOLL` ring and a
successful NOP establish ring support; actual `O_DIRECT` reads and writes also
require hardware poll queues on the backing block device and filesystem support.
For NVMe, enable queues with `nvme.poll_queues=N` and check
`/sys/block/<dev>/queue/io_poll == 1`. Without that support, real I/O can complete
with `-EOPNOTSUPP` even though ring setup and NOP succeed.

An unallocated sparse-file hole can take a kernel zero-fill shortcut and does
not verify device polling. `DirectFile::supports_polled_io()` checks the backing
queue's advertised `io_poll` capability through sysfs, using `st_rdev` for raw
block devices and the filesystem's `st_dev` for regular files. Qualify the
complete path with a real preallocated, initialized `O_DIRECT` polled read on the
target device.
Construction checks `O_DIRECT` and alignment; advertised capability alone does
not prove that a specific filesystem/device read succeeds.

`pending_cancel_count()` counts target-cancel acknowledgments still outstanding.
`is_idle()` requires empty staging, no application operations, no target-cancel
acknowledgments, and no outstanding shutdown-cancel request. `remaining_capacity()`
counts staging credit and reusable slab slots; exhausted generations give no credit.

## Operation and Buffer Ownership

`OperationSlab<Meta>` preallocates a fixed number of slots. `OperationKey`
encodes a 24-bit slot and a 32-bit generation in the 56-bit payload.
`available()` excludes both occupied and permanently retired slots. Slot
generations never wrap back to a previously valid key. Completion marks a slot
terminal; explicit removal retires its metadata and permits reuse.

Cancellation changes the target state to `Canceling`. The cancel request and
its target have independent completions: a cancel acknowledgement cannot release
the target's memory. A zero-copy send can enter `AwaitingZeroCopyNotification`
after its main completion and remains retained until the required notification.
Multishot operations remain live while the kernel sets the continuation flag.

`Proactor` owns configured fixed buffers, fixed-file registrations, and provided
buffer groups. `CompletionSocketIo` retains socket descriptors and fixed send
memory through their final completions. `ReceiveMode::Once` and `Multishot` use
buffer selection; `SocketEvent::Received` delivers a `BufferLease` whose drop
returns its buffer. Send events distinguish bytes sent from zero-copy memory
release. Applications handle partial sends and retry depleted receives after
leases return. Completion dispatchers use `receive_with_context` and
`send_with_context` to stage follow-up socket work through `SubmissionContext`
after returning any selected receive lease. `BufferRing` and
`BufferLease` are also exported from the crate root.

`Proactor::fixed_files` and `Proactor::fixed_files_mut` borrow the descriptor
table created by `configure_fixed_files`, for lookups and updates respectively.
`SubmissionContext::fixed_files` gives completion callbacks shared access to the
same table. Each returns an error when no table is configured.

`FixedBufferPool::new(ring, buffer_count, buffer_len)` provides 4096-byte-aligned
storage for direct I/O. `FixedBufferPool::with_alignment(ring, buffer_count,
buffer_len, alignment)` selects an explicit power-of-two alignment. The raw `ring`
argument is a live `*mut IoUring` and both constructors are unsafe: keep the ring
open until the pool is unregistered or its last pool or handle owner drops.
`Proactor::configure_direct_buffers(count, buffer_len, alignment)` registers
an aligned proactor-owned pool and returns `Result<()>`.

`DirectFile::open(path: &Path, access: DirectAccess) -> Result<DirectFile>` accepts
`DirectAccess::ReadOnly` or `DirectAccess::ReadWrite`.
`DirectFile::from_owned_fd(fd: OwnedFd) -> Result<DirectFile>` takes an existing
descriptor. Both constructors validate `O_DIRECT` and query direct-I/O alignment.
`read_fixed` and `write_fixed` retain the descriptor and in-flight buffer through
its terminal completion; their `_with_context` variants stage callback follow-ups.
Buffers, lengths, and offsets must meet file alignment.

When an operation that owns a fixed buffer reaches its terminal completion, the
callback can call `SubmissionContext::take_completed_buffer()` to take the
`FixedBufferHandle`, for example to read the bytes of a finished `read_fixed`.
The first call returns the handle and later calls return `None`. A handle that is
not taken returns to its pool after the callback. `CompletionSocketIo` returns its
own send buffers this way before it delivers the final send event.

Raw `ops::fs` helpers are
`prep_read`, `prep_write`, `prep_readv`, `prep_writev`, `prep_read_fixed`,
`prep_write_fixed`, `prep_readv_fixed`, and `prep_writev_fixed`; callers retain
all raw pointer operands and vector descriptors through the final completion.
The scalar helpers `prep_read`, `prep_write`, `prep_read_fixed`, and
`prep_write_fixed` take `len: u32`; convert larger host lengths with
`u32::try_from` before preparation. `DirectFile` performs that checked conversion.
For `prep_readv_fixed` and `prep_writev_fixed`, the iovec descriptor array may live
in ordinary user memory. Keep it readable and immutable through kernel
submission, which can occur after `submit()` returns under SQPOLL; retaining it
through the final CQE is sufficient. Each described payload range must lie within
the one registered buffer at `buf_index`. Those ranges remain valid through the
final CQE, exclusively writable for reads and readable/immutable for writes.

Fixed-buffer checkout and return use a preallocated stack of slot IDs with
`Cell` state; they allocate no storage and perform no runtime borrow checking.

Raw pool APIs expose additional lifetime obligations. In particular,
`Proactor::fixed_buffers` is unsafe: submit its buffers through that proactor's
tracked preparation API, or retain them through final completion. A checked-out
handle may outlive the proactor and keeps the underlying storage alive, but it
can no longer be submitted to the closed ring. Follow each method's safety
contract when managing registration or raw DMA directly.

`shutdown_with(&mut dispatcher)` delivers teardown completions through caller-owned
state; `shutdown()` discards business completions. Both discard unpublished
staging locally with synthetic `-ECANCELED` completions and zero callback staging
credit. Published targets drain naturally in IOPOLL modes; `EventDriven` and
`SqPoll` issue one global cancellation request across retries. All ready CQEs are
drained regardless of the normal batch limit.

The default consecutive stall budget is 320ms for `EventDriven` and `SqPoll`, and
5s for `IoPoll` and `SqPollIoPoll`. `shutdown_stall_timeout` overrides it; every
harvested CQE resets the stall timer. `IoPoll` retries unconsumed SQ entries and
uses user-space `spin_loop()` after polling. The other three modes use internal
`kernel_wait_private` waits of 10ms per idle pass. This is a no-progress budget,
not a bound on total teardown time while completions keep arriving.

If the kernel/device stops completing targets for the configured budget,
`shutdown()` returns `Err(UringError::Wait(libc::ETIMEDOUT))`. Pending operation
metadata, DMA buffers, and retained descriptors remain owned for a safe retry.
If all work has drained but fixed-buffer handles are still checked out,
`shutdown()` fails with `EBUSY` and keeps the ring open; return the handles and
retry.

`Drop` invokes `shutdown()` on the owner thread and can spend the same stall
budget. When that fails only because the application still holds checked-out
handles, `Drop` unregisters the kernel buffers and releases the ring and its
resources normally; the handles keep their storage alive. When draining failed,
or a buffer is still in flight or quarantined, it intentionally leaks the
resource and operation owners rather than free memory the kernel may still
access. An unconfirmed cancellation never permits DMA reuse.

Shared kernel ring cursors and provided-buffer ring tails use per-word atomic
accesses (`AtomicU32::from_ptr` and `AtomicU16::from_ptr`) with `Ordering::Release`
tail stores and `Ordering::Acquire` head/tail loads, keeping initialized
descriptors visible to the kernel before it observes the tail. In `SqPoll` and
`SqPollIoPoll`, a mandatory `core::sync::atomic::fence(Ordering::SeqCst)` orders
a non-empty SQ tail publish before the `IORING_SQ_NEED_WAKEUP` flags load.

## Examples

Examples use real kernel I/O and local sockets or descriptors, check results,
print a summary, and exit. Required kernel capabilities fail visibly.

| Example | Demonstrates |
| --- | --- |
| `proactor_subsystems` | Shared worker routing, callback staging, and shutdown through caller-owned state. |
| `fixed_files_and_buffer_ring_tcp_echo` | Fixed-file growth, direct close, fixed sends, and multishot receive buffer recovery. |
| `completion_socket_io` | TCP and Unix receive/send completions, zero-copy release, and socket close. |
| `proactor_modes` | Event-driven blocking wait, warm SQPOLL NOPs with no additional enters, five drive counters, affinity selection, and IOPOLL shutdown. |

```bash
cargo run -p liburing --example proactor_subsystems
cargo run -p liburing --example fixed_files_and_buffer_ring_tcp_echo
cargo run -p liburing --example completion_socket_io
cargo run -p liburing --example proactor_modes
```

## Build and Test

Requires Linux with permitted `io_uring`, the pinned Rust toolchain, and kernel
support for the operations being exercised. The crate exposes one pure Rust backend.

```bash
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
```

CI runs on a self-hosted runner labeled `[self-hosted, Linux, X64, liburing-rs]`
and skips pull requests from forks. It executes the format, Clippy, test, and
rustdoc checks above, then `cargo xtask verify`. Review dependencies, source
vocabulary, ASCII text, and authored file sizes when changing the source.
Generated lockfiles retain Cargo's native format and are exempt from the
800-line authored-file bound. Macro rejection cases compile as rustdoc examples
and as `trybuild` cases under `crates/uring-macros/tests/ui/`, whose `.stderr`
snapshots pin each diagnostic and its location. Tests cover routing,
cancellation ordering, buffer lifetime, socket I/O, bounded control queues, and
shutdown against real kernel rings.

### Microarchitecture gates

| Tier | Command | Checks |
| --- | --- | --- |
| 1 | `cargo xtask verify` | Banned syntax, register passing, LLVM IR, native instructions, code size, and modeled throughput for x86-64, x86-64-v3, and x86-64-v4. |
| 2 | `cargo xtask gem5-gate` | Linear cost growth, mispredictions, and memory-order violations on simulated Zen 4 and Zen 5 cores. |
| 2 | `cargo xtask pmu-gate` | Mispredictions and bad-speculation slots on one pinned core of an AMD host. |

Tier 1 inspects generated code without running it and needs `ast-grep` plus LLVM
tools of the same major version as `rustc`; set `UARCH_LLVM_BIN_DIR` when they are
outside `PATH`. Tier 2 measures: `gem5-gate` needs `gem5.opt` in `PATH` or
`UARCH_GEM5_BIN`, and `pmu-gate` needs `AMDuProfPcm` with counter access. Both
accept `--probe <name>`. A gate that cannot measure fails.
