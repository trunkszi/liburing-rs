# liburing-rs agent guide

Thread-confined io_uring proactor for Linux in Rust 2024. The caller drives
every ring; the crates start no threads and use no async runtime.

## Directory ownership

| Path | Owns |
|---|---|
| `crates/liburing/src/backend/`, `ops/`, `futex2/` | Kernel ABI, ring mapping, SQE encoding |
| `crates/liburing/src/` (other modules) | Proactor, operation slab, buffers, files, socket I/O |
| `crates/liburing/tests/` | Behavior tests, named after the module they cover |
| `crates/uring-macros/` | Payload codec derive, `define_subsystems!`, compile-time diagnostics |
| `xtask/` | Microarchitecture gates and the probes they audit |

Dependencies point from the proactor layer to the kernel layer. `uring-macros`
expansions name the runtime crate as the caller's manifest does, so they also
work under a renamed dependency.

## Code rules

- Wait by driving the ring. Async runtimes, locks and blocking channels stay out
  of every crate; `deny.toml` lists the banned packages.
- Return typed errors from `src/`. `unwrap` and `expect` belong in tests.
- Give every `unsafe` block a `// SAFETY:` proof and every `unsafe fn` a
  `# Safety` contract.
- Declare dependencies in the root manifest as one-line tables with
  `default-features = false`; members enable the features they use.
- Bind `mimalloc::MiMalloc` as the global allocator in every shipped binary.
- Keep a source file at or below 650 lines when adding to it.

## Test execution policy

Build and test only what a change reaches. CI runs the whole workspace.

| Changed | Run |
|---|---|
| One `liburing` module | `cargo test -p liburing --locked --test <name>` |
| `uring-macros` | `cargo test -p uring-macros --locked`, then `cargo test -p liburing --locked --test macros_test --test static_dispatch_test` |
| `xtask` | `cargo test -p xtask --locked` |
| Any of these | `cargo clippy -p <package> --locked -- -D warnings` for the changed package |

Tests run one at a time (`.cargo/config.toml`) because they account for
process-wide ring resources. After an intended change to a macro diagnostic,
regenerate the snapshots with `TRYBUILD=overwrite` and review each new span.

## Microarchitecture rules

Hot paths use `uarch` primitives: `#[hot_inline]` on leaves, `#[cold_sink]` on
error constructors, `bitword!` for packed state, `PowerOfTwo` or `FastDivisor`
instead of division. Predictable guards stay branches with weights;
data-dependent choices become `cmov`.

| When | Run |
|---|---|
| A hot-path symbol, layout or build option changed | `cargo xtask verify` |
| A performance claim or regression is at stake | `cargo xtask gem5-gate` and `cargo xtask pmu-gate` |

- `verify` covers `abi-check`, `ir-check`, `asm-check`, `size-report` and
  `mca-gate` for x86-64, x86-64-v3 and x86-64-v4. It needs `ast-grep` and LLVM
  tools of the same major version as `rustc`; set `UARCH_LLVM_BIN_DIR` when they
  are outside `PATH`.
- `gem5-gate` needs `gem5.opt` in `PATH` or `UARCH_GEM5_BIN`. `pmu-gate` needs an
  AMD host with `AMDuProfPcm` and counter access. Both take `--probe <name>`.
- A gate that cannot measure fails. Report it as not run.
- A new hot-path operation gets a row in `xtask/src/probes.rs`: an exported
  probe, its budgets, and an arithmetic model that does not call `liburing`.
  Raise a budget only with the instruction-level reason in a comment.
