# liburing qualification

This workspace tests `liburing` against the kernel, a formal memory model and
other runtimes. It has its own Cargo workspace and lock files, so the library's
build, dependencies and CI do not depend on it.

## Run it

Use Linux on x86-64 with the headers of the running kernel, Python 3.12 or
later, a nightly Rust toolchain and liburing 2.5 or later. Run the commands
from the repository root.

```bash
# Which tools and kernel interfaces are usable here?
python3 -B qualification/scripts/prepare_host.py --check

# Everything, with short budgets
python3 -B qualification/scripts/run.py --suite all --mode quick --prepare \
  --strict-tools --out-dir qualification/out/quick

# One suite
python3 -B qualification/scripts/run.py --suite model --out-dir qualification/out/model

# Compare the paced results with those of the C++ runtime
python3 -B qualification/scripts/compare_cross_lang.py \
  --rust qualification/out/quick/results.jsonl \
  --cpp path/to/uring/results.jsonl \
  --out qualification/out/compare.md
```

A run exits with 0 only when every selected case produced an acceptable result.
It holds a host-wide lock, because parallel runs would disturb each other's
timing.

## Suites

| Suite | Question |
| :--- | :--- |
| `model` | Do the ring, buffer and futex protocols hold on x86-64 and AArch64? |
| `ub_dma` | Can the kernel or a stale reference touch memory that was released? |
| `stress` | Do tiny rings, signals and failing system calls lose or leak work? |
| `fuzz` | Does the ABI match the kernel, and does hostile input break an invariant? |
| `paced` | How do tail latencies compare with C liburing and `epoll` at a fixed rate? |
| `soak` | Is there false sharing, or growth under long mixed traffic? |

Each suite has one negative control: a deliberate defect that the suite must
catch.

## Read the results

The output directory holds `results.jsonl` with one row per case and engine,
`summary.json` with the verdict and every reason for a failure, and `logs/`
with the command and output behind each row.

| Status | Effect on the run |
| :--- | :--- |
| `PASS` | Accepted |
| `NEG_CAUGHT` | Accepted, and required for a negative control |
| `FAIL` | Fails |
| `UNAVAILABLE` | Fails with `--strict-tools`, and always for a negative control |
| `UNSUPPORTED_KERNEL_FEATURE` | Accepted only for the cases that list it |
| `SKIPPED_SINGLE_NUMA` | Accepted only for the cross-NUMA case |

A missing, repeated or unknown row also fails the run. The cases, their
accepted statuses and their budgets are in
[`specs/matrix.json`](specs/matrix.json), and the row format is in
[`specs/result_schema.json`](specs/result_schema.json).

## What the models prove

Loom can only explore code written with its own atomics. The Loom tests
therefore restate each protocol; they do not instrument `liburing`. A pass
means that the protocol is sound, not that the library implements it. The other
suites check the library itself.

The `herd7` tests describe the same protocols as machine instructions. Each
positive test asks for an outcome that must never occur. The negative control
removes one barrier, and the outcome becomes possible.

## Shared files

The C++ runtime `uring` keeps the same qualification contract. The files listed
in [`specs/SHA256SUMS`](specs/SHA256SUMS) are byte-identical in both
repositories, and every run checks them first:

```bash
cd qualification && sha256sum -c specs/SHA256SUMS
```

Two of them are C programs:

- `fuzz/abi_oracle_c.c` prints the UAPI layout of the running kernel's headers.
  The copy in `/usr/include` can be older, so it is never used as a fallback.
- `stress/csrc/interposer.c` counts or fails system calls, including inline
  ones, in an unmodified program. Its header comment lists the settings.
  Preload it into the measured program itself, not into a launcher such as
  `taskset`.
