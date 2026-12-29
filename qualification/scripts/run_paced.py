"""Open-loop latency comparison of liburing-rs, the C liburing and epoll.

Every measurement is one process of `paced_bench`. Latency and allocations come from one run and
system calls from another, because the interposer turns each counted call into a signal delivery.
Allocations are those of the Rust allocator. The C driver calls malloc only while it opens a ring.
"""
import json
import os
import statistics
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

import ledger
import prepare_host

SUITE_NAME = "paced"
NEGATIVE = "neg_paced_alloc_or_syscall"
BASELINE = "liburing-c"
# The file system allows direct reads to every engine or to none.
SHARED_FEATURE = "paced_direct_fixed_io"
PERCENTILES = ("p50_ns", "p99_ns", "p999_ns", "p9999_ns")
# `io_uring_enter` is how a ring works, so it is reported but not forbidden.
FORBIDDEN_CALLS = ("io_uring_setup", "io_uring_register", "mmap", "fcntl")
COUNTING_S = 1


# --- build ------------------------------------------------------------------------------------

def target_dir() -> Path:
    return Path(os.environ.get("CARGO_TARGET_DIR", ledger.ROOT / "target")).resolve()


def scratch_dir() -> Path:
    """Directory on the file system of the build tree, for compilers and direct I/O files."""
    path = target_dir() / "tmp"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _require(result: ledger.CommandResult) -> None:
    if result.returncode != 0 or result.timed_out:
        raise RuntimeError(f"`{result.command}` failed, see {result.log_path}")


def build_binaries(ctx: ledger.RunContext, package: str, names: Iterable[str]) -> dict[str, Path]:
    """Build release binaries of one package and return their paths."""
    names = list(names)
    selected = [argument for name in names for argument in ("--bin", name)]
    env = {"TMPDIR": str(scratch_dir()),
           "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "4")}
    _require(ctx.run(["cargo", "build", "--release", "--locked", "-p", package, *selected],
                     f"{package}-build", 1800, env=env))
    return {name: target_dir() / "release" / name for name in names}


def build_interposer(ctx: ledger.RunContext) -> Path:
    library = target_dir() / "paced" / "libqual_interposer.so"
    library.parent.mkdir(parents=True, exist_ok=True)
    _require(ctx.run(["cc", "-shared", "-fPIC", "-O2", ledger.ROOT / "stress/csrc/interposer.c",
                      "-o", library], "paced-interposer-build", 120,
                     env={"TMPDIR": str(scratch_dir())}))
    return library


# --- placement --------------------------------------------------------------------------------

def _siblings(cpu: int, sysfs: Path = prepare_host.SYSFS) -> set[int]:
    path = sysfs / f"cpu/cpu{cpu}/topology/thread_siblings_list"
    return set(prepare_host.parse_cpu_list(path.read_text()))


def distinct_cores(domain: Iterable[int], siblings=_siblings) -> list[int]:
    """One CPU for every physical core of an L3 domain."""
    chosen, covered = [], set()
    for cpu in domain:
        if cpu not in covered:
            chosen.append(cpu)
            covered |= siblings(cpu)
    return chosen


def choose_pairs(topology: Mapping, siblings=_siblings) -> dict[str, tuple[int, int] | None]:
    """Pick two cores that share an L3, two that do not, and two on different NUMA nodes.

    A missing relation is None.
    """
    domains = topology["l3_domains"]
    first, *shared = distinct_cores(domains[0], siblings)
    apart = [domain[0] for domain in domains[1:]]
    remote = [node[0] for node in topology["numa_nodes"] if first not in node]
    return {name: (first, others[0]) if others else None
            for name, others in (("same_ccx", shared), ("cross_ccx", apart),
                                 ("cross_numa", remote))}


def placement(case_id: str, pairs: Mapping) -> tuple[int, int] | None:
    if case_id.endswith("cross_numa"):
        # Without a second node the probe itself establishes that and reports the skip.
        return pairs["cross_numa"] or pairs["same_ccx"]
    return pairs["cross_ccx" if case_id.endswith("cross_ccx") else "same_ccx"]


# --- verdict of the measurements --------------------------------------------------------------

def violations(steady_allocs: int, steady_extra_syscalls: int) -> list[str]:
    """What breaks the steady-state contract. Positive and negative cases use this one gate."""
    found = []
    if steady_allocs > 0:
        found.append(f"{steady_allocs} heap allocations in the steady state")
    if steady_extra_syscalls > 0:
        found.append(f"{steady_extra_syscalls} setup, register, mmap or fcntl calls "
                     "in the steady state")
    return found


def leg_order(engines: Iterable[str], rounds: int) -> list[str]:
    """ABBA order for any number of engines, so that slow drift hits all of them equally."""
    engines = list(engines)
    return (engines + engines[::-1]) * rounds


def summarize(legs: list[Mapping]) -> dict:
    """Combine the legs of one engine. The maximum stays a maximum; the rest are medians."""
    summary = {name: round(statistics.median(leg[name] for leg in legs)) for name in PERCENTILES}
    summary["max_ns"] = max(leg["max_ns"] for leg in legs)
    summary["throughput_ops_s"] = statistics.median(leg["throughput_ops_s"] for leg in legs)
    summary["steady_allocs"] = sum(leg["steady_allocs"] for leg in legs)
    return summary


def paired_ratios(legs: list[Mapping], baseline: list[Mapping]) -> dict:
    """Median over the ABBA pairs of this engine's percentile over the baseline's."""
    return {name: round(statistics.median(leg[name] / other[name] for leg, other
                                          in zip(legs, baseline, strict=True)), 3)
            for name in ("p50_ns", "p99_ns", "p999_ns")}


# --- measurements -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Leg:
    """One process of the benchmark. `failure` is set when its outcome cannot be used."""

    status: str
    metrics: Mapping
    result: ledger.CommandResult
    failure: str | None = None
    calls: Mapping[str, int] | None = None

    @property
    def extra_syscalls(self) -> int:
        return sum(self.calls[name] for name in FORBIDDEN_CALLS)


def _read_calls(path: Path) -> dict[str, int]:
    """Totals of the interposer. It writes them at exit, so an empty file means no evidence."""
    calls = json.loads(path.read_text())
    missing = [name for name in (*FORBIDDEN_CALLS, "io_uring_enter")
               if not isinstance(calls.get(name), int)]
    if missing:
        raise ValueError(f"no count of {', '.join(missing)}")
    return calls


class Bench:
    """Runs `paced_bench` for one case."""

    def __init__(self, ctx: ledger.RunContext, binary: Path, interposer: Path, case_id: str,
                 cpus: tuple[int, int], workload: str | None = None):
        self.ctx = ctx
        self.binary = binary
        self.interposer = interposer
        self.case_id = case_id
        self.cpus = cpus
        self.workload = workload or case_id
        self.budget = ctx.budget(case_id)

    def leg(self, engine: str, label: str, counting: bool = False,
            extra: Iterable[str] = ()) -> Leg:
        name = f"{self.case_id}-{engine}-{label}"
        outcome_path = self.ctx.out_dir / "outcomes" / f"{name}.jsonl"
        calls_path = outcome_path.with_suffix(".calls.json")
        outcome_path.parent.mkdir(parents=True, exist_ok=True)
        for path in (outcome_path, calls_path):
            path.unlink(missing_ok=True)
        command = [self.binary, "--workload", self.workload, "--engine", engine,
                   "--rate", self.budget["rate_ops_s"], "--warmup-s", self.budget["warmup_s"],
                   "--duration-s", COUNTING_S if counting else self.budget["duration_s"],
                   "--cpu-a", self.cpus[0], "--cpu-b", self.cpus[1],
                   "--io-dir", scratch_dir(), "--out", outcome_path, *extra]
        if counting:
            result = self.ctx.run([*command, "--count-syscalls"], name, self.budget["timeout_s"],
                                  env={"QUAL_SYSCALL_COUNT_FILE": str(calls_path)},
                                  preload=self.interposer)
        else:
            result = self.ctx.run(command, name, self.budget["timeout_s"])
        if result.timed_out or result.returncode != 0:
            ending = "timed out" if result.timed_out else f"exited with {result.returncode}"
            detail = (result.stderr.strip().splitlines() or ["no message"])[-1]
            return Leg("FAIL", {}, result, f"{engine} {label} {ending}: {detail}")
        try:
            outcome = json.loads(outcome_path.read_text())
            if (outcome["engine"], outcome["case_id"]) != (engine, self.workload):
                raise ValueError("the outcome belongs to another run")
            calls = _read_calls(calls_path) if counting else None
            return Leg(outcome["status"], outcome["metrics"], result, calls=calls)
        except (OSError, ValueError, KeyError) as error:
            return Leg("FAIL", {}, result, f"{engine} {label} left no usable outcome: {error}")


def compare_engines(bench: Bench) -> list[dict]:
    """Measure every engine of a positive case and build one row for each."""
    engines = bench.ctx.case(bench.case_id).engines
    legs = {engine: [] for engine in engines}
    for engine in leg_order(engines, bench.budget["abba_rounds"]):
        legs[engine].append(bench.leg(engine, f"leg{len(legs[engine]) + 1}"))
    counted = {engine: bench.leg(engine, "syscalls", counting=True) for engine in engines}
    comparable = all(leg.status == "PASS" for leg in legs.get(BASELINE, []))
    rows = [_engine_row(bench, engine, legs[engine], counted[engine],
                        legs[BASELINE] if comparable and engine != BASELINE else None)
            for engine in engines]
    return reject_lone_refusals(rows) if bench.case_id == SHARED_FEATURE else rows


def reject_lone_refusals(rows: list[dict]) -> list[dict]:
    """Fail an engine that calls a feature unsupported while another engine used it."""
    working = [row["engine"] for row in rows if row["status"] == "PASS"]
    if not working:
        return rows
    judged = []
    for row in rows:
        if row["status"] == "UNSUPPORTED_KERNEL_FEATURE":
            reason = (f"reported as unsupported although {' and '.join(working)} passed: "
                      f"{row['metrics']['reason']}")
            row = {**row, "status": "FAIL", "metrics": {**row["metrics"], "reason": reason}}
            ledger.validate_row(row)
        judged.append(row)
    return judged


def _engine_row(bench: Bench, engine: str, legs: list[Leg], counted: Leg,
                baseline: list[Leg] | None) -> dict:
    every = [*legs, counted]
    elapsed_ms = sum(leg.result.elapsed_ms for leg in every)

    def row(status: str, metrics: Mapping) -> dict:
        logs = [leg.result.log_path for leg in every]
        return bench.ctx.row(bench.case_id, status, {**metrics, "logs": logs}, legs[0].result,
                             engine=engine, elapsed_ms=elapsed_ms)

    failures = [leg.failure for leg in every if leg.failure]
    if failures:
        return row("FAIL", {"reason": "; ".join(failures)})
    statuses = {leg.status for leg in every}
    if len(statuses) != 1:
        return row("FAIL", {"reason": f"the legs disagree: {sorted(statuses)}"})
    if statuses != {"PASS"}:
        return row(statuses.pop(), legs[0].metrics)

    measured = [leg.metrics for leg in legs]
    metrics = {
        **summarize(measured),
        "steady_extra_syscalls": counted.extra_syscalls,
        "ring_enter_calls": counted.calls["io_uring_enter"],
        "counted_operations": counted.metrics["operations"],
        "offered_ops_s": measured[0]["offered_ops_s"],
        "mechanism": measured[0]["mechanism"],
        "cpus": measured[0]["cpus"],
        "legs": [{name: leg[name] for name in (*PERCENTILES, "max_ns", "throughput_ops_s")}
                 for leg in measured],
    }
    if "unmatched_configuration" in measured[0]:
        metrics["unmatched_configuration"] = measured[0]["unmatched_configuration"]
    direct = [leg["futex2_syscalls"] for leg in measured if "futex2_syscalls" in leg]
    if direct:
        metrics["futex2_syscalls"] = summarize(direct)
        metrics["steady_allocs"] += metrics["futex2_syscalls"]["steady_allocs"]
    if baseline:
        metrics["ratio_to_liburing_c"] = paired_ratios(measured,
                                                       [leg.metrics for leg in baseline])
    broken = violations(metrics["steady_allocs"], metrics["steady_extra_syscalls"])
    if broken:
        return row("FAIL", {**metrics, "reason": "; ".join(broken)})
    return row("PASS", metrics)


def catch_violations(bench: Bench) -> dict:
    """Commit one violation of each kind and require the gate to report both."""
    allocating = bench.leg(ledger.ENGINE, "allocation", extra=["--neg-inject-alloc"])
    calling = bench.leg(ledger.ENGINE, "syscall", counting=True, extra=["--neg-inject-syscall"])
    legs = (allocating, calling)
    elapsed_ms = sum(leg.result.elapsed_ms for leg in legs)

    def row(status: str, metrics: Mapping) -> dict:
        logs = [leg.result.log_path for leg in legs]
        return bench.ctx.row(bench.case_id, status, {**metrics, "logs": logs}, allocating.result,
                             elapsed_ms=elapsed_ms)

    failures = [leg.failure or f"unexpected {leg.status}" for leg in legs
                if leg.status != "PASS"]
    if failures:
        return row("FAIL", {"reason": "; ".join(failures)})
    metrics = {**summarize([allocating.metrics]),
               "steady_extra_syscalls": calling.extra_syscalls}
    missed = [name for name, found in (
        ("the heap allocation", violations(metrics["steady_allocs"], 0)),
        ("the fcntl call", violations(0, metrics["steady_extra_syscalls"]))) if not found]
    if missed:
        return row("FAIL", {**metrics, "reason": f"the gate missed {' and '.join(missed)}"})
    return row("NEG_CAUGHT", metrics)


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    binary = build_binaries(ctx, "qual-paced", ["paced_bench"])["paced_bench"]
    interposer = build_interposer(ctx)
    pairs = choose_pairs(prepare_host.topology())
    rows = []
    for case in ctx.matrix[SUITE_NAME]:
        cpus = placement(case.case_id, pairs)
        if cpus is None:
            rows += [ctx.row(case.case_id, "UNAVAILABLE",
                             {"reason": "the host has no two cores in this relation"},
                             engine=engine) for engine in case.engines]
        elif case.negative_control:
            rows.append(catch_violations(Bench(ctx, binary, interposer, case.case_id, cpus,
                                               workload="paced_nop_event_driven")))
        else:
            rows += compare_engines(Bench(ctx, binary, interposer, case.case_id, cpus))
    return rows


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
