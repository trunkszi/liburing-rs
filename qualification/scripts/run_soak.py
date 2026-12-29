"""Cache-line contention audit and mixed long-running traffic with a leak gate."""
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import ledger
import prepare_host
from run_paced import build_binaries, distinct_cores, scratch_dir

SUITE_NAME = "soak"
CONTENTION = "soak_c2c_hitm"
MIXED = "soak_mixed_stream"
NEGATIVE = "neg_ring_fd_or_mmap_leak"
# Size of `IsolatedFutexWord`: two lines, because the L2 prefetcher fetches them in pairs.
ISOLATED_BYTES = 128
NEGATIVE_CYCLE_S = 0.1
# A ring descriptor, a ring mapping and an ordinary mapping.
LEAKS = ("fd", "mmap", "anon")


# --- perf c2c ---------------------------------------------------------------------------------

@dataclass
class SharedLine:
    """One line of the shared cache line table. `offsets` are the bytes that were accessed."""

    address: int
    hitm: int
    records: int
    offsets: set[int] = field(default_factory=set)


@dataclass
class C2cReport:
    local_hitm: int
    remote_hitm: int
    load_operations: int
    lines: list[SharedLine]

    @property
    def hitm(self) -> int:
        return self.local_hitm + self.remote_hitm


def parse_c2c_report(text: str) -> C2cReport:
    """Read the totals, the shared line table and the accessed offsets from `--stdio` output."""
    def total(name: str) -> int:
        match = re.search(rf"^\s*{name}\s*:\s*(\d+)\s*$", text, re.MULTILINE)
        if match is None:
            raise ValueError(f"the c2c report has no '{name}'")
        return int(match[1])

    head, separator, pareto = text.partition("Shared Cache Line Distribution Pareto")
    if not separator:
        raise ValueError("the c2c report has no line distribution")
    lines = {}
    # Index, address, node, PA count, share of HITMs, total, local and remote HITMs, records.
    row = r"^\s+(\d+)\s+0x([0-9a-f]+)\s+\S+\s+\d+\s+[\d.]+%\s+(\d+)\s+\d+\s+\d+\s+(\d+)\s"
    for index, address, hitm, records in re.findall(row, head, re.MULTILINE):
        lines[int(index)] = SharedLine(int(address, 16), int(hitm), int(records))
    current = None
    for line in pareto.splitlines():
        title = re.match(r"^\s+(\d+)(?:\s+\d+){5}\s+0x([0-9a-f]+)\s*$", line)
        access = re.match(r"^(?:\s+[\d.]+%){5}\s+0x([0-9a-f]+)\s", line)
        if title:
            current = lines.get(int(title[1]))
            if current is None or current.address != int(title[2], 16):
                raise ValueError(f"line {title[1]} differs between the tables of the c2c report")
        elif access and current:
            current.offsets.add(int(access[1], 16))
    return C2cReport(total("Load Local HITM"), total("Load Remote HITM"),
                     total("Load Operations"), list(lines.values()))


def word_accesses(report: C2cReport, address: int) -> dict[int, int]:
    """HITMs by offset from the start of one isolated word, over all the lines it occupies."""
    found = {}
    for line in report.lines:
        if address <= line.address < address + ISOLATED_BYTES:
            for offset in line.offsets:
                found[line.address - address + offset] = line.hitm
    return found


def judge_contention(report: C2cReport, work: Mapping) -> str | None:
    """Explain why the profile does not show clean sharing, or return None."""
    words = {name: word_accesses(report, work[f"{name}_address"])
             for name in ("request", "answer")}
    if not work["ring_operations"] or not work["futex_handoffs"]:
        return "the load did not run on both structures"
    if report.hitm == 0:
        return "perf sampled no HITM although two cores hand a word back and forth"
    unseen = [name for name, accesses in words.items() if not accesses]
    if unseen:
        return f"no HITM on the {' and '.join(unseen)} word, so the profile missed the load"
    for name, accesses in words.items():
        strays = sorted(offset for offset in accesses if offset != 0)
        if strays:
            return f"false sharing beside the {name} word at offsets {strays}"
    return None


def audit_contention(ctx: ledger.RunContext, binary: Path, perf: Mapping,
                     cores: tuple[list[int], list[int]]) -> dict:
    if not perf["available"]:
        return ctx.row(CONTENTION, "UNAVAILABLE",
                       {"reason": perf["detail"], "rejected": perf["rejected"]})
    near, far = cores
    budget = ctx.budget(CONTENTION)
    directory = ctx.out_dir / "outcomes"
    directory.mkdir(parents=True, exist_ok=True)
    data, work_path = directory / "c2c.data", directory / "c2c_workload.json"
    for path in (data, work_path):
        path.unlink(missing_ok=True)
    record = ctx.run([perf["path"], "c2c", "record", "-o", data, "--", binary,
                      "--duration-s", budget["duration_s"], "--ring-cpu", near[0],
                      "--sq-cpu", far[0], "--futex-cpu", near[1], "--peer-cpu", far[1],
                      "--out", work_path], f"{CONTENTION}-record", budget["timeout_s"])
    if record.returncode != 0 or record.timed_out:
        return ctx.row(CONTENTION, "FAIL",
                       {"reason": f"perf c2c record failed, see {record.log_path}"}, record)
    listing = ctx.run([perf["path"], "c2c", "report", "-i", data, "--stdio"],
                      f"{CONTENTION}-report", budget["timeout_s"], env={"LC_ALL": "C"})
    if listing.returncode != 0 or listing.timed_out:
        return ctx.row(CONTENTION, "FAIL",
                       {"reason": f"perf c2c report failed, see {listing.log_path}"}, listing)
    try:
        report = parse_c2c_report(listing.stdout)
        work = json.loads(work_path.read_text())
    except (OSError, ValueError) as error:
        return ctx.row(CONTENTION, "FAIL", {"reason": str(error)}, record)
    metrics = {
        "hitm": report.hitm,
        "hitm_local": report.local_hitm,
        "hitm_remote": report.remote_hitm,
        "load_operations": report.load_operations,
        "shared_lines": len(report.lines),
        "ring_operations": work["ring_operations"],
        "futex_handoffs": work["futex_handoffs"],
        "cpus": [near[0], far[0], near[1], far[1]],
        "report_log": listing.log_path,
    }
    for name in ("request", "answer"):
        metrics[f"{name}_word_hitm"] = max(
            word_accesses(report, work[f"{name}_address"]).values(), default=0)
    problem = judge_contention(report, work)
    if problem:
        return ctx.row(CONTENTION, "FAIL", {**metrics, "reason": problem}, record)
    return ctx.row(CONTENTION, "PASS", metrics, record)


# --- mixed traffic ----------------------------------------------------------------------------

def run_mixed(ctx: ledger.RunContext, binary: Path, case_id: str, label: str,
              cpus: tuple[int, int, int], options: list) -> dict:
    """Run `mixed_soak` once and turn its single outcome into a row."""
    outcome = ctx.out_dir / "outcomes" / f"{label}.jsonl"
    outcome.parent.mkdir(parents=True, exist_ok=True)
    outcome.unlink(missing_ok=True)
    result = ctx.run([binary, "--cpu", cpus[0], "--sq-cpu", cpus[1], "--peer-cpu", cpus[2],
                      "--io-dir", scratch_dir(), "--out", outcome, *options], label,
                     ctx.budget(case_id)["timeout_s"])
    if outcome.is_file():
        rows = ctx.rows_from_outcomes(outcome, result)
        if len(rows) == 1 and rows[0]["case_id"] == case_id:
            return rows[0]
    ending = "timed out" if result.timed_out else f"exited with {result.returncode}"
    detail = (result.stderr.strip().splitlines() or ["no message"])[-1]
    return ctx.row(case_id, "FAIL",
                   {"reason": f"the probe {ending} without a usable outcome: {detail}"}, result)


def merge_controls(parts: Mapping[str, dict]) -> dict:
    """The negative control holds only when the gate caught every kind of leak."""
    missed = [f"{name}: {row['status']}: {row['metrics'].get('reason', '')}"
              for name, row in parts.items() if row["status"] != "NEG_CAUGHT"]
    metrics = {name: {**row["metrics"], "log": row["log_path"]} for name, row in parts.items()}
    if missed:
        metrics["reason"] = "; ".join(missed)
    row = {**next(iter(parts.values())), "status": "FAIL" if missed else "NEG_CAUGHT", "metrics": metrics,
           "elapsed_ms": sum(part["elapsed_ms"] for part in parts.values())}
    ledger.validate_row(row)
    return row


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    binaries = build_binaries(ctx, "qual-soak", ["c2c_workload", "mixed_soak"])
    domains = [distinct_cores(domain) for domain in prepare_host.topology()["l3_domains"]]
    near = domains[0]
    far = domains[1] if len(domains) > 1 else near[2:]
    if len(near) < 2 or len(far) < 2:
        return ctx.unavailable(SUITE_NAME, "the suite needs four physical cores")
    rows = [audit_contention(ctx, binaries["c2c_workload"], prepare_host.probe_perf(),
                             (near, far))]
    cpus = (near[0], near[1], far[0])
    budget = ctx.budget(MIXED)
    rows.append(run_mixed(ctx, binaries["mixed_soak"], MIXED, MIXED, cpus,
                          ["--duration-s", budget["duration_s"],
                           "--teardown-every-s", budget["teardown_every_s"]]))
    short = ["--cycles", ctx.budget(NEGATIVE)["cycles"], "--teardown-every-s", NEGATIVE_CYCLE_S]
    rows.append(merge_controls({
        kind: run_mixed(ctx, binaries["mixed_soak"], NEGATIVE, f"{NEGATIVE}-{kind}", cpus,
                        [*short, f"--neg-leak-{kind}"]) for kind in LEAKS}))
    return rows


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
