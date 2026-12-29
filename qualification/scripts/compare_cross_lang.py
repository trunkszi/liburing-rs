"""Compare the paced results of the Rust and C++ runtimes with the C liburing and epoll baselines.

Both repositories measure the baselines on their own, so each baseline cell shows the value from the
Rust run and then the one from the C++ run. If the two differ much, the runs are not comparable.
"""
import argparse
import json
from collections.abc import Mapping
from pathlib import Path

import ledger

BASELINES = ("liburing-c", "epoll")
METRICS = (("P50", "p50_ns"), ("P99", "p99_ns"), ("P99.9", "p999_ns"), ("P99.99", "p9999_ns"),
           ("Max", "max_ns"), ("Throughput", "throughput_ops_s"))
SHORT_STATUS = {"UNSUPPORTED_KERNEL_FEATURE": "unsupported", "UNAVAILABLE": "unavailable",
                "SKIPPED_SINGLE_NUMA": "single NUMA", "FAIL": "FAILED"}

Results = dict[tuple[str, str], Mapping]


def load_results(path: Path, engine: str) -> Results:
    """Read the positive paced rows of one repository, keyed by case and engine."""
    results: Results = {}
    for line in path.read_text().splitlines():
        row = json.loads(line)
        ledger.validate_row(row)
        if row["suite"] != "paced" or row["negative_control"]:
            continue
        key = (row["case_id"], row["engine"])
        if row["engine"] not in (engine, *BASELINES):
            raise ledger.ContractError(f"{path}: unexpected engine {row['engine']}")
        if key in results:
            raise ledger.ContractError(f"{path}: duplicate row for {key}")
        results[key] = row
    if not any(name == engine for _, name in results):
        raise ledger.ContractError(f"{path}: no paced row of {engine}")
    return results


def _conditions(results: Results, path: str) -> tuple[str, str]:
    """Mode and host of a run; mixed conditions cannot be compared."""
    found = {(row["mode"], json.dumps(row["host"], sort_keys=True)) for row in results.values()}
    if len(found) != 1:
        raise ledger.ContractError(f"{path}: rows from different modes or hosts")
    return found.pop()


def _scaled(value: float, units: tuple[tuple[float, str], ...]) -> str:
    for factor, unit in units:
        if value >= factor:
            return f"{value / factor:.2f} {unit}"
    return f"{value:.0f} {units[-1][1]}"


def format_metric(name: str, value: float) -> str:
    if name == "throughput_ops_s":
        return _scaled(value, ((1e6, "M/s"), (1e3, "k/s"), (1, "/s")))
    return _scaled(value, ((1e9, "s"), (1e6, "ms"), (1e3, "us"), (1, "ns")))


def _cell(results: Results, case_id: str, engine: str, metric: str) -> str:
    row = results.get((case_id, engine))
    if row is None:
        return "missing"
    if row["status"] != "PASS":
        return SHORT_STATUS[row["status"]]
    return format_metric(metric, row["metrics"][metric])


def _baseline_cell(rust: Results, cpp: Results, case_id: str, engine: str, metric: str) -> str:
    cells = [_cell(results, case_id, engine, metric) for results in (rust, cpp)]
    return cells[0] if cells[0] == cells[1] else " / ".join(cells)


def _table(header: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    widths = [max(len(row[i]) for row in (header, *rows)) for i in range(len(header))]
    rule = "| " + " | ".join("-" * (width - 1) + (":" if i else "-")
                              for i, width in enumerate(widths)) + " |"
    lines = ["| " + " | ".join(cell.rjust(width) if i else cell.ljust(width)
                               for i, (cell, width) in enumerate(zip(row, widths, strict=True)))
             + " |" for row in (header, *rows)]
    return [lines[0], rule, *lines[1:]]


def render(rust: Results, cpp: Results, case_ids: list[str]) -> str:
    """Render one table per case, with metrics as rows and engines as columns."""
    mode, host = _conditions(rust, "Rust results")
    if (mode, host) != _conditions(cpp, "C++ results"):
        raise ledger.ContractError("the two runs differ in mode or host")
    machine = json.loads(host)
    commits = [next(iter(results.values()))["git_sha"][:12] for results in (rust, cpp)]
    lines = [
        "# Paced latency comparison",
        "",
        f"- Mode: {mode}",
        (f"- Host: {machine['cpu']}, Linux {machine['kernel']}, "
         f"{machine['numa_nodes']} NUMA node(s)"),
        f"- Commits: `liburing-rs` {commits[0]}, `uring` {commits[1]}",
        "- Baseline cells: value from the Rust run / value from the C++ run",
    ]
    for case_id in case_ids:
        rows = [(label,
                 _cell(rust, case_id, "liburing-rs", metric),
                 _cell(cpp, case_id, "uring", metric),
                 *(_baseline_cell(rust, cpp, case_id, engine, metric) for engine in BASELINES))
                for label, metric in METRICS]
        lines += ["", f"## `{case_id}`", "",
                  *_table(("Metric", "liburing-rs", "uring", *BASELINES), rows)]
    return "\n".join(lines) + "\n"


def incomplete(rust: Results, cpp: Results, case_ids: list[str]) -> list[str]:
    """Name every cell that has no measurement and no accepted reason for that."""
    problems = []
    for results, engine in ((rust, "liburing-rs"), (cpp, "uring")):
        for case_id in case_ids:
            for name in (engine, *BASELINES):
                status = results.get((case_id, name), {"status": "missing"})["status"]
                if status in ("missing", "FAIL", "UNAVAILABLE"):
                    problems.append(f"{case_id} [{name}] in the {engine} run: {status}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True, help="results.jsonl of liburing-rs")
    parser.add_argument("--cpp", type=Path, required=True, help="results.jsonl of uring")
    parser.add_argument("--out", type=Path, required=True, help="Markdown report to write")
    options = parser.parse_args()
    rust = load_results(options.rust, "liburing-rs")
    cpp = load_results(options.cpp, "uring")
    case_ids = [case.case_id for case in ledger.load_matrix()["paced"] if not case.negative_control]
    ledger.replace_file(options.out, render(rust, cpp, case_ids))
    problems = incomplete(rust, cpp, case_ids)
    for problem in problems:
        print(problem)
    print(f"wrote {options.out}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
