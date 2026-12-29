import copy
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import compare_cross_lang
import ledger
import prepare_host
import run

HOST = {"kernel": "7.3.0", "cpu": "test CPU", "numa_nodes": 1}
SHA = "0123456789abcdef0123456789abcdef01234567"
LATENCY = {"p50_ns": 1500, "p99_ns": 2500, "p999_ns": 40_000, "p9999_ns": 5_000_000,
           "max_ns": 2_000_000_000, "throughput_ops_s": 200_000.0, "steady_allocs": 0,
           "steady_extra_syscalls": 0}
FROZEN_CASES = {
    "model": [
        "herd7_x86_sq_tail_release", "herd7_x86_cq_head_release", "herd7_x86_sqpoll_wakeup_dekker",
        "herd7_x86_pbuf_ring_tail_release", "herd7_x86_futex2_wait_wake",
        "herd7_arm64_sq_tail_release", "herd7_arm64_cq_head_release",
        "herd7_arm64_sqpoll_wakeup_dekker", "herd7_arm64_pbuf_ring_tail_release",
        "herd7_arm64_futex2_wait_wake", "model_checker_protocol", "neg_missing_sq_release"],
    "ub_dma": ["ub_static_borrows_or_san", "poisoned_dma_cancel_wait",
               "poisoned_dma_fixed_read_handoff", "neg_early_release_on_cancel"],
    "stress": ["stress_mode_matrix", "stress_signal_overflow", "stress_fault_inject_setup_register",
               "neg_drop_enobufs_rearm"],
    "fuzz": ["fuzz_uapi_abi_oracle", "fuzz_stateful_targets", "neg_uapi_offset_corrupt"],
    "paced": ["paced_nop_event_driven", "paced_nop_sqpoll", "paced_tcp_pbuf_zc",
              "paced_direct_fixed_io", "paced_direct_iopoll", "paced_futex2_same_ccx",
              "paced_futex2_cross_ccx", "paced_futex2_cross_numa", "neg_paced_alloc_or_syscall"],
    "soak": ["soak_c2c_hitm", "soak_mixed_stream", "neg_ring_fd_or_mmap_leak"],
}


@pytest.fixture(autouse=True)
def private_lock(tmp_path, monkeypatch):
    """Keep the tests independent of a qualification run on the same host."""
    path = tmp_path / "host.lock"
    monkeypatch.delenv(ledger.LOCK_MARKER, raising=False)
    monkeypatch.setattr(ledger.host_lock.__wrapped__, "__defaults__", (path,))
    return path


@pytest.fixture
def context(tmp_path):
    return ledger.RunContext("quick", tmp_path / "out", False, HOST, SHA)


def passing_rows(context, suite, engine=ledger.ENGINE):
    done = ledger.CommandResult("probe", 0, "", "", 1.0, "logs/probe.log", False)
    metrics = LATENCY if suite == "paced" else {"checked": 1}
    return [context.row(case.case_id, "NEG_CAUGHT" if case.negative_control else "PASS", metrics,
                        done, engine=engine if name == ledger.ENGINE else name)
            for case in context.matrix[suite] for name in case.engines]


# --- specification files ----------------------------------------------------------------------

def test_shared_files_match_checksums():
    ledger.verify_specs()


@pytest.mark.parametrize("name", [
    "specs/result_schema.json", "fuzz/abi_oracle_c.c", "stress/csrc/interposer.c",
    "model/litmus/x86_64/neg_missing_sq_release.litmus"])
def test_changed_shared_file_is_detected(tmp_path, name):
    for part in ("specs", "fuzz/abi_oracle_c.c", "stress/csrc/interposer.c", "model/litmus"):
        source, target = ledger.ROOT / part, tmp_path / part
        target.parent.mkdir(parents=True, exist_ok=True)
        (shutil.copytree if source.is_dir() else shutil.copy)(source, target)
    ledger.verify_specs(tmp_path)
    with (tmp_path / name).open("a") as handle:
        handle.write("\n")
    with pytest.raises(ledger.ContractError, match=name):
        ledger.verify_specs(tmp_path)


def test_unlisted_litmus_file_is_detected(tmp_path):
    (tmp_path / "specs").mkdir()
    shutil.copy(ledger.SPECS / "SHA256SUMS", tmp_path / "specs")
    with pytest.raises(ledger.ContractError, match="wrong files"):
        ledger.verify_specs(tmp_path)


def test_matrix_holds_the_frozen_cases():
    matrix = ledger.load_matrix()
    assert {suite: [case.case_id for case in cases]
            for suite, cases in matrix.items()} == FROZEN_CASES
    for cases in matrix.values():
        assert [case.negative_control for case in cases] == [False] * (len(cases) - 1) + [True]
    for case in matrix["paced"][:-1]:
        assert case.engines == ("liburing-rs", "liburing-c", "epoll")


@pytest.mark.parametrize("change", [
    lambda suites: suites["soak"].pop(),
    lambda suites: suites.pop("soak"),
    lambda suites: suites["soak"].append(suites["soak"][0]),
    lambda suites: suites["soak"][0]["accept"].append("FAIL"),
    lambda suites: suites["soak"][0]["accept"].append("UNAVAILABLE"),
    lambda suites: suites["soak"][2]["accept"].append("PASS"),
    lambda suites: suites["soak"][0]["budget"].pop("full")])
def test_weakened_matrix_is_refused(change):
    matrix = json.loads((ledger.SPECS / "matrix.json").read_text())
    ledger.parse_matrix(matrix)
    change(matrix["suites"])
    with pytest.raises(ledger.ContractError):
        ledger.parse_matrix(matrix)


# --- result rows ------------------------------------------------------------------------------

def test_valid_rows_pass_the_schema(context):
    for suite in ledger.SUITES:
        for row in passing_rows(context, suite) + context.unavailable(suite, "no tool"):
            ledger.validate_row(row)


@pytest.mark.parametrize("path, value", [
    ("schema_version", "1.1"), ("engine", "tokio-uring"), ("mode", "soak"), ("suite", "chaos"),
    ("case_id", ""), ("status", "SKIPPED"), ("negative_control", 0), ("negative_control", True),
    ("elapsed_ms", -1), ("elapsed_ms", True), ("elapsed_ms", float("nan")), ("metrics", []),
    ("command", ""), ("log_path", ""), ("log_path", "/var/log/probe.log"),
    ("log_path", "logs/../../probe.log"), ("host.numa_nodes", 0), ("host.numa_nodes", 1.5),
    ("host.hostname", "builder"), ("git_sha", "HEAD"), ("metrics.p9999_ns", None),
    ("metrics.p50_ns", 1.5), ("metrics.steady_allocs", -1), ("metrics.note", float("inf")),
    ("extra", 1)])
def test_malformed_row_is_refused(context, path, value):
    row = copy.deepcopy(passing_rows(context, "paced")[0])
    *parents, name = path.split(".")
    target = row
    for parent in parents:
        target = target[parent]
    target[name] = value
    with pytest.raises(ledger.ContractError):
        ledger.validate_row(row)


@pytest.mark.parametrize("name", ["metrics", "git_sha", "host"])
def test_missing_field_is_refused(context, name):
    row = passing_rows(context, "soak")[0]
    del row[name]
    with pytest.raises(ledger.ContractError, match=f"lacks {name}"):
        ledger.validate_row(row)


def test_status_must_fit_the_control(context):
    with pytest.raises(ledger.ContractError):
        context.row("neg_missing_sq_release", "PASS", {}, elapsed_ms=1)
    with pytest.raises(ledger.ContractError):
        context.row("model_checker_protocol", "NEG_CAUGHT", {}, elapsed_ms=1)
    with pytest.raises(ledger.ContractError, match="reason"):
        context.row("model_checker_protocol", "FAIL", {})


def test_unknown_schema_keyword_is_refused():
    with pytest.raises(ledger.ContractError, match="maxLength"):
        ledger.violations("text", {"type": "string", "maxLength": 1})


# --- reconciliation ---------------------------------------------------------------------------

def verdict(context, rows, suite, strict=False):
    return ledger.reconcile(rows, context.matrix[suite], context.mode, strict)


@pytest.mark.parametrize("suite", ledger.SUITES)
def test_complete_results_are_accepted(context, suite):
    assert verdict(context, passing_rows(context, suite), suite, strict=True) == []


@pytest.mark.parametrize("suite", ledger.SUITES)
@pytest.mark.parametrize("status", ["FAIL", "UNAVAILABLE"])
def test_negative_control_must_be_caught(context, suite, status):
    rows = passing_rows(context, suite)
    case_id = FROZEN_CASES[suite][-1]
    rows[-1] = context.row(case_id, status, {"reason": "not caught"})
    assert verdict(context, rows, suite) == [
        f"{case_id} [liburing-rs]: {status}: not caught"]


def test_each_missing_row_fails(context):
    rows = passing_rows(context, "paced")
    for index, row in enumerate(rows):
        assert verdict(context, rows[:index] + rows[index + 1:], "paced") == [
            f"{row['case_id']} [{row['engine']}]: no result"]
    assert ledger.reconcile([], [], "quick", False) == ["no case was selected"]


def test_foreign_and_repeated_rows_fail(context):
    rows = passing_rows(context, "soak")
    assert verdict(context, [*rows, rows[0]], "soak") == ["soak_c2c_hitm [liburing-rs]: 2 rows"]
    foreign = passing_rows(context, "fuzz")[0]
    assert verdict(context, [*rows, foreign], "soak") == [
        "fuzz_uapi_abi_oracle [liburing-rs]: not in the selected matrix"]
    assert verdict(context, [{**row, "mode": "full"} for row in rows], "soak")[0].endswith(
        "ran in full mode")


def test_missing_tool_fails_only_strict_runs(context):
    rows = passing_rows(context, "soak")
    rows[0] = context.row("soak_c2c_hitm", "UNAVAILABLE", {"reason": "no perf"})
    assert verdict(context, rows, "soak") == []
    assert verdict(context, rows, "soak", strict=True) == [
        "soak_c2c_hitm [liburing-rs]: UNAVAILABLE: no perf"]


def test_skips_need_the_matrix_consent(context):
    skipped = {"reason": "one node"}
    for case_id, accepted in (("paced_futex2_cross_numa", True), ("paced_nop_sqpoll", False)):
        rows = [context.row(case_id, "SKIPPED_SINGLE_NUMA", skipped, engine=row["engine"])
                if row["case_id"] == case_id else row for row in passing_rows(context, "paced")]
        assert (verdict(context, rows, "paced", strict=True) == []) is accepted


# --- child processes --------------------------------------------------------------------------

def test_miri_flags_force_one_front_end_thread():
    flags = ledger.build_miri_flags(16, tree_borrows=True, extra=["-Zmiri-disable-isolation"])
    assert flags.split() == [
        "-Zthreads=1", "-Zmiri-strict-provenance", "-Zmiri-preemption-rate=0.05",
        "-Zmiri-many-seeds=0..16", "-Zmiri-tree-borrows", "-Zmiri-disable-isolation"]
    assert "-Zmiri-tree-borrows" not in ledger.build_miri_flags(2)
    with pytest.raises(ValueError):
        ledger.build_miri_flags(2, extra=["-Zthreads=8"])
    with pytest.raises(ValueError):
        ledger.build_miri_flags(0)


def is_locked(path):
    with path.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def test_nested_lock_does_not_deadlock(private_lock):
    with ledger.host_lock():
        assert is_locked(private_lock)
        assert ledger.child_env()[ledger.LOCK_MARKER] == "1"
        with ledger.host_lock():
            assert is_locked(private_lock)
        assert is_locked(private_lock)
    assert not is_locked(private_lock)
    assert ledger.LOCK_MARKER not in os.environ


def test_marked_child_leaves_the_lock_alone(private_lock, monkeypatch):
    monkeypatch.setenv(ledger.LOCK_MARKER, "1")
    with ledger.host_lock():
        assert not private_lock.exists()
    monkeypatch.setenv(ledger.LOCK_MARKER, "0")
    with ledger.host_lock():
        assert is_locked(private_lock)
    assert os.environ[ledger.LOCK_MARKER] == "0"


def test_children_never_inherit_the_interposer(monkeypatch, context):
    monkeypatch.setenv("LD_PRELOAD", "/nonexistent/library.so")
    monkeypatch.setenv("QUAL_INJECT_OP", "mmap")
    monkeypatch.setenv("QUAL_SYSCALL_COUNT_FILE", "counts.json")
    result = context.run([sys.executable, "-c", "import os; print(sorted(os.environ))"], "env", 30)
    assert result.returncode == 0 and "PATH" in result.stdout and result.stderr == ""
    assert "LD_PRELOAD" not in result.stdout and "QUAL_" not in result.stdout
    env = ledger.child_env({"QUAL_INJECT_OP": "fcntl"}, preload=Path("interposer.so"))
    assert (env["LD_PRELOAD"], env["QUAL_INJECT_OP"]) == ("interposer.so", "fcntl")
    assert "QUAL_SYSCALL_COUNT_FILE" not in env
    for unusable in ({"LD_PRELOAD": "x.so"}, {"QUAL_INJECT_OP": "mmap"}):
        with pytest.raises(ValueError):
            ledger.child_env(unusable)


def test_git_never_inherits_the_interposer(monkeypatch, tmp_path):
    git = tmp_path / "git"
    git.write_text('#!/bin/sh\necho "${LD_PRELOAD-unset} ${QUAL_INJECT_OP-unset}"\n')
    git.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("LD_PRELOAD", "/nonexistent/library.so")
    monkeypatch.setenv("QUAL_INJECT_OP", "mmap")
    assert ledger._git("rev-parse", "HEAD") == "unset unset"


def test_command_log_keeps_the_evidence(context):
    script = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    result = context.run([sys.executable, "-c", script], "suite/step", 30)
    assert (result.returncode, result.stdout, result.stderr, result.timed_out) == (
        3, "out\n", "err\n", False)
    log = (context.out_dir / result.log_path).read_text()
    assert result.log_path == "logs/suite/step.log"
    assert all(part in log for part in ("$ ", "out\n", "err\n", "exit 3"))


def test_timeout_kills_the_whole_group(context, tmp_path):
    marker = tmp_path / "survivor"
    child = f"import time; time.sleep(1.5); open({str(marker)!r}, 'w')"
    script = (f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}]);"
              "print('started', flush=True); time.sleep(60)")
    result = context.run([sys.executable, "-c", script], "hang", 0.7)
    assert result.timed_out and result.returncode == -9 and result.elapsed_ms < 10_000
    assert result.stdout == "started\n"
    time.sleep(1.5)
    assert not marker.exists()


def test_probe_outcomes_become_full_rows(context, tmp_path):
    result = context.run([sys.executable, "-c", "pass"], "probe", 30)
    outcome = {"engine": "epoll", "case_id": "paced_nop_sqpoll", "status": "PASS",
               "elapsed_ms": 2.5, "metrics": LATENCY}
    path = tmp_path / "outcomes.jsonl"
    path.write_text(json.dumps(outcome) + "\n")
    (row,) = context.rows_from_outcomes(path, result)
    assert (row["suite"], row["engine"], row["elapsed_ms"], row["log_path"], row["git_sha"]) == (
        "paced", "epoll", 2.5, "logs/probe.log", SHA)
    path.write_text(json.dumps({**outcome, "git_sha": SHA}) + "\n")
    with pytest.raises(ledger.ContractError, match="outcomes.jsonl:1"):
        context.rows_from_outcomes(path, result)


@pytest.mark.parametrize("ending, timeout_s, reason", [
    ("sys.exit(3)", 30, "exited with 3"),
    ("os.kill(os.getpid(), signal.SIGKILL)", 30, "exited with -9"),
    ("time.sleep(60)", 1, "timed out")])
def test_failed_probe_cannot_claim_success(context, tmp_path, ending, timeout_s, reason):
    path = tmp_path / "outcomes.jsonl"
    claims = {row["case_id"]: row["status"] for row in passing_rows(context, "soak")}
    claims["soak_c2c_hitm"] = "UNAVAILABLE"
    path.write_text("".join(json.dumps({
        "engine": ledger.ENGINE, "case_id": case_id, "status": status, "elapsed_ms": 1,
        "metrics": {"reason": "no perf"}}) + "\n" for case_id, status in claims.items()))
    result = context.run([sys.executable, "-c", f"import os, signal, sys, time; {ending}"],
                         "probe", timeout_s)
    rows = context.rows_from_outcomes(path, result)
    assert [row["status"] for row in rows] == ["FAIL"] * 3
    assert verdict(context, rows, "soak") == [
        f"{case_id} [liburing-rs]: FAIL: the probe {reason} after it reported {status}"
        for case_id, status in claims.items()]


def test_failed_probe_keeps_its_own_failure(context, tmp_path):
    path = tmp_path / "outcomes.jsonl"
    path.write_text(json.dumps({"engine": ledger.ENGINE, "case_id": "soak_mixed_stream",
                                "status": "FAIL", "elapsed_ms": 1,
                                "metrics": {"reason": "leaked a descriptor"}}) + "\n")
    result = context.run([sys.executable, "-c", "raise SystemExit(1)"], "probe", 30)
    (row,) = context.rows_from_outcomes(path, result)
    assert row["metrics"]["reason"] == "leaked a descriptor"


# --- whole runs -------------------------------------------------------------------------------

def test_green_run_publishes_its_results(tmp_path):
    runners = {suite: lambda ctx, suite=suite: passing_rows(ctx, suite) for suite in ledger.SUITES}
    assert ledger.execute(runners, "quick", tmp_path, strict_tools=True) == 0
    rows = [json.loads(line) for line in (tmp_path / "results.jsonl").read_text().splitlines()]
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert len(rows) == 51 and {row["case_id"] for row in rows} == {
        case_id for cases in FROZEN_CASES.values() for case_id in cases}
    assert (summary["verdict"], summary["problems"]) == ("PASS", [])
    assert summary["statuses"] == {"NEG_CAUGHT": 6, "PASS": 45}
    assert not list(tmp_path.glob(".*"))


def test_broken_suite_keeps_other_results(tmp_path):
    def broken(_):
        raise RuntimeError("probe crashed")

    runners = {"model": broken, "soak": lambda ctx: passing_rows(ctx, "soak")}
    assert ledger.execute(runners, "quick", tmp_path, strict_tools=False) == 1
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["problems"][0] == "suite model raised RuntimeError: probe crashed"
    assert len(summary["problems"]) == 1 + len(FROZEN_CASES["model"])
    assert len((tmp_path / "results.jsonl").read_text().splitlines()) == 3


def test_interrupted_run_leaves_no_old_verdict(tmp_path):
    for name in ledger.RESULT_FILES:
        (tmp_path / name).write_text("old")

    def interrupted(_):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        ledger.execute({"soak": interrupted}, "quick", tmp_path, strict_tools=False)
    assert not any((tmp_path / name).exists() for name in ledger.RESULT_FILES)


def test_changed_specs_leave_no_old_verdict(tmp_path, monkeypatch, private_lock):
    for name in ledger.RESULT_FILES:
        (tmp_path / name).write_text("old")

    def changed():
        assert is_locked(private_lock)
        raise ledger.ContractError("shared files differ")

    monkeypatch.setattr(ledger, "verify_specs", changed)
    with pytest.raises(ledger.ContractError, match="shared files differ"):
        ledger.execute({}, "quick", tmp_path, strict_tools=False)
    assert not any((tmp_path / name).exists() for name in ledger.RESULT_FILES)


@pytest.mark.parametrize("suite", ledger.SUITES)
def test_each_suite_has_a_runner(suite):
    assert callable(run.load_runner(suite))


def test_runner_must_declare_its_suite(monkeypatch):
    import run_model
    monkeypatch.setattr(run_model, "SUITE_NAME", "stress")
    with pytest.raises(ledger.ContractError):
        run.load_runner("model")


# --- host probing -----------------------------------------------------------------------------

def test_perf_falls_back_to_a_working_binary():
    defects = {"/usr/bin/perf": "no binary for this kernel", "/packaged/perf": None}
    report = prepare_host.probe_perf(list(defects), defects.get)
    assert (report["available"], report["path"]) == (True, "/packaged/perf")
    assert report["rejected"] == ["/usr/bin/perf: no binary for this kernel"]
    assert not prepare_host.probe_perf(["/usr/bin/perf"], defects.get)["available"]


def test_broken_wrapper_is_not_available(tmp_path, monkeypatch):
    tool = tmp_path / "herd7"
    monkeypatch.setenv("PATH", str(tmp_path))
    for script, available in (("echo 7.59", True), ("echo 7.59; exit 2", False), ("true", False)):
        tool.write_text(f"#!/bin/sh\n{script}\n")
        tool.chmod(0o755)
        assert prepare_host._tool(["herd7", "-version"])["available"] is available
    assert not prepare_host._tool(["genmc", "--version"])["available"]


def test_topology_groups_cpus_by_cache_and_node(tmp_path):
    for cpu, shared in ((0, "0-1,4"), (1, "0-1,4"), (2, "2-3"), (3, "2-3"), (4, "0-1,4")):
        path = tmp_path / f"cpu/cpu{cpu}/cache/index3/shared_cpu_list"
        path.parent.mkdir(parents=True)
        path.write_text(shared + "\n")
    for node, cpus in ((0, "0-1,4"), (1, "2-3"), (2, "")):
        path = tmp_path / f"node/node{node}/cpulist"
        path.parent.mkdir(parents=True)
        path.write_text(cpus + "\n")
    assert prepare_host.topology(tmp_path) == {
        "l3_domains": [[0, 1, 4], [2, 3]], "numa_nodes": [[0, 1, 4], [2, 3]]}


# --- comparison -------------------------------------------------------------------------------

def write_results(context, path, engine, scale, **replacements):
    rows = passing_rows(context, "paced", engine)
    for row in rows:
        row["metrics"] = {name: type(value)(value * scale) for name, value in LATENCY.items()}
        if row["engine"] in replacements.get(row["case_id"], ()):
            row.update(status="UNSUPPORTED_KERNEL_FEATURE", metrics={"reason": "no poll queue"})
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


def compare(monkeypatch, tmp_path):
    out = tmp_path / "compare.md"
    monkeypatch.setattr(sys, "argv", [
        "compare_cross_lang.py", "--rust", str(tmp_path / "rust.jsonl"),
        "--cpp", str(tmp_path / "cpp.jsonl"), "--out", str(out)])
    return compare_cross_lang.main(), out


def test_comparison_merges_four_engines(context, tmp_path, monkeypatch):
    unsupported = {"paced_direct_iopoll": ("liburing-rs", "uring", "epoll")}
    write_results(context, tmp_path / "rust.jsonl", "liburing-rs", 1, **unsupported)
    write_results(context, tmp_path / "cpp.jsonl", "uring", 2, **unsupported)
    code, out = compare(monkeypatch, tmp_path)
    text = out.read_text()
    assert code == 0
    assert text.count("## `paced_") == 8 and "neg_" not in text
    section = text.split("## `paced_nop_sqpoll`")[1].split("##")[0]
    cells = {cells[0]: cells[1:] for line in section.strip().splitlines()
             if (cells := [cell.strip() for cell in line.strip("|").split("|")])}
    assert cells["Metric"] == ["liburing-rs", "uring", "liburing-c", "epoll"]
    assert cells["P50"] == ["1.50 us", "3.00 us", "1.50 us / 3.00 us", "1.50 us / 3.00 us"]
    assert cells["P99"][:2] == ["2.50 us", "5.00 us"]
    assert cells["P99.9"][:2] == ["40.00 us", "80.00 us"]
    assert cells["P99.99"][:2] == ["5.00 ms", "10.00 ms"]
    assert cells["Max"][:2] == ["2.00 s", "4.00 s"]
    assert cells["Throughput"][:2] == ["200.00 k/s", "400.00 k/s"]
    assert max(map(len, text.splitlines())) <= 100
    iopoll = text.split("## `paced_direct_iopoll`")[1].split("##")[0]
    assert iopoll.count("unsupported") == 3 * 6


def test_comparison_reports_missing_cells(context, tmp_path, monkeypatch, capsys):
    rust = write_results(context, tmp_path / "rust.jsonl", "liburing-rs", 1)
    write_results(context, tmp_path / "cpp.jsonl", "uring", 1)
    rust.write_text("".join(rust.read_text().splitlines(keepends=True)[1:]))
    code, out = compare(monkeypatch, tmp_path)
    assert code == 1 and "missing" in out.read_text()
    assert "paced_nop_event_driven [liburing-rs] in the liburing-rs run: missing" in (
        capsys.readouterr().out)


def test_incomparable_runs_are_refused(context, tmp_path, monkeypatch):
    rust = write_results(context, tmp_path / "rust.jsonl", "liburing-rs", 1)
    cpp = write_results(context, tmp_path / "cpp.jsonl", "uring", 1)
    valid = cpp.read_text()
    for text in (valid.replace('"mode": "quick"', '"mode": "full"'),
                 valid.replace("test CPU", "other CPU"), rust.read_text(),
                 valid + valid.splitlines()[0] + "\n"):
        cpp.write_text(text)
        with pytest.raises(ledger.ContractError):
            compare(monkeypatch, tmp_path)


# --- interposer -------------------------------------------------------------------------------

INLINE_PROBE = """
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    static unsigned params[30];
    (void)argv;
    if (argc > 1)
        _exit(3);
    long result = 425;
    __asm__ volatile("syscall" : "+a"(result) : "D"(4L), "S"(params) : "rcx", "r11", "memory");
    printf("%ld\\n", result < 0 ? result : 0L);
    return 0;
}
"""


@pytest.fixture(scope="module")
def interposer():
    """The library and a program that calls io_uring_setup, or exits at once given an argument."""
    if shutil.which("cc") is None:
        pytest.skip("needs a C compiler")
    build = ledger.ROOT / "target/tmp/test_scripts"
    build.mkdir(parents=True, exist_ok=True)
    (build / "probe.c").write_text(INLINE_PROBE)
    library, probe = build / "libqual_interposer.so", build / "probe"
    for command in (["-shared", "-fPIC", ledger.ROOT / "stress/csrc/interposer.c", "-o", library],
                    [build / "probe.c", "-o", probe]):
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", *command], check=True,
                       env=ledger.child_env({"TMPDIR": str(build)}))
    return library, probe


def test_interposer_reaches_inline_syscalls(context, tmp_path, interposer):
    library, probe = interposer
    hits, counts = tmp_path / "hits", tmp_path / "counts"
    inject = {"QUAL_INJECT_OP": "io_uring_setup", "QUAL_INJECT_AT": "1",
              "QUAL_INJECT_ERRNO": "12", "QUAL_INJECT_HIT_FILE": str(hits)}

    assert context.run([probe], "idle", 30, preload=library).stdout == "0\n"
    assert context.run([probe], "injected", 30, inject, library).stdout == "-12\n"
    assert hits.read_text() == "hits=1\n"
    late = context.run([probe], "late", 30, {**inject, "QUAL_INJECT_AT": "2"}, library)
    assert (late.stdout, hits.read_text()) == ("0\n", "hits=0\n")
    context.run([probe], "counted", 30, {"QUAL_SYSCALL_COUNT_FILE": str(counts)}, library)
    assert json.loads(counts.read_text())["io_uring_setup"] == 1
    refused = context.run([probe], "refused", 30, {**inject, "QUAL_INJECT_OP": "read"}, library)
    assert refused.returncode == 125 and "QUAL_INJECT_OP" in refused.stderr


def test_interposer_discards_earlier_results(context, tmp_path, interposer):
    library, probe = interposer
    hits, counts = tmp_path / "hits", tmp_path / "counts"
    inject = {"QUAL_INJECT_OP": "io_uring_setup", "QUAL_INJECT_ERRNO": "12",
              "QUAL_INJECT_HIT_FILE": str(hits), "QUAL_SYSCALL_COUNT_FILE": str(counts)}
    for arguments, change, returncode in ((["exit"], {}, 3), ([], {"QUAL_INJECT_OP": "read"}, 125)):
        hits.write_text("hits=1\n")
        counts.write_text('{"io_uring_setup": 1}\n')
        result = context.run([probe, *arguments], "stale", 30, {**inject, **change}, library)
        assert (result.returncode, hits.read_text(), counts.read_text()) == (
            returncode, "hits=0\n", "")
    for name in ("QUAL_INJECT_HIT_FILE", "QUAL_SYSCALL_COUNT_FILE"):
        result = context.run([probe, "exit"], "refused", 30, {**inject, name: str(tmp_path)},
                             library)
        assert result.returncode == 125 and name in result.stderr
