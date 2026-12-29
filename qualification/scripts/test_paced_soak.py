"""Offline tests of the paced and soak suites. No ring, compiler or profiler is started."""
import itertools
import json

import pytest

import ledger
import run_paced
import run_soak

HOST = {"kernel": "7.3.0", "cpu": "test CPU", "numa_nodes": 1}
SHA = "0123456789abcdef0123456789abcdef01234567"
ONE_NODE = {"l3_domains": [[0, 1, 2, 16, 17, 18], [8, 9, 10, 24, 25, 26]],
            "numa_nodes": [[0, 1, 2, 8, 9, 10, 16, 17, 18, 24, 25, 26]]}
CALLS = {"io_uring_setup": 0, "io_uring_enter": 900, "io_uring_register": 0, "mmap": 0, "fcntl": 0}


def siblings(cpu):
    return {cpu % 16, cpu % 16 + 16}


def latency(**changes):
    return {"p50_ns": 100, "p99_ns": 200, "p999_ns": 300, "p9999_ns": 400, "max_ns": 500,
            "throughput_ops_s": 1000.0, "offered_ops_s": 1000.0, "operations": 3000,
            "steady_allocs": 0, "mechanism": "test", "cpus": [0, 1], **changes}


@pytest.fixture
def context(tmp_path, monkeypatch):
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "target"))
    return ledger.RunContext("quick", tmp_path / "out", True, HOST, SHA)


class FakeProbe:
    """Stands in for `RunContext.run` and answers like the native probes."""

    def __init__(self, monkeypatch, answer):
        self.answer = answer
        self.launches = []
        monkeypatch.setattr(ledger.RunContext, "run", self._run)

    def _run(self, command, log_name, timeout_s, env=None, preload=None):
        arguments = [str(argument) for argument in command]
        options = dict(itertools.pairwise(arguments))
        launch = {"arguments": arguments, "options": options, "log": log_name, "env": env or {},
                  "preload": preload}
        self.launches.append(launch)
        ending = {"returncode": 0, "stdout": "", "stderr": "", "timed_out": False,
                  **(self.answer(launch) or {})}
        return ledger.CommandResult(command=" ".join(arguments), elapsed_ms=1.0,
                                    log_path=f"logs/{log_name}.log", **ending)


def write_outcome(launch, status="PASS", metrics=None, case_id=None):
    outcome = {"engine": launch["options"].get("--engine", ledger.ENGINE),
               "case_id": case_id or launch["options"].get("--workload"),
               "status": status, "elapsed_ms": 1.0, "metrics": metrics or latency()}
    with open(launch["options"]["--out"], "w") as handle:
        handle.write(json.dumps(outcome) + "\n")


def write_calls(launch, **changes):
    if "--count-syscalls" in launch["arguments"]:
        with open(launch["env"]["QUAL_SYSCALL_COUNT_FILE"], "w") as handle:
            json.dump({**CALLS, **changes}, handle)


def bench(context, tmp_path, case_id="paced_nop_event_driven", **options):
    return run_paced.Bench(context, tmp_path / "bench", tmp_path / "interposer.so", case_id,
                           (0, 1), **options)


def by_engine(rows):
    return {row["engine"]: row for row in rows}


# --- placement and statistics -----------------------------------------------------------------

def test_pairs_never_share_a_core():
    pairs = run_paced.choose_pairs(ONE_NODE, siblings)
    assert pairs == {"same_ccx": (0, 1), "cross_ccx": (0, 8), "cross_numa": None}
    single = {"l3_domains": [[0, 16]], "numa_nodes": [[0, 16]]}
    assert set(run_paced.choose_pairs(single, siblings).values()) == {None}


def test_placement_follows_the_case():
    pairs = {"same_ccx": (0, 1), "cross_ccx": (0, 8), "cross_numa": None}
    assert run_paced.placement("paced_futex2_cross_ccx", pairs) == (0, 8)
    assert run_paced.placement("paced_tcp_pbuf_zc", pairs) == (0, 1)
    assert run_paced.placement("paced_futex2_cross_numa", pairs) == (0, 1)
    assert run_paced.placement("paced_futex2_cross_numa",
                               {**pairs, "cross_numa": (0, 64)}) == (0, 64)


def test_legs_are_palindromic():
    assert run_paced.leg_order("ABC", 2) == list("ABCCBAABCCBA")


def test_summary_keeps_the_worst_maximum():
    summary = run_paced.summarize([latency(p99_ns=100, max_ns=9000, steady_allocs=1),
                                   latency(p99_ns=300, max_ns=10, steady_allocs=2)])
    assert (summary["p99_ns"], summary["max_ns"], summary["steady_allocs"]) == (200, 9000, 3)


def test_ratios_pair_neighbouring_legs():
    # Both engines slow down together, so the drift must not reach the ratio.
    ratios = run_paced.paired_ratios([latency(p50_ns=50), latency(p50_ns=500)],
                                     [latency(p50_ns=100), latency(p50_ns=1000)])
    assert ratios["p50_ns"] == 0.5


# --- paced verdicts ---------------------------------------------------------------------------

def test_clean_engines_pass(context, tmp_path, monkeypatch):
    def answer(launch):
        write_outcome(launch)
        write_calls(launch)

    probe = FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path)))
    assert {row["status"] for row in rows.values()} == {"PASS"}
    assert rows["liburing-rs"]["metrics"]["ring_enter_calls"] == 900
    assert rows["liburing-rs"]["metrics"]["ratio_to_liburing_c"]["p99_ns"] == 1.0
    # A counted run is slowed by signals, so latency must come from the others.
    for launch in probe.launches:
        counting = "--count-syscalls" in launch["arguments"]
        assert (launch["preload"] is not None) == counting
        assert launch["log"].endswith("syscalls") == counting


@pytest.mark.parametrize("engine", ["liburing-rs", "liburing-c", "epoll"])
def test_one_allocation_fails(context, tmp_path, monkeypatch, engine):
    def answer(launch):
        dirty = launch["options"]["--engine"] == engine and launch["log"].endswith("leg2")
        write_outcome(launch, metrics=latency(steady_allocs=int(dirty)))
        write_calls(launch)

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path)))
    assert [name for name, row in rows.items() if row["status"] == "FAIL"] == [engine]
    assert "1 heap allocations" in rows[engine]["metrics"]["reason"]


@pytest.mark.parametrize("call", ["io_uring_setup", "io_uring_register", "mmap", "fcntl"])
def test_one_extra_syscall_fails(context, tmp_path, monkeypatch, call):
    def answer(launch):
        write_outcome(launch)
        write_calls(launch, **({call: 1} if launch["options"]["--engine"] == "epoll" else {}))

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path)))
    assert rows["epoll"]["status"] == "FAIL"
    assert rows["epoll"]["metrics"]["steady_extra_syscalls"] == 1
    assert rows["liburing-rs"]["status"] == "PASS"


def test_direct_futex_allocations_count(context, tmp_path, monkeypatch):
    def answer(launch):
        write_outcome(launch, metrics=latency(futex2_syscalls=latency(steady_allocs=1)))
        write_calls(launch)

    FakeProbe(monkeypatch, answer)
    rows = run_paced.compare_engines(bench(context, tmp_path, "paced_futex2_same_ccx"))
    assert {row["status"] for row in rows} == {"FAIL"}


@pytest.mark.parametrize("content", ["", "{}", '{"io_uring_enter": 5}'])
def test_missing_counts_are_not_zero(context, tmp_path, monkeypatch, content):
    def answer(launch):
        write_outcome(launch)
        if launch["env"]:
            with open(launch["env"]["QUAL_SYSCALL_COUNT_FILE"], "w") as handle:
                handle.write(content)

    FakeProbe(monkeypatch, answer)
    rows = run_paced.compare_engines(bench(context, tmp_path))
    assert {row["status"] for row in rows} == {"FAIL"}


@pytest.mark.parametrize("ending", [{"returncode": -11}, {"returncode": 1}, {"timed_out": True}])
def test_crash_after_success_fails(context, tmp_path, monkeypatch, ending):
    def answer(launch):
        write_outcome(launch)
        write_calls(launch)
        return ending if launch["log"].endswith("liburing-c-leg1") else None

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path)))
    assert rows["liburing-c"]["status"] == "FAIL"
    assert rows["liburing-rs"]["status"] == "PASS"
    assert "ratio_to_liburing_c" not in rows["liburing-rs"]["metrics"]


def test_stale_outcome_is_not_reused(context, tmp_path, monkeypatch):
    FakeProbe(monkeypatch, lambda launch: (write_outcome(launch), write_calls(launch))[2:])
    probe = bench(context, tmp_path)
    assert probe.leg("epoll", "leg1").status == "PASS"
    FakeProbe(monkeypatch, lambda launch: None)
    assert probe.leg("epoll", "leg1").status == "FAIL"


def test_single_numa_node_is_skipped(context, tmp_path, monkeypatch):
    FakeProbe(monkeypatch, lambda launch: (
        write_outcome(launch, "SKIPPED_SINGLE_NUMA", {"reason": "one node"}),
        write_calls(launch))[2:])
    rows = run_paced.compare_engines(bench(context, tmp_path, "paced_futex2_cross_numa"))
    assert [row["status"] for row in rows] == ["SKIPPED_SINGLE_NUMA"] * 3


def test_unsupported_iopoll_keeps_the_baseline(context, tmp_path, monkeypatch):
    def answer(launch):
        write_calls(launch)
        if launch["options"]["--engine"] == "epoll":
            write_outcome(launch)
        else:
            write_outcome(launch, "UNSUPPORTED_KERNEL_FEATURE", {"reason": "EOPNOTSUPP"})

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path, "paced_direct_iopoll")))
    assert rows["liburing-rs"]["status"] == "UNSUPPORTED_KERNEL_FEATURE"
    assert rows["epoll"]["status"] == "PASS"
    case = context.case("paced_direct_iopoll")
    assert ledger.reconcile(rows.values(), [case], "quick", True) == []


@pytest.mark.parametrize("refusing", [{"liburing-rs"}, {"liburing-rs", "liburing-c"}, {"epoll"}])
def test_lone_direct_io_refusal_fails(context, tmp_path, monkeypatch, refusing):
    def answer(launch):
        write_calls(launch)
        if launch["options"]["--engine"] in refusing:
            write_outcome(launch, "UNSUPPORTED_KERNEL_FEATURE", {"reason": "EINVAL"})
        else:
            write_outcome(launch)

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path, "paced_direct_fixed_io")))
    assert {name for name, row in rows.items() if row["status"] == "FAIL"} == refusing
    assert {row["status"] for name, row in rows.items() if name not in refusing} == {"PASS"}
    assert all("EINVAL" in rows[name]["metrics"]["reason"] for name in refusing)


def test_shared_direct_io_refusal_is_accepted(context, tmp_path, monkeypatch):
    FakeProbe(monkeypatch, lambda launch: (
        write_outcome(launch, "UNSUPPORTED_KERNEL_FEATURE", {"reason": "no direct I/O"}),
        write_calls(launch))[2:])
    rows = run_paced.compare_engines(bench(context, tmp_path, "paced_direct_fixed_io"))
    assert [row["status"] for row in rows] == ["UNSUPPORTED_KERNEL_FEATURE"] * 3
    case = context.case("paced_direct_fixed_io")
    assert ledger.reconcile(rows, [case], "quick", True) == []


def test_unmatched_configuration_is_reported(context, tmp_path, monkeypatch):
    def answer(launch):
        extra = ({"unmatched_configuration": "no flag"}
                 if launch["options"]["--engine"] == "liburing-c" else {})
        write_outcome(launch, metrics=latency(**extra))
        write_calls(launch)

    FakeProbe(monkeypatch, answer)
    rows = by_engine(run_paced.compare_engines(bench(context, tmp_path)))
    assert rows["liburing-c"]["metrics"]["unmatched_configuration"] == "no flag"
    assert "unmatched_configuration" not in rows["liburing-rs"]["metrics"]


def test_disagreeing_legs_fail(context, tmp_path, monkeypatch):
    def answer(launch):
        write_calls(launch)
        if launch["log"].endswith("leg2"):
            write_outcome(launch, "UNSUPPORTED_KERNEL_FEATURE", {"reason": "sometimes"})
        else:
            write_outcome(launch)

    FakeProbe(monkeypatch, answer)
    rows = run_paced.compare_engines(bench(context, tmp_path, "paced_direct_iopoll"))
    assert {row["status"] for row in rows} == {"FAIL"}


@pytest.mark.parametrize(("allocs", "calls", "status"), [
    (1, 1, "NEG_CAUGHT"), (0, 1, "FAIL"), (1, 0, "FAIL"), (0, 0, "FAIL")])
def test_both_violations_must_be_caught(context, tmp_path, monkeypatch, allocs, calls, status):
    def answer(launch):
        injected = "--neg-inject-alloc" in launch["arguments"]
        write_outcome(launch, metrics=latency(steady_allocs=allocs if injected else 0))
        write_calls(launch, fcntl=calls)

    FakeProbe(monkeypatch, answer)
    row = run_paced.catch_violations(bench(context, tmp_path, run_paced.NEGATIVE,
                                           workload="paced_nop_event_driven"))
    assert row["status"] == status


def test_paced_suite_covers_the_matrix(context, tmp_path, monkeypatch):
    def answer(launch):
        write_calls(launch, fcntl=int("--neg-inject-syscall" in launch["arguments"]))
        injected = int("--neg-inject-alloc" in launch["arguments"])
        if "--workload" in launch["options"]:
            write_outcome(launch, metrics=latency(steady_allocs=injected))

    FakeProbe(monkeypatch, answer)
    monkeypatch.setattr(run_paced.prepare_host, "topology", lambda: ONE_NODE)
    monkeypatch.setattr(run_paced.choose_pairs, "__defaults__", (siblings,))
    rows = run_paced.run_suite(context)
    assert ledger.reconcile(rows, context.matrix["paced"], "quick", True) == []


def test_failed_build_stops_the_suite(context, monkeypatch):
    FakeProbe(monkeypatch, lambda launch: {"returncode": 101})
    with pytest.raises(RuntimeError, match="qual-paced-build"):
        run_paced.run_suite(context)


# --- perf c2c ---------------------------------------------------------------------------------

REQUEST, ANSWER = 0x4f7aeb10280, 0x4f7aeb10300
WORK = {"ring_operations": 10, "futex_handoffs": 10, "request_address": REQUEST,
        "answer_address": ANSWER}
# Shortened output of perf 6.8 on an AMD Zen 5 host.
C2C_REPORT = """
=================================================
            Trace Event Information
=================================================
  Total records                     :      46114
  Load Operations                   :       8211
  Load Local HITM                   :          0
  Load Remote HITM                  :        155
  LLC Misses to Remote cache (HITM) :      100.0%

=================================================
           Shared Data Cache Line Table
=================================================
#
#        ----------- Cacheline ----------      Tot  ------- Load Hitm -------    Total    Total
# Index             Address  Node  PA cnt     Hitm    Total  LclHitm  RmtHitm  records    Loads
# .....  ..................  ....  ......  .......  .......  .......  .......  .......  .......
#
      0       0x4f7aeb10300     0       1   78.24%      133        0      133      246      168
      1      0x7a5a82c29000     0     222    7.65%       13        0       13      382      382
      2       0x4f7aeb10280     0       1    5.29%        9        0        9       63       37

=================================================
      Shared Cache Line Distribution Pareto
=================================================
#
#   Num  RmtHitm  LclHitm   L1 Hit  L1 Miss      N/A              Offset  Node  PA cnt
# .....  .......  .......  .......  .......  .......  ..................  ....  ......
#
  ----------------------------------------------------------------------
      0      133        0        2        0       76       0x4f7aeb10300
  ----------------------------------------------------------------------
          45.86%    0.00%    0.00%    0.00%    0.00%                 0x0     0       1
           0.00%    0.00%  100.00%    0.00%  100.00%                 0x0     0       1

  ----------------------------------------------------------------------
      1       13        0        0        0        0      0x7a5a82c29000
  ----------------------------------------------------------------------
           7.69%    0.00%    0.00%    0.00%    0.00%                 0xc     0       1
          92.31%    0.00%    0.00%    0.00%    0.00%                0x24     0       1

  ----------------------------------------------------------------------
      2        9        0        2        0       24       0x4f7aeb10280
  ----------------------------------------------------------------------
         100.00%    0.00%    0.00%    0.00%    0.00%                 0x0     0       1
"""


def test_c2c_report_is_parsed():
    report = run_soak.parse_c2c_report(C2C_REPORT)
    assert (report.hitm, report.remote_hitm, report.load_operations) == (155, 155, 8211)
    assert [(line.address, line.hitm, line.records, line.offsets) for line in report.lines] == [
        (ANSWER, 133, 246, {0}), (0x7a5a82c29000, 13, 382, {0xc, 0x24}), (REQUEST, 9, 63, {0})]
    assert run_soak.judge_contention(report, WORK) is None


@pytest.mark.parametrize("broken", ["", C2C_REPORT.split("Shared Cache Line Dist")[0],
                                    C2C_REPORT.replace("Load Remote HITM", "Load HITM"),
                                    C2C_REPORT.replace("76       0x4f7aeb10300",
                                                       "76       0x4f7aeb10340")])
def test_unreadable_c2c_report_is_an_error(broken):
    with pytest.raises(ValueError):
        run_soak.parse_c2c_report(broken)


@pytest.mark.parametrize(("report", "work", "reason"), [
    (C2C_REPORT.replace(":        155", ":          0"), {}, "no HITM"),
    (C2C_REPORT, {"request_address": 0x1000, "answer_address": 0x2000}, "missed the load"),
    (C2C_REPORT, {"request_address": 0x1000}, "no HITM on the request word"),
    (C2C_REPORT.replace("                 0x0     0", "                0x3c     0"), {},
     "false sharing"),
    # The second line of an isolated word belongs to it as well.
    (C2C_REPORT.replace("0x4f7aeb10280", "0x4f7aeb102c0"), {}, "false sharing"),
    (C2C_REPORT, {"futex_handoffs": 0}, "did not run"),
    (C2C_REPORT, {"ring_operations": 0}, "did not run"),
])
def test_bad_contention_profile_fails(report, work, reason):
    problem = run_soak.judge_contention(run_soak.parse_c2c_report(report), {**WORK, **work})
    assert problem and reason in problem


def test_missing_perf_is_unavailable(context, tmp_path, monkeypatch):
    probe = FakeProbe(monkeypatch, lambda launch: None)
    perf = {"available": False, "detail": "no usable perf c2c", "rejected": ["perf: no binary"]}
    row = run_soak.audit_contention(context, tmp_path / "load", perf, ([0, 1], [8, 9]))
    assert row["status"] == "UNAVAILABLE"
    assert probe.launches == []
    case = context.case("soak_c2c_hitm")
    assert ledger.reconcile([row], [case], "quick", True)


@pytest.mark.parametrize("ending", [{"returncode": 255}, {"timed_out": True}])
@pytest.mark.parametrize(("failing", "status"), [(None, "PASS"), ("record", "FAIL"),
                                                 ("report", "FAIL")])
def test_perf_failures_fail_the_case(context, tmp_path, monkeypatch, failing, status, ending):
    def answer(launch):
        # The output is complete even then, so only the ending can fail the case.
        failed = ending if failing and launch["log"].endswith(failing) else {}
        if "record" in launch["arguments"]:
            with open(launch["options"]["--out"], "w") as handle:
                json.dump(WORK, handle)
        return {"stdout": C2C_REPORT, **failed}

    FakeProbe(monkeypatch, answer)
    row = run_soak.audit_contention(context, tmp_path / "load",
                                    {"available": True, "path": "perf"}, ([0, 1], [8, 9]))
    assert row["status"] == status


# --- mixed traffic and leaks ------------------------------------------------------------------

def mixed(context, tmp_path, case_id):
    return run_soak.run_mixed(context, tmp_path / "soak", case_id, case_id, (0, 1, 8), [])


def test_leak_in_a_positive_run_fails(context, tmp_path, monkeypatch):
    def answer(launch):
        write_outcome(launch, "FAIL", {"reason": "leaked after cycle 3: descriptor 9"},
                      "soak_mixed_stream")
        return {"returncode": 1}

    FakeProbe(monkeypatch, answer)
    row = mixed(context, tmp_path, "soak_mixed_stream")
    assert row["status"] == "FAIL"
    assert "leaked" in row["metrics"]["reason"]


@pytest.mark.parametrize("ending", [{"returncode": -6}, {"timed_out": True}])
def test_crash_after_a_clean_soak_fails(context, tmp_path, monkeypatch, ending):
    def answer(launch):
        write_outcome(launch, "PASS", {"cycles": 10}, "soak_mixed_stream")
        return ending

    FakeProbe(monkeypatch, answer)
    assert mixed(context, tmp_path, "soak_mixed_stream")["status"] == "FAIL"


def test_soak_without_outcome_fails(context, tmp_path, monkeypatch):
    FakeProbe(monkeypatch, lambda launch: {"stderr": "Error: cycle 0\n"})
    row = mixed(context, tmp_path, "soak_mixed_stream")
    assert row["status"] == "FAIL"
    assert "Error: cycle 0" in row["metrics"]["reason"]


@pytest.mark.parametrize("missed", [None, "fd", "mmap", "anon"])
def test_soak_suite_needs_every_leak_caught(context, monkeypatch, missed):
    def answer(launch):
        if "mixed_soak" not in launch["arguments"][0]:
            return None
        if "--duration-s" in launch["options"]:
            write_outcome(launch, "PASS", {"cycles": 10}, "soak_mixed_stream")
        elif missed and f"--neg-leak-{missed}" in launch["arguments"]:
            write_outcome(launch, "FAIL", {"reason": "the leak was reported after 0 of 20 cycles"},
                          "neg_ring_fd_or_mmap_leak")
            return {"returncode": 1}
        else:
            write_outcome(launch, "NEG_CAUGHT", {"cycles": 20}, "neg_ring_fd_or_mmap_leak")
        return None

    FakeProbe(monkeypatch, answer)
    monkeypatch.setattr(run_soak.prepare_host, "topology", lambda: ONE_NODE)
    monkeypatch.setattr(run_soak.prepare_host, "probe_perf", lambda: {"available": True,
                                                                      "path": "perf"})
    monkeypatch.setattr(run_soak.distinct_cores, "__defaults__", (siblings,))
    monkeypatch.setattr(run_soak, "audit_contention", lambda ctx, *_: ctx.row(
        "soak_c2c_hitm", "PASS", {"hitm": 1},
        ledger.CommandResult("perf", 0, "", "", 1.0, "logs/perf.log", False)))
    rows = run_soak.run_suite(context)
    problems = ledger.reconcile(rows, context.matrix["soak"], "quick", True)
    assert bool(problems) == bool(missed)
