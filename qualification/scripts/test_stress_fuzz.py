"""Offline unit tests for stress and fuzz qualification runners."""
import copy
import json
from pathlib import Path

import pytest

import ledger
import prepare_host
import run_fuzz
import run_stress

HOST = {"kernel": "7.3.0", "cpu": "test CPU", "numa_nodes": 1}
SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.fixture(autouse=True)
def private_lock(tmp_path, monkeypatch):
    path = tmp_path / "host.lock"
    monkeypatch.delenv(ledger.LOCK_MARKER, raising=False)
    monkeypatch.setattr(ledger.host_lock.__wrapped__, "__defaults__", (path,))
    return path


@pytest.fixture
def context(tmp_path):
    return ledger.RunContext("quick", tmp_path / "out", False, HOST, SHA)


def cmd_result(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
    timed_out: bool = False,
    log_path: str = "logs/test.log",
) -> ledger.CommandResult:
    return ledger.CommandResult("probe", returncode, stdout, stderr, 1.5, log_path, timed_out)


def valid_abi_report() -> dict:
    """Build a minimal complete ABI oracle report satisfying all mandatory floors and keys."""
    constants: dict[str, int] = {}
    for idx, name in enumerate(run_fuzz.MANDATORY_CONSTANTS):
        if name == "IORING_OP_LAST":
            constants[name] = run_fuzz.EXPECTED_OP_LAST
        elif name == "IORING_REGISTER_LAST":
            constants[name] = run_fuzz.EXPECTED_REGISTER_LAST
        else:
            constants[name] = idx + 1
    assert len(constants) >= run_fuzz.MIN_CONSTANT_COUNT

    structs: dict[str, dict] = {}
    for idx, name in enumerate(run_fuzz.MANDATORY_STRUCTS):
        fields_list = run_fuzz.MANDATORY_STRUCT_FIELDS.get(name, ("field0",))
        fields = {field: pos * 8 for pos, field in enumerate(fields_list)}
        if name == "io_uring_sqe":
            fields["user_data"] = 32
        structs[name] = {"size": 64 + idx * 8, "align": 8, "fields": fields}
    assert len(structs) >= run_fuzz.MIN_STRUCT_COUNT
    return {"constants": constants, "structs": structs}


# --- stress runner tests ----------------------------------------------------------------------


def test_parse_hit_file_bounds():
    assert run_stress.parse_hit_file("hits=1\n") == 1
    assert run_stress.parse_hit_file("hits=0") == 0
    assert run_stress.parse_hit_file("hits=42  \n") == 42
    for bad in ("", "hits=-1", "hits=abc", "hits=1\nhits=2\n", "count=1"):
        assert run_stress.parse_hit_file(bad) is None


def test_fault_point_rejects_zero_hits():
    ok_res = cmd_result(stdout=json.dumps({"cycles": 4, "leaks": []}) + "\n")
    passed, info = run_stress.evaluate_fault_point("io_uring_setup", "ENOMEM", 1, ok_res, "hits=1\n")
    assert passed and info["hits"] == 1

    for hit_text in ("hits=0\n", None, "garbage"):
        passed, info = run_stress.evaluate_fault_point(
            "io_uring_setup", "ENOMEM", 1, ok_res, hit_text
        )
        assert not passed
        assert "injection did not fire" in str(info["error"])


def test_fault_point_rejects_leaks_and_errors():
    leaked = cmd_result(stdout=json.dumps({"cycles": 4, "leaks": ["fd leaked: 7"]}) + "\n")
    ok, info = run_stress.evaluate_fault_point("mmap", "ENOMEM", 2, leaked, "hits=1\n")
    assert not ok and "leaked resources" in str(info["error"])

    crashed = cmd_result(returncode=-11, stdout="")
    ok, info = run_stress.evaluate_fault_point("io_uring_enter", "EINTR", 1, crashed, "hits=1\n")
    assert not ok and "rc=-11" in str(info["error"])

    timed = cmd_result(returncode=-9, timed_out=True, stdout="")
    ok, info = run_stress.evaluate_fault_point("io_uring_register", "EPERM", 3, timed, "hits=1\n")
    assert not ok and "timed out" in str(info["error"])

    empty = cmd_result(returncode=0, stdout="")
    ok, info = run_stress.evaluate_fault_point("mmap", "EPERM", 1, empty, "hits=1\n")
    assert not ok and "no summary output" in str(info["error"])

    bad_json = cmd_result(returncode=0, stdout="{broken")
    ok, info = run_stress.evaluate_fault_point("mmap", "EPERM", 1, bad_json, "hits=1\n")
    assert not ok and "invalid JSON" in str(info["error"])


def test_collect_probe_row_rejects_bad_exit(context, tmp_path):
    missing = tmp_path / "missing.jsonl"
    row = run_stress._collect_probe_row(
        context, "stress_mode_matrix", missing, cmd_result(returncode=1)
    )
    assert row["status"] == "FAIL" and "without writing outcome" in row["metrics"]["reason"]

    outcome = tmp_path / "ok.jsonl"
    outcome.write_text(
        json.dumps(
            {
                "engine": ledger.ENGINE,
                "case_id": "stress_mode_matrix",
                "status": "PASS",
                "elapsed_ms": 2.0,
                "metrics": {"ops": 10},
            }
        )
        + "\n"
    )
    # Non-zero exit overrides probe-reported PASS to FAIL.
    bad_row = run_stress._collect_probe_row(
        context, "stress_mode_matrix", outcome, cmd_result(returncode=2)
    )
    assert bad_row["status"] == "FAIL" and "exited with 2" in bad_row["metrics"]["reason"]

    # Wrong case_id in outcome file fails cleanly.
    wrong_row = run_stress._collect_probe_row(
        context, "stress_signal_overflow", outcome, cmd_result(returncode=0)
    )
    assert wrong_row["status"] == "FAIL" and "expected 1 outcome" in wrong_row["metrics"]["reason"]

    good_row = run_stress._collect_probe_row(
        context, "stress_mode_matrix", outcome, cmd_result(returncode=0)
    )
    assert good_row["status"] == "PASS"


def test_fault_injection_checks_all_points(context, tmp_path, monkeypatch):
    seen_calls: list[tuple[str | None, str | None, str | None, Path | None]] = []
    drop_hit_on = ("mmap", "3")

    def fake_run(self, command, label, timeout_s, env=None, preload=None, cwd=None):
        del self, command, label, timeout_s, cwd
        if env and "QUAL_INJECT_HIT_FILE" in env:
            op = env.get("QUAL_INJECT_OP")
            idx = env.get("QUAL_INJECT_AT")
            assert env.get("QUAL_INJECT_MMAP_FD_ONLY") == "1"
            assert preload == tmp_path / "libqual_interposer.so"
            seen_calls.append((op, idx, env.get("QUAL_INJECT_ERRNO"), preload))
            hits = 0 if (op, idx) == drop_hit_on else 1
            Path(env["QUAL_INJECT_HIT_FILE"]).write_text(f"hits={hits}\n")
        return cmd_result(
            stdout=json.dumps(
                {
                    "cycles_completed": 4,
                    "errors_observed": 0,
                    "nops_completed": 8,
                    "leaks": [],
                }
            )
            + "\n"
        )

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    row = run_stress._run_fault_injection(
        context, tmp_path / "fault_inject_probe", tmp_path / "libqual_interposer.so"
    )
    # 4 ops * 3 errnos * 4 call_indices = 48 points; mmap@3 failed across all 3 errnos -> 45 pass.
    assert len(seen_calls) == 48
    assert row["status"] == "FAIL"
    assert row["metrics"]["points_total"] == 48
    assert row["metrics"]["points_passed"] == 45
    assert "mmap@3" in row["metrics"]["reason"]


def test_fault_baseline_rejects_bad_summary(context, tmp_path, monkeypatch):
    bad_summaries = [
        {"cycles_completed": 4, "errors_observed": 1, "nops_completed": 8, "leaks": []},
        {"cycles_completed": 4, "errors_observed": 0, "nops_completed": 6, "leaks": []},
        {"cycles_completed": 4, "errors_observed": 0, "nops_completed": 8, "leaks": ["fd"]},
    ]
    for summary in bad_summaries:
        monkeypatch.setattr(
            ledger.RunContext,
            "run",
            lambda self, *args, _s=summary, **kwargs: cmd_result(stdout=json.dumps(_s) + "\n"),
        )
        row = run_stress._run_fault_injection(
            context, tmp_path / "fault_inject_probe", tmp_path / "libqual_interposer.so"
        )
        assert row["status"] == "FAIL"


# --- fuzz runner tests ------------------------------------------------------------------------


def test_abi_oracle_matches_full_tables():
    c_abi = valid_abi_report()
    rs_abi = copy.deepcopy(c_abi)
    problems, metrics = run_fuzz.compare_abi_oracles(c_abi, rs_abi)
    assert problems == []
    assert metrics["compared_structs"] == len(run_fuzz.MANDATORY_STRUCTS)
    assert metrics["compared_constants"] == len(run_fuzz.MANDATORY_CONSTANTS)
    assert metrics["op_last"] == 65
    assert metrics["register_last"] == 38


def test_abi_oracle_rejects_empty_or_small():
    empty_problems, _ = run_fuzz.compare_abi_oracles(
        {"constants": {}, "structs": {}}, {"constants": {}, "structs": {}}
    )
    assert any("< 30" in p for p in empty_problems)
    assert any("< 150" in p for p in empty_problems)

    malformed_problems, _ = run_fuzz.compare_abi_oracles({"constants": []}, {})
    assert any("malformed" in p for p in malformed_problems)

    c_abi = valid_abi_report()
    rs_missing_struct = copy.deepcopy(c_abi)
    del rs_missing_struct["structs"]["io_uring_zcrx_ifq_reg"]
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, rs_missing_struct)
    assert any("missing mandatory struct io_uring_zcrx_ifq_reg" in p for p in problems)

    rs_missing_const = copy.deepcopy(c_abi)
    del rs_missing_const["constants"]["IORING_OP_NOP128"]
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, rs_missing_const)
    assert any("missing mandatory constant IORING_OP_NOP128" in p for p in problems)

    rs_bad_last = copy.deepcopy(c_abi)
    rs_bad_last["constants"]["IORING_OP_LAST"] = 60
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, rs_bad_last)
    assert any("IORING_OP_LAST=60, expected 65" in p for p in problems)

    rs_missing_field = copy.deepcopy(c_abi)
    del rs_missing_field["structs"]["io_uring_sqe"]["fields"]["user_data"]
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, rs_missing_field)
    assert any("missing mandatory field user_data" in p for p in problems)


def test_abi_oracle_catches_offset_corruption():
    c_abi = valid_abi_report()
    corrupt = copy.deepcopy(c_abi)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, corrupt)
    assert any("field offset io_uring_sqe.user_data mismatch" in p for p in problems)

    bad_size = copy.deepcopy(c_abi)
    bad_size["structs"]["io_uring_cqe"]["size"] += 8
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, bad_size)
    assert any("struct io_uring_cqe.size mismatch" in p for p in problems)

    bad_const = copy.deepcopy(c_abi)
    bad_const["constants"]["IORING_SETUP_SQ_REWIND"] += 1
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, bad_const)
    assert any("constant IORING_SETUP_SQ_REWIND mismatch" in p for p in problems)


def test_abi_oracle_rejects_bool_values():
    c_abi = valid_abi_report()
    bad_bool = copy.deepcopy(c_abi)
    bad_bool["constants"]["IORING_OP_NOP"] = True
    problems, _ = run_fuzz.compare_abi_oracles(c_abi, bad_bool)
    assert any("constant IORING_OP_NOP mismatch" in p for p in problems)


def test_uapi_missing_emits_unavailable(context, tmp_path, monkeypatch):
    monkeypatch.setattr(
        prepare_host,
        "kernel_uapi",
        lambda: {"available": False, "path": None, "detail": "no kernel build headers"},
    )
    abi_row, neg_row = run_fuzz._run_abi_cases(context, tmp_path / "target", {"TMPDIR": str(tmp_path)})
    assert abi_row["status"] == "UNAVAILABLE"
    assert neg_row["status"] == "UNAVAILABLE"
    # Negative controls MUST fail reconciliation when unavailable.
    fuzz_row = context.row("fuzz_stateful_targets", "PASS", {"total_runs": 80000}, cmd_result())
    problems = ledger.reconcile([abi_row, fuzz_row, neg_row], context.matrix["fuzz"], "quick", False)
    assert any("neg_uapi_offset_corrupt" in p and "UNAVAILABLE" in p for p in problems)


def test_parse_libfuzzer_runs():
    assert run_fuzz.parse_libfuzzer_runs("Done 20000 runs in 1 second(s)\n") == 20000
    assert run_fuzz.parse_libfuzzer_runs("stat::number_of_executed_units: 50000\n") == 50000
    assert run_fuzz.parse_libfuzzer_runs("#12345\tDONE   cov: 88 ft: 99\n") == 12345
    assert run_fuzz.parse_libfuzzer_runs("AddressSanitizer: heap-buffer-overflow\n") is None


def test_fuzz_target_rejects_short_or_failed():
    full = cmd_result(stderr="#20000 DONE cov: 50\nDone 20000 runs in 0 second(s)\n")
    ok, info = run_fuzz.evaluate_fuzz_target("fuzz_uapi_cqe", full, 20000)
    assert ok and info["runs"] == 20000

    short = cmd_result(stderr="Done 100 runs in 0 second(s)\n")
    ok, info = run_fuzz.evaluate_fuzz_target("fuzz_uapi_cqe", short, 20000)
    assert not ok and "< 20000" in str(info["error"])

    no_runs = cmd_result(stderr="INFO: no runs reported\n")
    ok, info = run_fuzz.evaluate_fuzz_target("fuzz_uapi_cqe", no_runs, 20000)
    assert not ok and "None" in str(info["error"])

    crashed = cmd_result(returncode=77, stderr="Done 20000 runs in 1 second(s)\n")
    ok, info = run_fuzz.evaluate_fuzz_target("fuzz_slab_stateful", crashed, 20000)
    assert not ok and "exited with 77" in str(info["error"])

    timed = cmd_result(returncode=-9, timed_out=True, stderr="Done 20000 runs in 1 second(s)\n")
    ok, info = run_fuzz.evaluate_fuzz_target("fuzz_buffer_ring", timed, 20000)
    assert not ok and "timed out" in str(info["error"])


def test_fuzz_runner_reconciles_with_ledger(context, monkeypatch):
    monkeypatch.setattr(
        prepare_host,
        "_tool",
        lambda cmd: {"available": False, "detail": "cargo-fuzz missing"},
    )
    missing_row = run_fuzz._run_fuzz_targets(context, {"TMPDIR": str(context.out_dir)})
    assert missing_row["status"] == "UNAVAILABLE"

    done = cmd_result()
    abi_row = context.row("fuzz_uapi_abi_oracle", "PASS", {"compared_structs": 43}, done)
    neg_row = context.row("neg_uapi_offset_corrupt", "NEG_CAUGHT", {"detected": "mismatch"}, done)
    fuzz_row = context.row("fuzz_stateful_targets", "PASS", {"total_runs": 80000}, done)
    monkeypatch.setattr(run_fuzz, "_run_abi_cases", lambda *_: (abi_row, neg_row))
    monkeypatch.setattr(run_fuzz, "_run_fuzz_targets", lambda *_: fuzz_row)
    rows = run_fuzz.run_suite(context)
    assert ledger.reconcile(rows, context.matrix["fuzz"], "quick", True) == []


def test_abi_runner_fails_on_mismatched_oracles(context, tmp_path, monkeypatch):
    c_abi = valid_abi_report()
    rs_mismatch = copy.deepcopy(c_abi)
    rs_mismatch["constants"]["IORING_SETUP_SQ_REWIND"] += 1
    rs_corrupt = copy.deepcopy(c_abi)
    rs_corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4

    monkeypatch.setattr(
        prepare_host,
        "kernel_uapi",
        lambda: {"available": True, "path": "/usr/lib/fake-uapi", "detail": "ok"},
    )
    monkeypatch.setattr(run_fuzz.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(self, command, label, timeout_s, env=None, preload=None, cwd=None):
        del self, command, timeout_s, env, preload, cwd
        if label == "fuzz/run_abi_oracle_c":
            return cmd_result(stdout=json.dumps(c_abi))
        if label == "fuzz/run_uapi_oracle_rs":
            return cmd_result(stdout=json.dumps(rs_mismatch))
        if label == "fuzz/run_uapi_oracle_rs_corrupt":
            return cmd_result(stdout=json.dumps(rs_corrupt))
        return cmd_result()

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    abi_row, neg_row = run_fuzz._run_abi_cases(
        context, tmp_path / "target", {"TMPDIR": str(tmp_path)}
    )
    assert abi_row["status"] == "FAIL"
    assert "IORING_SETUP_SQ_REWIND" in abi_row["metrics"]["reason"]
    assert neg_row["status"] == "NEG_CAUGHT"


def test_abi_runner_rejects_uncaught_corrupt(context, tmp_path, monkeypatch):
    c_abi = valid_abi_report()
    rs_ok = copy.deepcopy(c_abi)

    monkeypatch.setattr(
        prepare_host,
        "kernel_uapi",
        lambda: {"available": True, "path": "/usr/lib/fake-uapi", "detail": "ok"},
    )
    monkeypatch.setattr(run_fuzz.shutil, "which", lambda name: f"/usr/bin/{name}")

    # When `--corrupt-offset` produces an uncorrupted table, the negative control MUST FAIL.
    def fake_run_uncaught(self, command, label, timeout_s, env=None, preload=None, cwd=None):
        del self, command, timeout_s, env, preload, cwd
        if label in (
            "fuzz/run_abi_oracle_c",
            "fuzz/run_uapi_oracle_rs",
            "fuzz/run_uapi_oracle_rs_corrupt",
        ):
            return cmd_result(stdout=json.dumps(rs_ok))
        return cmd_result()

    monkeypatch.setattr(ledger.RunContext, "run", fake_run_uncaught)
    abi_row, neg_row = run_fuzz._run_abi_cases(
        context, tmp_path / "target", {"TMPDIR": str(tmp_path)}
    )
    assert abi_row["status"] == "PASS"
    assert neg_row["status"] == "FAIL"
    assert "failed to catch" in neg_row["metrics"]["reason"]


def test_fuzz_runner_fails_on_target_error(context, tmp_path, monkeypatch):
    monkeypatch.setattr(
        prepare_host,
        "_tool",
        lambda cmd: {"available": True, "detail": "cargo-fuzz 0.13"},
    )
    build_env = {
        "CARGO_TARGET_DIR": str(tmp_path / "target"),
        "CARGO_BUILD_JOBS": "4",
        "TMPDIR": str(tmp_path),
    }

    for bad_result in (
        cmd_result(returncode=0, stderr="Done 100 runs in 0 second(s)\n"),
        cmd_result(returncode=77, stderr="Done 20000 runs in 1 second(s)\n"),
        cmd_result(returncode=-9, timed_out=True, stderr="Done 20000 runs in 1 second(s)\n"),
    ):
        def fake_run(self, command, label, timeout_s, env=None, preload=None, cwd=None):
            del self, command, timeout_s, env, preload, cwd
            if label == "fuzz/cargo_metadata":
                return cmd_result(stdout="{}")
            if label == "fuzz/fuzz_slab_stateful":
                return bad_result
            return cmd_result(stderr="Done 20000 runs in 0 second(s)\n")

        monkeypatch.setattr(ledger.RunContext, "run", fake_run)
        row = run_fuzz._run_fuzz_targets(context, build_env)
        assert row["status"] == "FAIL"
        assert row["metrics"]["targets_total"] == 4
        assert row["metrics"]["targets_passed"] == 3
        assert "fuzz_slab_stateful" in row["metrics"]["reason"]
