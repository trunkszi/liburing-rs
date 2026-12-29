"""Exercise the verdicts without a kernel ring, herd7, or Miri."""
import json
from pathlib import Path

import pytest

import ledger
import run_model as model
import run_ub_dma as dma


def context(tmp_path, mode="quick"):
    return ledger.RunContext(mode, tmp_path, True,
                             {"kernel": "test", "cpu": "test", "numa_nodes": 1}, "a" * 40)


def result(output="", code=0, timeout=False):
    return ledger.CommandResult("cmd", code, output, "", 1.0, "logs/run.log", timeout)


def summary(count):
    return f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"


@pytest.mark.parametrize("code,timeout", [(1, False), (-9, False), (0, True)])
def test_failed_command_invalidates_output(code, timeout):
    assert model.observation(result("Observation sq Sometimes 1 2", code, timeout)) == "failed"
    assert not model.loom_passed(result(summary(5), code, timeout), False)
    assert not dma.passed(result(summary(3), code, timeout), 1)


def test_empty_or_partial_runs_fail():
    assert not model.loom_passed(result(summary(0)), False)
    assert not model.loom_passed(result(summary(1)), True)
    assert not dma.passed(result(summary(0)), 1)
    assert not dma.passed(result(summary(3)), 2)
    assert dma.passed(result(summary(0) + summary(3) * 2), 2) == 6
    assert model.observation(result("Observation sq Sometimes 0 2")) == "invalid"
    assert model.observation(result("Observation sq Never 0 0")) == "invalid"


@pytest.mark.parametrize("missing", ["x86_64", "aarch64", "loom", None])
def test_control_needs_all_witnesses(monkeypatch, tmp_path, missing):
    def run(self, command, name, timeout, env=None):
        if command[0] == "herd7":
            path = Path(command[1])
            assert path.suffix == ".litmus"
            if path.stem == model.NEG and path.parent.name != missing:
                return result("Observation sq Sometimes 1 1")
            return result("Observation sq Never 0 2")
        assert env == {"LOOM_MAX_PREEMPTIONS": "3"}
        if name == model.NEG:
            assert command[-2:] == ["--exact", "neg_missing_sq_release_loom"]
            caught = "test neg_missing_sq_release_loom - should panic ... ok\n"
            return result(summary(0) if missing == "loom" else caught + summary(1))
        assert command[-2:] == ["--skip", "neg_missing_sq_release_loom"]
        return result(summary(5))

    monkeypatch.setattr(model.shutil, "which", lambda _: "herd7")
    monkeypatch.setattr(ledger.RunContext, "run", run)
    rows = model.run_suite(context(tmp_path, "full"))
    assert len(rows) == 12
    assert all(row["status"] == "PASS" for row in rows[:-1])
    assert rows[-1]["status"] == ("FAIL" if missing else "NEG_CAUGHT")


@pytest.mark.parametrize("seeds", [2, 16])
def test_miri_jobs_cover_both_layers(seeds):
    jobs = list(dma.miri_jobs(seeds))
    assert len(jobs) == 4
    for name, command, env in jobs:
        flags = env["MIRIFLAGS"].split()
        assert "-Zthreads=1" in flags
        assert "-Zmiri-strict-provenance" in flags
        assert "-Zmiri-preemption-rate=0.05" in flags
        assert f"-Zmiri-many-seeds=0..{seeds}" in flags
        assert ("-Zmiri-tree-borrows" in flags) == name.startswith("tree")
        assert "--locked" in command
        if name.endswith("internal"):
            assert "--lib" in command and "buffer_ring::recovery::" in command
        else:
            assert "qual-ub-dma" in command and "--tests" in command


@pytest.mark.parametrize("code,timeout,changes,status,expected", [
    (0, False, 20, "NEG_CAUGHT", "NEG_CAUGHT"), (0, False, 19, "NEG_CAUGHT", "FAIL"),
    (0, False, 20, "PASS", "FAIL"),
    (1, False, 20, "NEG_CAUGHT", "FAIL"), (0, True, 20, "NEG_CAUGHT", "FAIL"),
])
def test_dma_evidence(monkeypatch, tmp_path, code, timeout, changes, status, expected):
    def run(self, command, name, timeout_s):
        assert command[-3:-1] == [dma.NEG, "20"]
        Path(command[-1]).write_text(json.dumps({
            "case_id": name, "engine": ledger.ENGINE, "status": status, "elapsed_ms": 1,
            "metrics": {"iterations": 20, "canary_changes": changes, "late_efault": 20},
        }))
        return result("", code, timeout)

    monkeypatch.setattr(ledger.RunContext, "run", run)
    assert dma.check_probe(context(tmp_path), dma.NEG)["status"] == expected
