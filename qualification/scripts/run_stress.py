"""Kernel stress suite: ring modes, signals, and seccomp syscall fault injection."""
import errno
import json
import os
import re
import shutil
from collections.abc import Mapping
from pathlib import Path

import ledger

SUITE_NAME = "stress"

FAULT_OPS = ("io_uring_setup", "io_uring_register", "io_uring_enter", "mmap")
FAULT_ERRNOS = (
    ("EINTR", errno.EINTR),
    ("ENOMEM", errno.ENOMEM),
    ("EPERM", errno.EPERM),
)


def parse_hit_file(text: str) -> int | None:
    """Parse `hits=<N>` written by `interposer.c`."""
    match = re.fullmatch(r"hits=(\d+)\s*", text)
    return int(match.group(1)) if match else None


def evaluate_fault_point(
    op: str,
    errno_name: str,
    call_index: int,
    result: ledger.CommandResult,
    hit_text: str | None,
) -> tuple[bool, dict]:
    """Validate one seccomp fault-injection point; hits == 0, leaks, or crashes fail."""
    hits = parse_hit_file(hit_text) if hit_text is not None else None
    leaks: list[str] = []
    probe_error: str | None = None
    if result.stdout.strip():
        try:
            payload = json.loads(result.stdout.strip().splitlines()[-1])
            if isinstance(payload, dict) and isinstance(payload.get("leaks"), list):
                leaks = [str(item) for item in payload["leaks"]]
            else:
                probe_error = "fault probe emitted malformed summary JSON"
        except json.JSONDecodeError as err:
            probe_error = f"fault probe emitted invalid JSON: {err}"
    else:
        probe_error = "fault probe produced no summary output"

    label = f"{op}@{call_index}({errno_name})"
    info: dict[str, object] = {
        "op": op,
        "errno": errno_name,
        "call_index": call_index,
        "hits": hits if hits is not None else 0,
        "returncode": result.returncode,
        "timed_out": result.timed_out,
        "leaks": leaks,
        "log_path": result.log_path,
    }
    if result.timed_out:
        info["error"] = f"{label}: timed out"
        return False, info
    if result.returncode != 0:
        detail = f"leaks={leaks}" if leaks else f"rc={result.returncode}"
        info["error"] = f"{label}: failed ({detail})"
        return False, info
    if hits is None or hits <= 0:
        info["error"] = f"{label}: injection did not fire (hits={hits!r})"
        return False, info
    if probe_error is not None:
        info["error"] = f"{label}: {probe_error}"
        return False, info
    if leaks:
        info["error"] = f"{label}: leaked resources: {'; '.join(leaks)}"
        return False, info
    return True, info


def _build_env(target_dir: Path) -> dict[str, str]:
    tmp_dir = target_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "CARGO_TARGET_DIR": str(target_dir),
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "4"),
        "TMPDIR": str(tmp_dir),
    }
    if "RUSTC_WRAPPER" in os.environ:
        env["RUSTC_WRAPPER"] = os.environ["RUSTC_WRAPPER"]
    elif shutil.which("sccache"):
        env["RUSTC_WRAPPER"] = "sccache"
    return env


def _collect_probe_row(
    ctx: ledger.RunContext,
    case_id: str,
    outcome_path: Path,
    result: ledger.CommandResult,
) -> dict:
    if not outcome_path.is_file() or not outcome_path.read_text().strip():
        reason = (
            "probe timed out without writing outcome"
            if result.timed_out
            else f"probe exited with {result.returncode} without writing outcome"
        )
        return ctx.row(case_id, "FAIL", {"reason": reason}, result)
    rows = ctx.rows_from_outcomes(outcome_path, result)
    matching = [row for row in rows if row["case_id"] == case_id]
    if len(matching) != 1:
        return ctx.row(
            case_id,
            "FAIL",
            {"reason": f"expected 1 outcome for {case_id}, got {len(matching)}"},
            result,
        )
    return matching[0]


def _build_stress_artifacts(
    ctx: ledger.RunContext, target_dir: Path, build_env: Mapping[str, str]
) -> tuple[bool, str, ledger.CommandResult | None, Path]:
    interposer_so = target_dir / "libqual_interposer.so"
    cargo_res = ctx.run(
        [
            "cargo", "build", "--manifest-path", ledger.ROOT / "Cargo.toml",
            "--locked", "--release", "-p", "qual-stress", "--bins",
        ],
        "stress/build_bins",
        300.0,
        env=build_env,
    )
    if cargo_res.timed_out or cargo_res.returncode != 0:
        return (
            False,
            f"failed to build qual-stress bins (rc={cargo_res.returncode}, timed_out={cargo_res.timed_out})",
            cargo_res,
            interposer_so,
        )

    cc = shutil.which("cc")
    if cc is None:
        return False, "C compiler `cc` not found on PATH", cargo_res, interposer_so

    cc_res = ctx.run(
        [
            cc, "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
            ledger.ROOT / "stress/csrc/interposer.c", "-o", interposer_so,
        ],
        "stress/build_interposer",
        60.0,
        env={"TMPDIR": build_env["TMPDIR"]},
    )
    if cc_res.timed_out or cc_res.returncode != 0:
        return (
            False,
            f"failed to build libqual_interposer.so (rc={cc_res.returncode}, timed_out={cc_res.timed_out})",
            cc_res,
            interposer_so,
        )
    return True, "", cc_res, interposer_so


def _run_fault_injection(
    ctx: ledger.RunContext,
    probe_bin: Path,
    interposer_so: Path,
) -> dict:
    budget = ctx.budget("stress_fault_inject_setup_register")
    max_call_index = int(budget["max_call_index"])
    total_timeout = float(budget["timeout_s"])
    total_points = len(FAULT_OPS) * len(FAULT_ERRNOS) * max_call_index
    per_point_timeout = max(15.0, min(60.0, total_timeout / max(1, total_points) * 4.0))

    hit_dir = ctx.out_dir / "stress_fault_hits"
    hit_dir.mkdir(parents=True, exist_ok=True)

    # Baseline clean run without preload confirms zero inherent errors, leaks, or dropped NOPs.
    base_res = ctx.run(
        [probe_bin, "--cycles", str(max_call_index)],
        "stress/fault_baseline",
        per_point_timeout,
    )
    base_reason: str | None = None
    if base_res.timed_out or base_res.returncode != 0:
        base_reason = (
            f"baseline fault probe failed without injection "
            f"(rc={base_res.returncode}, timed_out={base_res.timed_out})"
        )
    else:
        try:
            base_summary = json.loads(base_res.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as err:
            base_reason = f"baseline fault probe emitted invalid summary JSON: {err}"
        else:
            expected_nops = max_call_index * 2
            if not isinstance(base_summary, dict):
                base_reason = "baseline fault probe summary is not an object"
            elif base_summary.get("errors_observed") != 0:
                base_reason = (
                    f"baseline fault probe observed errors without injection: "
                    f"{base_summary.get('errors_observed')!r}"
                )
            elif base_summary.get("nops_completed") != expected_nops:
                base_reason = (
                    f"baseline fault probe completed {base_summary.get('nops_completed')!r} NOPs "
                    f"(expected {expected_nops})"
                )
            elif base_summary.get("leaks"):
                base_reason = f"baseline fault probe leaked resources: {base_summary.get('leaks')!r}"
    if base_reason is not None:
        return ctx.row(
            "stress_fault_inject_setup_register",
            "FAIL",
            {"reason": base_reason},
            base_res,
        )

    total_hits = 0
    passed_points = 0
    failures: list[str] = []
    per_op_hits: dict[str, int] = {op: 0 for op in FAULT_OPS}
    total_elapsed = base_res.elapsed_ms
    last_res = base_res

    for op in FAULT_OPS:
        for errno_name, errno_num in FAULT_ERRNOS:
            for call_index in range(1, max_call_index + 1):
                hit_file = hit_dir / f"{op}_{errno_name}_{call_index}.hits"
                hit_file.unlink(missing_ok=True)
                inject_env = {
                    "QUAL_INJECT_OP": op,
                    "QUAL_INJECT_AT": str(call_index),
                    "QUAL_INJECT_ERRNO": str(errno_num),
                    "QUAL_INJECT_HIT_FILE": str(hit_file),
                    "QUAL_INJECT_MMAP_FD_ONLY": "1",
                }
                # Direct exec of probe_bin with LD_PRELOAD: never wrap in a launcher.
                res = ctx.run(
                    [probe_bin, "--cycles", str(max_call_index)],
                    f"stress/fault_{op}_{errno_name}_{call_index}",
                    per_point_timeout,
                    env=inject_env,
                    preload=interposer_so,
                )
                last_res = res
                total_elapsed += res.elapsed_ms
                hit_text = hit_file.read_text() if hit_file.is_file() else None
                ok, info = evaluate_fault_point(op, errno_name, call_index, res, hit_text)
                hits = int(info["hits"])
                total_hits += hits
                per_op_hits[op] += hits
                if ok:
                    passed_points += 1
                else:
                    failures.append(str(info["error"]))

    metrics: dict[str, object] = {
        "max_call_index": max_call_index,
        "points_total": total_points,
        "points_passed": passed_points,
        "total_hits": total_hits,
        "per_op_hits": per_op_hits,
        "ops": list(FAULT_OPS),
        "errnos": [name for name, _ in FAULT_ERRNOS],
    }
    if failures or passed_points != total_points or total_hits < total_points:
        metrics["reason"] = "; ".join(failures[:6]) or "fault injection count mismatch"
        metrics["failure_count"] = len(failures)
        return ctx.row(
            "stress_fault_inject_setup_register",
            "FAIL",
            metrics,
            last_res,
            elapsed_ms=total_elapsed,
        )
    return ctx.row(
        "stress_fault_inject_setup_register",
        "PASS",
        metrics,
        last_res,
        elapsed_ms=total_elapsed,
    )


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    target_dir = ledger.ROOT / "target"
    build_env = _build_env(target_dir)

    built, build_err, build_res, interposer_so = _build_stress_artifacts(ctx, target_dir, build_env)
    if not built:
        status = "UNAVAILABLE" if "not found on PATH" in build_err else "FAIL"
        return [
            ctx.row(case.case_id, status, {"reason": build_err}, build_res)
            for case in ctx.matrix[SUITE_NAME]
        ]

    release_dir = target_dir / "release"
    mode_bin = release_dir / "mode_matrix_stress"
    signal_bin = release_dir / "signal_overflow_stress"
    fault_bin = release_dir / "fault_inject_probe"

    outcomes_dir = ctx.out_dir / "stress_outcomes"
    outcomes_dir.mkdir(parents=True, exist_ok=True)
    direct_dir = ctx.out_dir / "stress_direct"
    direct_dir.mkdir(parents=True, exist_ok=True)

    # 1. stress_mode_matrix
    m_budget = ctx.budget("stress_mode_matrix")
    m_out = outcomes_dir / "mode_matrix.jsonl"
    m_out.unlink(missing_ok=True)
    m_entries = ",".join(str(v) for v in m_budget["ring_entries"])
    m_res = ctx.run(
        [
            mode_bin,
            "--out", m_out,
            "--ring-entries", m_entries,
            "--operations", str(m_budget["operations"]),
            "--direct-dir", direct_dir,
        ],
        "stress/mode_matrix",
        float(m_budget["timeout_s"]),
    )
    mode_row = _collect_probe_row(ctx, "stress_mode_matrix", m_out, m_res)

    # 2. stress_signal_overflow
    s_budget = ctx.budget("stress_signal_overflow")
    s_out = outcomes_dir / "signal_overflow.jsonl"
    s_out.unlink(missing_ok=True)
    s_entries = ",".join(str(v) for v in s_budget["ring_entries"])
    s_res = ctx.run(
        [
            signal_bin,
            "--out", s_out,
            "--ring-entries", s_entries,
            "--signal-hz", str(s_budget["signal_hz"]),
            "--duration-s", str(s_budget["duration_s"]),
        ],
        "stress/signal_overflow",
        float(s_budget["timeout_s"]),
    )
    signal_row = _collect_probe_row(ctx, "stress_signal_overflow", s_out, s_res)

    # 3. stress_fault_inject_setup_register
    fault_row = _run_fault_injection(ctx, fault_bin, interposer_so)

    # 4. neg_drop_enobufs_rearm
    n_budget = ctx.budget("neg_drop_enobufs_rearm")
    n_out = outcomes_dir / "neg_enobufs.jsonl"
    n_out.unlink(missing_ok=True)
    n_res = ctx.run(
        [
            mode_bin,
            "--out", n_out,
            "--neg-drop-enobufs-rearm",
            "--stall-ms", str(n_budget["stall_ms"]),
        ],
        "stress/neg_drop_enobufs_rearm",
        float(n_budget["timeout_s"]),
    )
    neg_row = _collect_probe_row(ctx, "neg_drop_enobufs_rearm", n_out, n_res)

    return [mode_row, signal_row, fault_row, neg_row]


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
