"""Require both Miri borrow models and terminal-CQE evidence from the kernel."""
import re
import time

import ledger

SUITE_NAME = "ub_dma"
BORROWS = "ub_static_borrows_or_san"
NEG = "neg_early_release_on_cancel"
PURE = ["buffer_ring::", "fixed_buffers::"]
# A renamed module can silently drop one filter while the other still runs.
REQUIRED_INTERNAL = ("buffer_ring::storage::tests::descriptor_tail_survives_wraparound",
                     "fixed_buffers::unit_lifecycle_scenario::cancelled_buffer_waits_for_target_completion")


def miri_jobs(seeds):
    for model in ("stacked", "tree"):
        env = {"MIRIFLAGS": ledger.build_miri_flags(seeds, tree_borrows=model == "tree")}
        base = ["cargo", "miri", "test", "--locked"]
        yield f"{model}_public", base + ["-p", "qual-ub-dma", "--tests"], env
        yield f"{model}_internal", base + [
            "--manifest-path", "../Cargo.toml", "-p", "liburing", "--lib", "--", *PURE], env


def passed(result, seeds, required=()):
    if result.timed_out or result.returncode:
        return 0
    if any(result.stdout.splitlines().count(f"test {name} ... ok") != seeds for name in required):
        return 0
    # Cargo also starts empty lib and bin test harnesses with --tests.
    counts = [int(n) for n in re.findall(
        r"^test result: ok\. (\d+) passed; 0 failed;", result.stdout, re.M) if int(n)]
    return sum(counts) if len(counts) == seeds else 0


def check_borrows(ctx):
    budget = ctx.budget(BORROWS)
    started = time.monotonic()
    metrics = {"seeds": budget["seeds"], "logs": [], "passed": 0}
    for name, command, env in miri_jobs(budget["seeds"]):
        remaining = budget["timeout_s"] - (time.monotonic() - started)
        result = ctx.run(command, name, max(0, remaining), env)
        metrics["logs"].append(result.log_path)
        required = REQUIRED_INTERNAL if name.endswith("_internal") else ()
        metrics[name] = passed(result, budget["seeds"], required)
        metrics["passed"] += metrics[name]
        if not metrics[name]:
            metrics["reason"] = f"{name}: failed or incomplete Miri run"
            break
    status = "FAIL" if "reason" in metrics else "PASS"
    return ctx.row(BORROWS, status, metrics, result,
                   elapsed_ms=(time.monotonic() - started) * 1000)


def check_probe(ctx, case):
    budget = ctx.budget(case)
    rounds = budget["iterations"]
    path = ctx.out_dir / f"{case}.jsonl"
    path.unlink(missing_ok=True)
    result = ctx.run(["cargo", "run", "--locked", "-p", "qual-ub-dma", "--bin",
                      "poisoned_dma_probe", "--", case, str(rounds), path],
                     case, budget["timeout_s"])
    if result.timed_out or result.returncode:
        return ctx.row(case, "FAIL", {"reason": f"probe exit {result.returncode}, "
                                      f"timeout={result.timed_out}"}, result)
    try:
        rows = ctx.rows_from_outcomes(path, result) if path.is_file() else []
    except ValueError as error:
        return ctx.row(case, "FAIL", {"reason": f"invalid probe outcome: {error}"}, result)
    if len(rows) != 1 or rows[0]["case_id"] != case:
        return ctx.row(case, "FAIL", {"reason": "missing or unexpected probe outcome"}, result)
    row = rows[0]
    if row["status"] in ("PASS", "NEG_CAUGHT"):
        keys = ["iterations"]
        if case == NEG:
            keys.extend(["late_efault", "canary_changes"])
        if any(row["metrics"].get(k) != rounds for k in keys):
            return ctx.row(case, "FAIL", {"reason": "incomplete probe evidence"}, result)
    return row


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    return [check_borrows(ctx) if case.case_id == BORROWS else check_probe(ctx, case.case_id)
            for case in ctx.matrix[SUITE_NAME]]


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
