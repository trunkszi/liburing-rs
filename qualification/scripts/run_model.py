"""Check architecture litmus observations and bounded Rust protocol replicas."""
import re
import shutil

import ledger

SUITE_NAME = "model"
NEG = "neg_missing_sq_release"
LOOM = "model_checker_protocol"
ARCHES = {"x86": "x86_64", "arm64": "aarch64"}


def observation(result):
    if result.returncode or result.timed_out:
        return "failed"
    matches = re.findall(r"^Observation \S+ (\w+) (\d+) (\d+)\s*$", result.stdout, re.M)
    if len(matches) == 1:
        verdict, yes, no = matches[0]
        if int(no) > 0 and ((verdict == "Never" and int(yes) == 0)
                            or (verdict == "Sometimes" and int(yes) > 0)):
            return verdict
    return "invalid"


def loom_passed(result, negative):
    if result.returncode or result.timed_out:
        return 0
    passed = re.findall(r"^test result: ok\. (\d+) passed; 0 failed;", result.stdout, re.M)
    if len(passed) != 1:
        return 0
    if negative and f"test {NEG}_loom - should panic ... ok" not in result.stdout:
        return 0
    return int(passed[0])


def verdict(ctx, case, results, metrics, ok):
    status = "NEG_CAUGHT" if case == NEG else "PASS"
    metrics["logs"] = [r.log_path for r in results]
    if not ok or any(r.returncode or r.timed_out for r in results):
        status = "FAIL"
        metrics["reason"] = "missing or unexpected model observation"
    return ctx.row(case, status, metrics, results[0],
                   elapsed_ms=sum(r.elapsed_ms for r in results))


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    if not shutil.which("herd7"):
        return ctx.unavailable(SUITE_NAME, "herd7 not found")
    rows = []
    for case in ctx.matrix[SUITE_NAME]:
        if not case.case_id.startswith("herd7_"):
            continue
        name = case.case_id
        _, arch, stem = name.split("_", 2)
        path = ledger.ROOT / "model/litmus" / ARCHES[arch] / f"{stem}.litmus"
        result = ctx.run(["herd7", path], name, ctx.budget(name)["timeout_s"])
        seen = observation(result)
        rows.append(verdict(ctx, name, [result], {"observation": seen}, seen == "Never"))

    bound = ctx.budget(LOOM)["preemption_bound"]

    def loom(negative):
        name = NEG if negative else LOOM
        flag = "--exact" if negative else "--skip"
        return ctx.run(["cargo", "test", "--locked", "-p", "qual-model", "--test",
                        "loom_protocols", "--", flag, f"{NEG}_loom"], name,
                       ctx.budget(name)["timeout_s"], {"LOOM_MAX_PREEMPTIONS": str(bound)})

    positive = loom(False)
    count = loom_passed(positive, False)
    rows.append(verdict(ctx, LOOM, [positive], {"passed": count, "preemption_bound": bound},
                        count >= 5))
    controls = [ctx.run(["herd7", f"model/litmus/{arch}/{NEG}.litmus"], f"{NEG}_{arch}",
                        ctx.budget(NEG)["timeout_s"]) for arch in ARCHES.values()]
    seen = {arch: observation(r) for arch, r in zip(ARCHES.values(), controls)}
    negative = loom(True)
    caught = loom_passed(negative, True)
    rows.append(verdict(ctx, NEG, [negative, *controls], {**seen, "loom_caught": caught},
                        caught == 1 and all(v == "Sometimes" for v in seen.values())))
    return rows


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
