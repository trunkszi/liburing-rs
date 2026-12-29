"""Weak-memory suite: herd7 litmus tests and Loom protocol models."""
import ledger

SUITE_NAME = "model"


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    return ctx.unavailable(SUITE_NAME, "the suite has no probes yet")


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
