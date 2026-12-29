"""UAPI layout comparison and stateful fuzzing suite."""
import ledger

SUITE_NAME = "fuzz"


def run_suite(ctx: ledger.RunContext) -> list[dict]:
    return ctx.unavailable(SUITE_NAME, "the suite has no probes yet")


if __name__ == "__main__":
    raise SystemExit(ledger.suite_main(SUITE_NAME, run_suite))
