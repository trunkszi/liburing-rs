"""Run the qualification suites and reconcile their results with the case matrix."""
import argparse
import importlib

import ledger


def load_runner(suite: str) -> ledger.SuiteRunner:
    """Import `run_<suite>.py` and check that it serves the suite it is named after."""
    module = importlib.import_module(f"run_{suite}")
    if module.SUITE_NAME != suite:
        raise ledger.ContractError(f"run_{suite}.py declares the suite {module.SUITE_NAME}")
    return module.run_suite


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--prepare", action="store_true",
                        help="probe the host first and store the report as host.json")
    ledger.add_run_options(parser)
    options = parser.parse_args()
    suites = ledger.SUITES if options.suite == "all" else (options.suite,)
    return ledger.execute({suite: load_runner(suite) for suite in suites}, options.mode,
                          options.out_dir, options.strict_tools, options.prepare)


if __name__ == "__main__":
    raise SystemExit(main())
