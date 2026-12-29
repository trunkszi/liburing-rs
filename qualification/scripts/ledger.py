"""Result contract, child process ownership and verdict of a qualification run."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import time
import traceback
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import prepare_host

ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT / "specs"
ENGINE = "liburing-rs"
MODES = ("quick", "full")
LOCK_PATH = Path("/run/lock/uring-qual.lock")
LOCK_MARKER = "QUAL_LOCK_HELD"
INTERPOSER_PREFIXES = ("QUAL_INJECT_", "QUAL_SYSCALL_")
RESULT_FILES = ("results.jsonl", "summary.json")

SCHEMA = json.loads((SPECS / "result_schema.json").read_text())
SUITES = tuple(SCHEMA["properties"]["suite"]["enum"])
STATUSES = tuple(SCHEMA["properties"]["status"]["enum"])


class ContractError(ValueError):
    """The specification files or a result row break the shared contract."""


# --- shared specification files ---------------------------------------------------------------

def verify_specs(root: Path = ROOT) -> None:
    """Compare the files shared between repositories with their recorded checksums."""
    recorded = {}
    for line in (root / "specs/SHA256SUMS").read_text().splitlines():
        entry = re.fullmatch(r"([0-9a-f]{64})  (\S+)", line)
        # The interposer's directory differs between repositories, so sha256sum must skip it.
        note = re.fullmatch(r"# interposer\.c ([0-9a-f]{64})", line)
        if entry:
            recorded[entry[2]] = entry[1]
        elif note:
            recorded["stress/csrc/interposer.c"] = note[1]
        elif not line.startswith("#"):
            raise ContractError(f"unexpected line in SHA256SUMS: {line!r}")
    litmus = {str(path.relative_to(root)) for path in root.glob("model/litmus/*/*.litmus")}
    expected = litmus | {"specs/result_schema.json", "specs/matrix.json", "fuzz/abi_oracle_c.c",
                         "stress/csrc/interposer.c"}
    if set(recorded) != expected:
        raise ContractError(f"SHA256SUMS lists the wrong files: {sorted(set(recorded) ^ expected)}")
    changed = [name for name, digest in sorted(recorded.items())
               if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest]
    if changed:
        raise ContractError(f"shared files differ from SHA256SUMS: {changed}")


# --- JSON Schema subset -----------------------------------------------------------------------

_TYPES = {
    "object": lambda value: isinstance(value, dict),
    "string": lambda value: isinstance(value, str),
    "boolean": lambda value: isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
}
_ANNOTATIONS = {"$schema", "title", "description"}
_KEYWORDS = {"type", "const", "enum", "minimum", "minLength", "pattern", "required", "properties",
             "additionalProperties", "allOf", "if", "then", "else"}


def _same(left: object, right: object) -> bool:
    # Python treats True and 1 as equal; JSON does not.
    return left == right and isinstance(left, bool) == isinstance(right, bool)


def violations(value: object, schema: Mapping, where: str = "row") -> list[str]:
    """List every violation of the schema subset that the contract uses."""
    unknown = set(schema) - _KEYWORDS - _ANNOTATIONS
    if unknown:
        raise ContractError(f"unsupported schema keywords: {sorted(unknown)}")
    found = []
    if "type" in schema and not _TYPES[schema["type"]](value):
        return [f"{where} is not of type {schema['type']}"]
    if "const" in schema and not _same(value, schema["const"]):
        found.append(f"{where} is not {schema['const']!r}")
    if "enum" in schema and not any(_same(value, option) for option in schema["enum"]):
        found.append(f"{where} has the unexpected value {value!r}")
    if "minimum" in schema and _TYPES["number"](value) and value < schema["minimum"]:
        found.append(f"{where} is below {schema['minimum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            found.append(f"{where} is too short")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{where} has the malformed value {value!r}")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        found += [f"{where} lacks {name}" for name in schema.get("required", ())
                  if name not in value]
        if schema.get("additionalProperties") is False:
            found += [f"{where} has the extra field {name}" for name in value.keys() - properties]
        for name, rule in properties.items():
            if name in value:
                found += violations(value[name], rule, f"{where}.{name}")
    for rule in schema.get("allOf", ()):
        found += violations(value, rule, where)
    if "if" in schema:
        branch = "else" if violations(value, schema["if"], where) else "then"
        found += violations(value, schema.get(branch, {}), where)
    return found


def validate_row(row: object) -> None:
    """Raise ContractError unless the row can be written to results.jsonl."""
    found = violations(row, SCHEMA)
    try:
        json.dumps(row, allow_nan=False)
    except (TypeError, ValueError) as error:
        found.append(f"row is not finite JSON: {error}")
    if found:
        raise ContractError("; ".join(found))


# --- case matrix and verdict ------------------------------------------------------------------

@dataclass(frozen=True)
class Case:
    """One case of the shared matrix. The engine `self` is resolved to this repository's."""

    suite: str
    case_id: str
    negative_control: bool
    engines: tuple[str, ...]
    accept: frozenset[str]
    budget: Mapping[str, Mapping]


def parse_matrix(matrix: Mapping, engine: str = ENGINE) -> dict[str, tuple[Case, ...]]:
    """Check the matrix and resolve its engines."""
    suites = {}
    for suite, entries in matrix["suites"].items():
        suites[suite] = tuple(Case(
            suite=suite,
            case_id=entry["case_id"],
            negative_control=entry["negative_control"],
            engines=tuple(engine if name == "self" else name for name in entry["engines"]),
            accept=frozenset(entry["accept"]),
            budget=entry["budget"],
        ) for entry in entries)
    if tuple(suites) != SUITES:
        raise ContractError(f"matrix suites differ from the schema: {list(suites)}")
    cases = [case for group in suites.values() for case in group]
    if len({case.case_id for case in cases}) != len(cases):
        raise ContractError("matrix repeats a case_id")
    for suite, group in suites.items():
        if sum(case.negative_control for case in group) != 1:
            raise ContractError(f"suite {suite} needs exactly one negative control")
    for case in cases:
        valid = (case.accept == {"NEG_CAUGHT"} if case.negative_control
                 else "PASS" in case.accept
                 and not case.accept & {"FAIL", "NEG_CAUGHT", "UNAVAILABLE"})
        if not valid or not case.accept <= set(STATUSES):
            raise ContractError(f"{case.case_id} accepts the wrong statuses")
        if set(case.budget) != set(MODES) or not case.engines:
            raise ContractError(f"{case.case_id} lacks a budget or an engine")
    return suites


def load_matrix(path: Path = SPECS / "matrix.json") -> dict[str, tuple[Case, ...]]:
    return parse_matrix(json.loads(path.read_text()))


def reconcile(rows: Iterable[Mapping], cases: Iterable[Case], mode: str, strict: bool) -> list[str]:
    """Compare the rows with the selected cases and explain every reason to fail the run.

    A missing tool is tolerated only for positive cases outside strict mode. A negative control
    that did not run proves nothing, so it always fails.
    """
    expected = {(case.suite, case.case_id, engine): case
                for case in cases for engine in case.engines}
    problems = []
    seen = Counter()
    for row in rows:
        key = (row["suite"], row["case_id"], row["engine"])
        label = f"{row['case_id']} [{row['engine']}]"
        case = expected.get(key)
        seen[key] += 1
        if case is None:
            problems.append(f"{label}: not in the selected matrix")
            continue
        if row["mode"] != mode:
            problems.append(f"{label}: ran in {row['mode']} mode")
        if row["negative_control"] != case.negative_control:
            problems.append(f"{label}: negative_control differs from the matrix")
        tolerated = row["status"] == "UNAVAILABLE" and not strict and not case.negative_control
        if row["status"] not in case.accept and not tolerated:
            reason = row["metrics"].get("reason", "")
            problems.append(f"{label}: {row['status']}{': ' if reason else ''}{reason}")
    problems += [f"{case_id} [{engine}]: {count} rows"
                 for (_, case_id, engine), count in seen.items() if count > 1]
    problems += [f"{case_id} [{engine}]: no result"
                 for _, case_id, engine in expected if (_, case_id, engine) not in seen]
    if not expected:
        problems.append("no case was selected")
    return problems


# --- child processes --------------------------------------------------------------------------

@contextlib.contextmanager
def host_lock(path: Path = LOCK_PATH) -> Iterator[None]:
    """Serialize heavy runs on this host.

    flock conflicts between two open files of the same process tree as well, so only the outermost
    entry point locks and the marker tells every nested one that the lock is already held.
    """
    if os.environ.get(LOCK_MARKER) == "1":
        yield
        return
    with path.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"waiting for {path}", file=sys.stderr, flush=True)
            fcntl.flock(handle, fcntl.LOCK_EX)
        previous = os.environ.get(LOCK_MARKER)
        os.environ[LOCK_MARKER] = "1"
        try:
            yield
        finally:
            if previous is None:
                del os.environ[LOCK_MARKER]
            else:
                os.environ[LOCK_MARKER] = previous


def child_env(extra: Mapping[str, str] | None = None,
              preload: Path | None = None) -> dict[str, str]:
    """Environment of a child process, free of inherited preloads and interposer settings."""
    extra = dict(extra or {})
    if "LD_PRELOAD" in extra:
        raise ValueError("pass the library as preload")
    if preload is None and any(key.startswith(INTERPOSER_PREFIXES) for key in extra):
        raise ValueError("interposer settings have no effect without its preload")
    env = {key: value for key, value in os.environ.items()
           if key != "LD_PRELOAD" and not key.startswith(INTERPOSER_PREFIXES)}
    env.update(extra)
    if preload is not None:
        env["LD_PRELOAD"] = str(preload)
    return env


def build_miri_flags(seeds: int, tree_borrows: bool = False, extra: Iterable[str] = ()) -> str:
    """MIRIFLAGS for `seeds` schedules under Stacked or Tree Borrows.

    Many-seed runs need a single-threaded compiler front end, so -Zthreads cannot be overridden.
    """
    extra = list(extra)
    if seeds < 1:
        raise ValueError("at least one seed is required")
    if any(flag.startswith("-Zthreads") for flag in extra):
        raise ValueError("Miri requires -Zthreads=1")
    borrows = ["-Zmiri-tree-borrows"] if tree_borrows else []
    return " ".join(["-Zthreads=1", "-Zmiri-strict-provenance", "-Zmiri-preemption-rate=0.05",
                     f"-Zmiri-many-seeds=0..{seeds}", *borrows, *extra])


@dataclass(frozen=True)
class CommandResult:
    """A finished child process. `returncode` is negative after a signal."""

    command: str
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float
    log_path: str
    timed_out: bool


# --- one run ----------------------------------------------------------------------------------

@dataclass(frozen=True)
class RunContext:
    """What a suite runner needs to execute its cases and report them."""

    mode: str
    out_dir: Path
    strict_tools: bool
    host: Mapping
    git_sha: str
    matrix: Mapping[str, tuple[Case, ...]] = field(default_factory=load_matrix)

    def case(self, case_id: str) -> Case:
        for group in self.matrix.values():
            for case in group:
                if case.case_id == case_id:
                    return case
        raise ContractError(f"{case_id} is not in the matrix")

    def budget(self, case_id: str) -> Mapping:
        return self.case(case_id).budget[self.mode]

    def run(self, command: Iterable[str | Path], log_name: str, timeout_s: float,
            env: Mapping[str, str] | None = None, preload: Path | None = None,
            cwd: Path = ROOT) -> CommandResult:
        """Run a command in its own process group and keep its output under `logs/`.

        With `preload`, start the measured program directly: a launcher would hand its seccomp
        filter on to a program that has no handler for it.
        """
        arguments = [str(argument) for argument in command]
        shown = shlex.join(arguments).replace(f"{ROOT}/", "")
        log = self.out_dir / "logs" / f"{log_name}.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        timed_out = False
        process = subprocess.Popen(arguments, env=child_env(env, preload), cwd=cwd,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, errors="replace",
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            # Also reaps descendants that outlived the command and would disturb the next case.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        if timed_out:
            stdout, stderr = process.communicate()
        elapsed_ms = (time.monotonic() - started) * 1e3
        ending = f"timed out after {timeout_s} s" if timed_out else f"exit {process.returncode}"
        log.write_text(f"$ {shown}\n--- stdout\n{stdout}\n--- stderr\n{stderr}\n--- {ending}\n")
        return CommandResult(shown, process.returncode, stdout, stderr, elapsed_ms,
                             str(log.relative_to(self.out_dir)), timed_out)

    def row(self, case_id: str, status: str, metrics: Mapping, result: CommandResult | None = None,
            engine: str = ENGINE, elapsed_ms: float | None = None) -> dict:
        """Build one contract row. Every status but PASS and NEG_CAUGHT needs metrics.reason."""
        case = self.case(case_id)
        if elapsed_ms is None:
            elapsed_ms = result.elapsed_ms if result else 0
        row = {
            "schema_version": SCHEMA["properties"]["schema_version"]["const"],
            "engine": engine,
            "mode": self.mode,
            "suite": case.suite,
            "case_id": case_id,
            "status": status,
            "negative_control": case.negative_control,
            "elapsed_ms": elapsed_ms,
            "metrics": dict(metrics),
            "command": result.command if result else "",
            "log_path": result.log_path if result else "",
            "host": dict(self.host),
            "git_sha": self.git_sha,
        }
        validate_row(row)
        return row

    def rows_from_outcomes(self, path: Path, result: CommandResult) -> list[dict]:
        """Complete the outcomes that a native probe wrote while it ran as `result`.

        A probe must exit with 0. After any other ending every outcome counts as FAIL: a crash or
        a leak found at exit can invalidate what the probe reported earlier.
        """
        fields = {"engine", "case_id", "status", "elapsed_ms", "metrics"}
        failure = None
        if result.timed_out:
            failure = "timed out"
        elif result.returncode != 0:
            failure = f"exited with {result.returncode}"
        rows = []
        for number, line in enumerate(path.read_text().splitlines(), 1):
            outcome = json.loads(line)
            if not isinstance(outcome, dict) or set(outcome) != fields:
                raise ContractError(f"{path.name}:{number} is not a probe outcome")
            if failure and outcome["status"] != "FAIL":
                reason = f"the probe {failure} after it reported {outcome['status']}"
                outcome.update(status="FAIL", metrics={**outcome["metrics"], "reason": reason})
            rows.append(self.row(result=result, **outcome))
        return rows

    def unavailable(self, suite: str, reason: str) -> list[dict]:
        """Report every case of a suite that cannot run on this host."""
        return [self.row(case.case_id, "UNAVAILABLE", {"reason": reason}, engine=engine)
                for case in self.matrix[suite] for engine in case.engines]


SuiteRunner = Callable[[RunContext], list[dict]]


def replace_file(path: Path, text: str) -> None:
    """Write a file so that readers see the old or the new content, never a part of it."""
    partial = path.with_name(f".{path.name}.partial")
    with partial.open("w") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(partial, path)


def _git(*arguments: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *arguments], check=True, env=child_env(),
                          text=True, stdout=subprocess.PIPE).stdout.strip()


def _collect(runners: Mapping[str, SuiteRunner],
             context: RunContext) -> tuple[list[dict], list[str]]:
    rows, problems = [], []
    for suite, runner in runners.items():
        try:
            produced = runner(context)
            for row in produced:
                validate_row(row)
        # One broken suite must not hide the results of the others.
        except Exception as error:  # noqa: BLE001
            traceback.print_exc()
            problems.append(f"suite {suite} raised {type(error).__name__}: {error}")
        else:
            rows += produced
    return rows, problems


def execute(runners: Mapping[str, SuiteRunner], mode: str, out_dir: Path, strict_tools: bool,
            prepare: bool = False) -> int:
    """Run the suites, publish results.jsonl and summary.json, and return the exit code."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    with host_lock():
        # A run that dies early must not leave an earlier verdict behind.
        for name in RESULT_FILES:
            (out_dir / name).unlink(missing_ok=True)
        verify_specs()
        if prepare:
            replace_file(out_dir / "host.json",
                         json.dumps(prepare_host.inspect_host(), indent=2) + "\n")
        context = RunContext(mode, out_dir, strict_tools, prepare_host.host_identity(),
                             _git("rev-parse", "HEAD"))
        rows, problems = _collect(runners, context)
        cases = [case for suite in runners for case in context.matrix[suite]]
        problems += reconcile(rows, cases, mode, strict_tools)
        summary = {
            "verdict": "FAIL" if problems else "PASS",
            "mode": mode,
            "suites": list(runners),
            "strict_tools": strict_tools,
            "statuses": dict(sorted(Counter(row["status"] for row in rows).items())),
            "problems": problems,
            "host": context.host,
            "git_sha": context.git_sha,
            "uncommitted_changes": bool(_git("status", "--porcelain")),
        }
        replace_file(out_dir / "results.jsonl",
                     "".join(json.dumps(row, allow_nan=False) + "\n" for row in rows))
        replace_file(out_dir / "summary.json", json.dumps(summary, indent=2) + "\n")
    print(f"{summary['verdict']}: {len(rows)} rows, {summary['statuses']}")
    for problem in problems:
        print(f"  {problem}")
    return 1 if problems else 0


def add_run_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mode", choices=MODES, default="quick")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--strict-tools", action="store_true",
                        help="fail when a tool is missing instead of accepting UNAVAILABLE")


def suite_main(suite: str, runner: SuiteRunner) -> int:
    """Command line of a single `run_<suite>.py`."""
    parser = argparse.ArgumentParser(description=f"Run the {suite} suite.")
    add_run_options(parser)
    options = parser.parse_args()
    return execute({suite: runner}, options.mode, options.out_dir, options.strict_tools)
