"""Probe the host for the tools, kernel interfaces and limits the suites need.

Every tool is executed, because an installed wrapper may have no binary for the running kernel.
Nothing on the host is changed.
"""
import argparse
import glob
import json
import os
import re
import resource
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

SYSFS = Path("/sys/devices/system")
CAP_SYS_NICE = 23
PROBE_TIMEOUT_S = 30


def _execute(command: list[str], **options) -> subprocess.CompletedProcess | None:
    """Run a probe without any preloaded library; None means that it could not finish."""
    env = {key: value for key, value in os.environ.items() if key != "LD_PRELOAD"}
    try:
        return subprocess.run(command, check=False, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace",
                              timeout=PROBE_TIMEOUT_S, **options)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _missing(detail: str) -> dict:
    return {"available": False, "detail": detail}


def _tool(command: list[str], pattern: str = r"\d+(?:\.\d+)+") -> dict:
    path = shutil.which(command[0])
    if path is None:
        return _missing("not found on PATH")
    result = _execute([path, *command[1:]])
    version = re.search(pattern, result.stdout) if result is not None else None
    if result is None or result.returncode != 0 or version is None:
        return _missing("the version query failed")
    return {"available": True, "path": path, "version": version.group()}


def perf_candidates() -> list[str]:
    """perf on PATH first, then the packaged binaries, newest kernel first."""
    def kernel_version(path: str) -> list[int]:
        return [int(part) for part in re.findall(r"\d+", Path(path).parent.name)]

    on_path = shutil.which("perf")
    packaged = sorted(glob.glob("/usr/lib/linux-tools-*/perf"), key=kernel_version, reverse=True)
    return [*([on_path] if on_path else []), *packaged]


def _perf_defect(path: str) -> str | None:
    version = _execute([path, "--version"])
    if version is None or version.returncode != 0:
        return "no binary for this kernel"
    usage = _execute([path, "c2c", "record", "--help"])
    # perf exits with 129 after printing its usage, so only the text tells.
    if usage is None or not re.search(r"usage: perf c2c record", usage.stdout, re.IGNORECASE):
        return "no c2c support"
    with tempfile.TemporaryDirectory(prefix="qual-perf-") as directory:
        data = Path(directory) / "c2c.data"
        trial = _execute([path, "c2c", "record", "-o", str(data), "--", "true"])
        if trial is None or trial.returncode != 0 or not data.is_file():
            return "c2c record failed; check perf_event_paranoid and the CPU's memory sampling"
    return None


def probe_perf(candidates: list[str] | None = None,
               defect: Callable[[str], str | None] = _perf_defect) -> dict:
    """Find a perf binary whose `c2c record` really works on this host."""
    refused = []
    for path in perf_candidates() if candidates is None else candidates:
        reason = defect(path)
        if reason is None:
            return {"available": True, "path": path, "rejected": refused}
        refused.append(f"{path}: {reason}")
    return {**_missing("no usable perf c2c"), "rejected": refused}


def kernel_uapi() -> dict:
    """Headers of the running kernel; the copy under /usr/include may be older."""
    path = Path("/lib/modules") / os.uname().release / "build/include/uapi"
    needed = ["linux/io_uring.h", "linux/io_uring/zcrx.h", "linux/io_uring/query.h",
              "linux/futex.h"]
    absent = [name for name in needed if not (path / name).is_file()]
    if absent:
        return _missing(f"missing {', '.join(absent)} under {path}")
    return {"available": True, "path": str(path)}


def parse_cpu_list(text: str) -> list[int]:
    """Expand a sysfs list such as `0-3,8`."""
    cpus: set[int] = set()
    for part in filter(None, text.strip().split(",")):
        first, _, last = part.partition("-")
        cpus.update(range(int(first), int(last or first) + 1))
    return sorted(cpus)


def topology(sysfs: Path = SYSFS) -> dict:
    """CPUs grouped by shared L3 cache and by NUMA node."""
    domains = {path.read_text().strip() for path in
               sysfs.glob("cpu/cpu[0-9]*/cache/index3/shared_cpu_list")}
    nodes = [parse_cpu_list(path.read_text()) for path in sysfs.glob("node/node[0-9]*/cpulist")]
    return {
        "l3_domains": sorted(parse_cpu_list(domain) for domain in domains),
        # A memory-only node has no CPU to place a thread on.
        "numa_nodes": sorted(node for node in nodes if node) or [sorted(os.sched_getaffinity(0))],
    }


def host_identity() -> dict:
    """The `host` object of a result row. It carries no host name."""
    model = re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(), re.MULTILINE)
    return {
        "kernel": os.uname().release,
        "cpu": model.group(1).strip() if model else os.uname().machine,
        "numa_nodes": len(topology()["numa_nodes"]),
    }


def _limits() -> dict:
    soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    status = Path("/proc/self/status").read_text()
    effective = int(re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.MULTILINE).group(1), 16)
    switch = Path("/proc/sys/kernel/io_uring_disabled")
    return {
        "memlock_bytes": {"soft": None if soft == resource.RLIM_INFINITY else soft,
                          "hard": None if hard == resource.RLIM_INFINITY else hard},
        "cap_sys_nice": bool(effective >> CAP_SYS_NICE & 1),
        "perf_event_paranoid": int(Path("/proc/sys/kernel/perf_event_paranoid").read_text()),
        "io_uring_disabled": int(switch.read_text()) if switch.exists() else 0,
    }


# Without these, a case that this repository must run cannot run at all.
REQUIRED = ("cargo-fuzz", "cargo-miri", "herd7", "kernel_uapi", "liburing")


def inspect_host() -> dict:
    """Probe everything and list the required tools that are missing."""
    tools = {
        "herd7": _tool(["herd7", "-version"]),
        "genmc": _tool(["genmc", "--version"], r"(?<=GenMC v)[\d.]+"),
        "cargo-miri": _tool(["cargo-miri", "miri", "--version"]),
        "cargo-fuzz": _tool(["cargo-fuzz", "--version"]),
        "clang++": _tool(["clang++", "--version"]),
        "liburing": _tool(["pkg-config", "--modversion", "liburing"]),
        "fio": _tool(["fio", "--version"], r"(?<=fio-)[\d.]+"),
        "perf": probe_perf(),
        "kernel_uapi": kernel_uapi(),
    }
    return {
        "host": host_identity(),
        "topology": topology(),
        "tools": tools,
        "limits": _limits(),
        "missing_required": [name for name in REQUIRED if not tools[name]["available"]],
    }


def _print_text(report: dict) -> None:
    host = report["host"]
    print(f"{host['cpu']}, Linux {host['kernel']}, {host['numa_nodes']} NUMA node(s), "
          f"{len(report['topology']['l3_domains'])} L3 domain(s)")
    for name, tool in report["tools"].items():
        state = "ok" if tool["available"] else "MISSING"
        print(f"  {name:12} {state:8}{tool.get('version') or tool.get('path') or tool['detail']}")
    for name, value in report["limits"].items():
        print(f"  {name:20} {value}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit with 1 when a required tool is missing")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    options = parser.parse_args()
    report = inspect_host()
    if options.json:
        print(json.dumps(report, indent=2))
    else:
        _print_text(report)
    return 1 if options.check and report["missing_required"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
