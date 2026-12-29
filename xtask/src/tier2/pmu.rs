//! Pinned-core measurements from AMDuProfPcm.

use std::{io::Write, path::Path, process::Command, time::Duration};

use uarch_audit::{hardware::TmaReport, process};

use super::{MAX_MISPREDICTS_PER_OP, check_native, find_program, guest_args};
use crate::{Result, build::AuditBuild, failure, probes::Probe};

/// Shorter runs leave the profiled second mostly idle, and the idle slots distort
/// the top-down shares.
const MIN_ITERATIONS: u64 = 200_000_000;
/// Largest count that the fixed-width guest argument can carry.
const MAX_ITERATIONS: u64 = 9_999_999_999;
const CHECKSUM_ITERATIONS: u64 = 4608;
/// Dispatch slots lost to the sibling thread before a run is discarded.
const MAX_CONTENTION: f64 = 10.0;
const MAX_BAD_SPECULATION: f64 = 5.0;
const ATTEMPTS: usize = 3;
const IDLE_SAMPLE: Duration = Duration::from_millis(250);

/// Measures every probe on one pinned core.
///
/// # Errors
///
/// Fails when the host has no supported profiler or denies counter access, the
/// core stays contended, or a budget is exceeded.
pub fn run(probes: &[&Probe], iterations: u64, core: Option<u32>) -> Result<()> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(failure(
            "pmu",
            format!("iterations must be in {MIN_ITERATIONS}..={MAX_ITERATIONS}"),
        ));
    }
    if !std::fs::read_to_string("/proc/cpuinfo")?.contains("AuthenticAMD") {
        return Err(failure(
            "pmu",
            "top-down analysis supports AMD hosts only; nothing was measured",
        ));
    }
    let profiler = find_program("AMDuProfPcm")
        .ok_or_else(|| failure("pmu", "AMDuProfPcm not found in PATH; nothing was measured"))?;
    let build = AuditBuild::locate()?;
    let guest = build.guest()?;
    let reports = build.reports("pmu")?;
    for probe in probes {
        check_native(&guest, probe, CHECKSUM_ITERATIONS)?;
        let csv = reports.join(format!("{}.csv", probe.name));
        let (core, counters) = measure(
            probe.name,
            || core.map_or_else(quietest_core, Ok),
            |core| profile(&profiler, &guest, probe, iterations, core, &csv),
            &mut std::io::stdout(),
        )?;
        let slots = counters.slots;
        println!(
            "pmu core {core} {}: {:.2} cycles/op, {:.2} insts/op, {:.5} branch misses/op, \
             retiring {:.1}% bad {:.1}% frontend {:.1}% backend {:.1}%",
            probe.name,
            counters.cycles_per_op,
            counters.insts_per_op,
            counters.branch_misses_per_op,
            slots.retiring,
            slots.bad_speculation,
            slots.frontend_bound,
            slots.backend_bound,
        );
    }
    Ok(())
}

/// Runs one measurement, again on a newly picked core after a failed attempt.
///
/// Other work on the core only adds misses and stalls, so one clean run proves
/// the budget while a real regression fails every attempt. Each attempt that is
/// followed by another one is written to `log` with its core and reason.
///
/// # Errors
///
/// Returns the reason of the last attempt, or a failure to pick a core.
pub fn measure<T>(
    name: &str,
    mut pick_core: impl FnMut() -> Result<u32>,
    mut run: impl FnMut(u32) -> Result<T>,
    log: &mut impl Write,
) -> Result<(u32, T)> {
    let mut attempt = 1;
    loop {
        let core = pick_core()?;
        match run(core) {
            Ok(report) => return Ok((core, report)),
            Err(error) => {
                if attempt == ATTEMPTS {
                    return Err(failure(
                        "pmu",
                        format!("core {core} {name}: attempt {attempt}/{ATTEMPTS} failed: {error}"),
                    ));
                }
                writeln!(
                    log,
                    "pmu core {core} {name}: attempt {attempt}/{ATTEMPTS} failed: {error}"
                )?;
            }
        }
        attempt += 1;
    }
}

fn profile(
    profiler: &Path,
    guest: &Path,
    probe: &Probe,
    iterations: u64,
    core: u32,
    csv: &Path,
) -> Result<CoreReport> {
    // A profiler that writes nothing must not be judged by an old report.
    if csv.exists() {
        std::fs::remove_file(csv)?;
    }
    // Other uarch gates on this host take the same lock before using the PMU.
    process::output(
        Command::new("flock")
            .args(["-w", "180", "/tmp/amduprof.lock"])
            .arg(profiler)
            .args([
                "-m",
                "ipc,pipeline_util",
                "-C",
                "-c",
                &format!("core={core}"),
                "-o",
            ])
            .arg(csv)
            .args(["--", "taskset", "-c", &core.to_string()])
            .arg(guest)
            .args(guest_args(probe, iterations)),
    )?;
    let report = std::fs::read_to_string(csv)
        .map_err(|error| failure("pmu", format!("{}: {error}", csv.display())))?;
    let report = parse_report(&report, iterations)?;
    report.check_budgets()?;
    Ok(report)
}

/// Work and slot usage of one pinned run, including its loop overhead.
#[derive(Debug, Clone, Copy)]
pub struct CoreReport {
    /// Unhalted core cycles per operation.
    pub cycles_per_op: f64,
    /// Retired instructions per operation.
    pub insts_per_op: f64,
    /// Retired mispredicted branches per operation.
    pub branch_misses_per_op: f64,
    /// Share of the dispatch slots available to the measured thread.
    pub slots: TmaReport,
}

impl CoreReport {
    /// Checks the misprediction and bad-speculation budgets.
    ///
    /// # Errors
    ///
    /// Reports the exceeded budget with its measured value.
    pub fn check_budgets(&self) -> Result<()> {
        if self.branch_misses_per_op > MAX_MISPREDICTS_PER_OP {
            return Err(failure(
                "pmu",
                format!(
                    "{:.4} branch misses/op, budget {MAX_MISPREDICTS_PER_OP}",
                    self.branch_misses_per_op
                ),
            ));
        }
        self.slots
            .verify([MAX_BAD_SPECULATION, 100.0, 100.0])
            .map_err(|error| failure("pmu", format!("{error}: {:?}", self.slots)))
    }
}

/// Reads an AMDuProfPcm cumulative report of `operations` probe calls.
///
/// Slots taken by the sibling thread are removed, so the four categories
/// describe only the slots the measured thread could use.
///
/// # Errors
///
/// Rejects missing counters, inconsistent categories, a run without work and a
/// core whose sibling took more than a tenth of the slots.
pub fn parse_report(csv: &str, operations: u64) -> Result<CoreReport> {
    let value = |name: &str| {
        csv.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(','))
            .and_then(|text| text.trim().parse::<f64>().ok())
            .filter(|value| value.is_finite() && *value >= 0.0)
            .ok_or_else(|| failure("pmu", format!("AMDuProfPcm reported no {name}")))
    };
    let instructions = value("Retired Instructions")?;
    let cycles = value("Cycles Not in Halt")?;
    // Every probe call retires several instructions, so fewer means lost counts.
    let calls = operations as f64;
    if operations == 0 || instructions < calls || cycles <= 0.0 {
        return Err(failure(
            "pmu",
            format!("{instructions} instructions for {operations} operations"),
        ));
    }
    let contention = value("SMT_Disp_contention")?;
    if contention > MAX_CONTENTION {
        return Err(failure(
            "pmu",
            format!("sibling thread took {contention}% of slots; use an idle core"),
        ));
    }
    let scale = 100.0 / (100.0 - contention);
    let slots = TmaReport {
        retiring: value("Retiring")? * scale,
        bad_speculation: value("Bad_Speculation")? * scale,
        frontend_bound: value("Frontend_Bound")? * scale,
        backend_bound: value("Backend_Bound")? * scale,
    };
    // Unlimited budgets leave only the consistency checks.
    slots.verify([100.0; 3])?;
    let misses = value("Retired Branches Mispredicted (pti)")? * instructions / 1000.0;
    Ok(CoreReport {
        cycles_per_op: cycles / calls,
        insts_per_op: instructions / calls,
        branch_misses_per_op: misses / calls,
        slots,
    })
}

/// Picks the core whose hardware threads were least busy during a short sample.
fn quietest_core() -> Result<u32> {
    let before = busy_ticks()?;
    std::thread::sleep(IDLE_SAMPLE);
    let after = busy_ticks()?;
    let busy = |core: u32| {
        let ticks = |sample: &[(u32, u64)]| {
            sample
                .iter()
                .find(|(id, _)| *id == core)
                .map(|(_, ticks)| *ticks)
        };
        Some(ticks(&after)?.saturating_sub(ticks(&before)?))
    };
    let mut best: Option<(u64, u32)> = None;
    for (core, _) in &after {
        let path = format!("/sys/devices/system/cpu/cpu{core}/topology/thread_siblings_list");
        let siblings = std::fs::read_to_string(&path)
            .map_err(|error| failure("pmu", format!("{path}: {error}")))?;
        let load = parse_cpu_list(&siblings)
            .into_iter()
            .filter_map(busy)
            .sum::<u64>();
        if best.is_none_or(|(lowest, _)| load < lowest) {
            best = Some((load, *core));
        }
    }
    best.map(|(_, core)| core)
        .ok_or_else(|| failure("pmu", "/proc/stat lists no cores"))
}

fn busy_ticks() -> Result<Vec<(u32, u64)>> {
    let text = std::fs::read_to_string("/proc/stat")?;
    Ok(text
        .lines()
        .filter_map(|line| {
            // The first row is the sum over all cores and has a space after "cpu".
            let row = line
                .strip_prefix("cpu")
                .filter(|row| !row.starts_with(' '))?;
            let mut fields = row.split_whitespace();
            let core = fields.next()?.parse().ok()?;
            let ticks: Vec<u64> = fields.filter_map(|field| field.parse().ok()).collect();
            // Columns 3 and 4 are idle and iowait; guest time is already in user time.
            let busy = ticks
                .iter()
                .take(8)
                .enumerate()
                .filter(|(column, _)| !matches!(column, 3 | 4));
            Some((core, busy.map(|(_, ticks)| ticks).sum()))
        })
        .collect())
}

fn parse_cpu_list(text: &str) -> Vec<u32> {
    text.trim()
        .split(',')
        .filter_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            Some(first.parse::<u32>().ok()?..=last.parse::<u32>().ok()?)
        })
        .flatten()
        .collect()
}
