//! Three-point differential simulation on gem5 O3 models.

use std::{
    fs::File,
    path::{Path, PathBuf},
    process::{Child, Command},
};

use uarch_audit::gem5_stats::{
    Gem5Counters, Gem5Point, compute_gem5_metrics, diff_gem5_counters, parse_gem5_stats,
};

use super::{MAX_MISPREDICTS_PER_OP, check_native, check_signature, find_program};
use crate::{Result, build::AuditBuild, failure, probes::Probe};

/// Equal steps make both intervals cover the same loop phase, and differences
/// between runs cancel loop entry and exit.
const COUNTS: [u64; 3] = [512, 2560, 4608];
const MAX_SLOPE_DRIFT: f64 = 0.05;
/// Stalls by which loop entry and exit may differ between runs.
const MAX_EDGE_EVENTS: f64 = 64.0;
/// The exit misprediction squashes at most one full reorder buffer, which holds
/// 512 instructions in the largest model.
const MAX_EDGE_SQUASH: f64 = 512.0;

/// Simulates every probe on every model.
///
/// # Errors
///
/// Fails when gem5 is unavailable, a guest computes a wrong checksum, cost does
/// not grow linearly, or a memory-order or misprediction budget is exceeded.
pub fn run(probes: &[&Probe], models: &[String]) -> Result<()> {
    let simulator = locate_simulator()?;
    let models = models
        .iter()
        .map(|model| slot_width(model).map(|width| (model.as_str(), width)))
        .collect::<Result<Vec<_>>>()?;
    let build = AuditBuild::locate()?;
    let guest = build.guest()?;
    for (model, width) in models {
        for probe in probes {
            let directory = build
                .reports("gem5")?
                .join(format!("{model}-{}", probe.name));
            let simulation = Simulation {
                simulator: &simulator,
                root: build.root(),
                guest: &guest,
                model,
            };
            simulation.check(probe, width, &directory)?;
        }
    }
    Ok(())
}

fn locate_simulator() -> Result<PathBuf> {
    let configured = std::env::var_os("UARCH_GEM5_BIN").map(PathBuf::from);
    match configured {
        Some(path) if path.is_file() => Ok(path),
        Some(path) => Err(failure(
            "gem5",
            format!("UARCH_GEM5_BIN is not a file: {}", path.display()),
        )),
        None => find_program("gem5.opt")
            .ok_or_else(|| failure("gem5", "gem5.opt not found in PATH; set UARCH_GEM5_BIN")),
    }
}

/// Returns the rename slots per cycle of a model in `o3_sim.py`.
fn slot_width(model: &str) -> Result<u64> {
    match model {
        "zen4-o3" | "sapphirerapids-o3" => Ok(6),
        "zen5-o3" => Ok(8),
        _ => Err(failure("gem5", format!("unknown O3 model {model}"))),
    }
}

struct Simulation<'a> {
    simulator: &'a Path,
    root: &'a Path,
    guest: &'a Path,
    model: &'a str,
}

impl Simulation<'_> {
    fn check(&self, probe: &Probe, width: u64, directory: &Path) -> Result<()> {
        for count in COUNTS {
            check_native(self.guest, probe, count)?;
        }
        let runs =
            COUNTS.map(|count| self.start(probe, count, &directory.join(format!("{count:010}"))));
        // Every child is reaped before the first error is returned.
        let [low, middle, high] = runs.map(|run| run.and_then(|run| run.finish(probe)));
        let points = [low?, middle?, high?];
        verify_budgets(&points, probe, width)
            .map(|summary| println!("gem5 {} {}: {summary}", self.model, probe.name))
    }

    fn start(&self, probe: &Probe, count: u64, directory: &Path) -> Result<Run> {
        // Stale statistics must not stand in for a simulation that wrote none.
        if directory.exists() {
            std::fs::remove_dir_all(directory)?;
        }
        std::fs::create_dir_all(directory)?;
        let log = directory.join("guest.log");
        let output = File::create(&log)?;
        let child = Command::new(self.simulator)
            .arg(format!("--outdir={}", directory.display()))
            .arg(self.root.join("xtask/scripts/gem5/o3_sim.py"))
            .args(["--profile", self.model, "--probe", probe.name])
            .args(["--iterations", &format!("{count:010}"), "--binary"])
            .arg(self.guest)
            .stdout(output.try_clone()?)
            .stderr(output)
            .spawn()?;
        Ok(Run {
            child,
            count,
            log,
            stats: directory.join("stats.txt"),
        })
    }
}

struct Run {
    child: Child,
    count: u64,
    log: PathBuf,
    stats: PathBuf,
}

impl Run {
    fn finish(mut self, probe: &Probe) -> Result<Gem5Point> {
        let status = self.child.wait()?;
        let log = String::from_utf8_lossy(&std::fs::read(&self.log)?).into_owned();
        if !status.success() {
            return Err(failure("gem5", format!("{}: {status}\n{log}", probe.name)));
        }
        check_signature(&log, probe, self.count)?;
        let stats = std::fs::read_to_string(&self.stats)?;
        let counters = loop_block(&stats)
            .and_then(|block| parse_gem5_stats(block).map_err(|error| failure("gem5", error)))
            .map_err(|error| failure("gem5", format!("{}: {error}", probe.name)))?;
        Ok(Gem5Point {
            operations: self.count,
            counters,
        })
    }
}

/// Returns the block dumped after the probe loop.
///
/// # Errors
///
/// Rejects statistics without exactly the loop block and the exit block.
pub fn loop_block(stats: &str) -> Result<&str> {
    const END: &str = "---------- End Simulation Statistics   ----------";
    let blocks: Vec<&str> = stats.split_inclusive(END).collect();
    match blocks[..] {
        [measured, exit, rest] if exit.ends_with(END) && rest.trim().is_empty() => Ok(measured),
        _ => Err(failure(
            "gem5",
            "expected one loop block and one exit block",
        )),
    }
}

/// Applies the simulation budgets and summarizes the second interval.
///
/// # Errors
///
/// Rejects nonlinear cost, memory-order violations, missing counters and a
/// misprediction rate above the budget.
pub fn verify_budgets(points: &[Gem5Point; 3], probe: &Probe, slot_width: u64) -> Result<String> {
    let reject = |error: String| failure("gem5", format!("{}: {error}", probe.name));
    let [low, middle, high] = points;
    if points.iter().any(|point| !point.counters.has_mem_order) {
        return Err(reject("no memory-order counter".to_owned()));
    }
    // With the memory-order counter present, this flag tracks the other one.
    if points.iter().any(|point| !point.counters.has_structure) {
        return Err(reject("no misprediction counter".to_owned()));
    }
    let first = interval(low, middle).map_err(reject)?;
    let second = interval(middle, high).map_err(reject)?;
    for (name, before, after) in [
        ("cycles", first.num_cycles, second.num_cycles),
        (
            "instructions",
            first.committed_insts,
            second.committed_insts,
        ),
    ] {
        let drift = (after - before).abs() / before;
        if drift > MAX_SLOPE_DRIFT {
            return Err(reject(format!(
                "{name} per interval drift by {:.1}%",
                drift * 100.0
            )));
        }
    }
    let violations = first.mem_order_violations + second.mem_order_violations;
    if violations > 0.0 {
        return Err(reject(format!(
            "{violations} memory-order violations grow with the loop"
        )));
    }
    let metrics = compute_gem5_metrics(&second, high.operations - middle.operations, slot_width)
        .map_err(reject)?;
    if metrics.branch_mispredicts_per_op > MAX_MISPREDICTS_PER_OP {
        return Err(failure(
            "gem5",
            format!(
                "{}: {:.4} mispredicts/op, budget {MAX_MISPREDICTS_PER_OP}",
                probe.name, metrics.branch_mispredicts_per_op
            ),
        ));
    }
    Ok(format!(
        "{:.2} cycles/op, {:.2} insts/op, {:.4} mispredicts/op, retiring {:.1}% bad {:.1}% \
         frontend {:.1}% backend {:.1}%",
        metrics.cycles_per_op,
        metrics.insts_per_op,
        metrics.branch_mispredicts_per_op,
        metrics.retiring_pct,
        metrics.bad_speculation_pct,
        metrics.frontend_bound_pct,
        metrics.backend_bound_pct,
    ))
}

/// Subtracts the counters of two runs that differ only in loop length.
///
/// A small drop in a speculation or stall counter is edge jitter and counts as
/// zero growth. Every increase is kept, and a larger drop is an error.
fn interval(low: &Gem5Point, high: &Gem5Point) -> std::result::Result<Gem5Counters, String> {
    let mut base = low.counters.clone();
    let after = &high.counters;
    absorb(
        &mut base.commit_squashed_insts,
        after.commit_squashed_insts,
        MAX_EDGE_SQUASH,
    );
    for (before, after) in [
        (&mut base.rename_squash_cycles, after.rename_squash_cycles),
        (&mut base.rename_idle_cycles, after.rename_idle_cycles),
        (&mut base.branch_mispredicts, after.branch_mispredicts),
        (&mut base.rob_full_events, after.rob_full_events),
        (&mut base.iq_full_events, after.iq_full_events),
        (&mut base.lq_full_events, after.lq_full_events),
        (&mut base.sq_full_events, after.sq_full_events),
        (&mut base.icache_stall_cycles, after.icache_stall_cycles),
        (&mut base.dcache_misses, after.dcache_misses),
        (&mut base.dcache_mshr_misses, after.dcache_mshr_misses),
    ] {
        absorb(before, after, MAX_EDGE_EVENTS);
    }
    // The simulator omits a counter that stayed zero, which reads as zero here.
    base.has_mshr = after.has_mshr;
    diff_gem5_counters(after, &base)
}

fn absorb(before: &mut f64, after: f64, limit: f64) {
    if *before > after && *before - after <= limit {
        *before = after;
    }
}
