//! Single-process fault-injection target executed under `libqual_interposer.so`.
//!
//! Never spawns or execs child processes: the seccomp trap filter survives `execve`
//! without its `SIGSYS` handler.

use std::process::ExitCode;

use clap::Parser;
use qual_harness::resources::{GrowthAllowance, ResourceSnapshot};
use qual_stress::fault::run_fault_workload;
use serde_json::json;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(name = "fault_inject_probe")]
struct Args {
    #[arg(long, default_value_t = 4)]
    cycles: usize,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let before = match ResourceSnapshot::capture() {
        Ok(snap) => snap,
        Err(err) => {
            eprintln!("fault_inject_probe: failed before snapshot: {err}");
            return ExitCode::from(2);
        }
    };

    let stats = match run_fault_workload(args.cycles) {
        Ok(stats) => stats,
        Err(err) => {
            eprintln!("fault_inject_probe: workload error: {err}");
            return ExitCode::from(2);
        }
    };

    let after = match ResourceSnapshot::capture() {
        Ok(snap) => snap,
        Err(err) => {
            eprintln!("fault_inject_probe: failed after snapshot: {err}");
            return ExitCode::from(2);
        }
    };

    // Descriptors, ring mappings, locked and pinned KiB always require zero growth.
    let allowance = GrowthAllowance {
        mappings: 64,
        mapped_kib: 16_384,
        resident_kib: 16_384,
    };
    let leaks = after.leaks_since(&before, &allowance);
    let summary = json!({
        "cycles_completed": stats.cycles_completed,
        "errors_observed": stats.errors_observed,
        "nops_completed": stats.nops_completed,
        "leaks": leaks,
    });
    println!("{summary}");
    if leaks.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
