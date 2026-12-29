//! Tiny-ring 4-mode stress matrix binary and `-ENOBUFS` rearm negative control.

use std::{path::PathBuf, process::ExitCode, time::Instant};

use clap::Parser;
use qual_harness::{
    outcome::{Engine, Outcome, OutcomeWriter, Status},
    resources::ResourceSnapshot,
};
use qual_stress::{check_no_leaks, enobufs, matrix};
use serde_json::{Map, Value, json};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(name = "mode_matrix_stress")]
struct Args {
    #[arg(long)]
    out: PathBuf,
    #[arg(long, value_delimiter = ',', default_values_t = vec![4, 8])]
    ring_entries: Vec<u32>,
    #[arg(long, default_value_t = 20_000)]
    operations: usize,
    #[arg(long, default_value_t = false)]
    neg_drop_enobufs_rearm: bool,
    #[arg(long, default_value_t = 1_000)]
    stall_ms: u64,
    #[arg(long)]
    direct_dir: Option<PathBuf>,
}

fn write_outcome(path: &PathBuf, outcome: &Outcome<'_>) -> ExitCode {
    let mut writer = match OutcomeWriter::create(path) {
        Ok(w) => w,
        Err(err) => {
            eprintln!("mode_matrix_stress: failed to create outcome file: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = writer.append(outcome) {
        eprintln!("mode_matrix_stress: failed to write outcome: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = Args::parse();
    let started = Instant::now();
    let before = match ResourceSnapshot::capture() {
        Ok(snap) => snap,
        Err(err) => {
            eprintln!("mode_matrix_stress: snapshot failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    if args.neg_drop_enobufs_rearm {
        let outcome = match enobufs::run_neg_drop_rearm(args.stall_ms)
            .and_then(|res| check_no_leaks(&before, "neg_drop_enobufs_rearm").map(|()| res))
        {
            Ok(res) if res.enobufs_observed && res.stall_detected => {
                let mut metrics = Map::new();
                metrics.insert("enobufs_observed".to_owned(), json!(true));
                metrics.insert("rearm_suppressed".to_owned(), json!(true));
                metrics.insert("stall_detected".to_owned(), json!(true));
                metrics.insert("stall_ms_observed".to_owned(), json!(res.stall_ms_observed));
                Outcome {
                    engine: Engine::LiburingRs,
                    case_id: "neg_drop_enobufs_rearm",
                    status: Status::NegCaught,
                    elapsed: started.elapsed(),
                    metrics,
                }
            }
            Ok(res) => {
                let mut metrics = Map::new();
                metrics.insert(
                    "reason".to_owned(),
                    json!(format!(
                        "rearm drop did not stall as expected (enobufs={}, stall={})",
                        res.enobufs_observed, res.stall_detected
                    )),
                );
                Outcome {
                    engine: Engine::LiburingRs,
                    case_id: "neg_drop_enobufs_rearm",
                    status: Status::Fail,
                    elapsed: started.elapsed(),
                    metrics,
                }
            }
            Err(reason) => {
                let mut metrics = Map::new();
                metrics.insert("reason".to_owned(), Value::String(reason));
                Outcome {
                    engine: Engine::LiburingRs,
                    case_id: "neg_drop_enobufs_rearm",
                    status: Status::Fail,
                    elapsed: started.elapsed(),
                    metrics,
                }
            }
        };
        return write_outcome(&args.out, &outcome);
    }

    let direct_dir = args.direct_dir.clone().unwrap_or_else(|| {
        args.out
            .parent()
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
    });

    let outcome = match matrix::run_mode_matrix(&args.ring_entries, args.operations, &direct_dir)
        .and_then(|metrics| check_no_leaks(&before, "stress_mode_matrix").map(|()| metrics))
    {
        Ok(metrics) => Outcome {
            engine: Engine::LiburingRs,
            case_id: "stress_mode_matrix",
            status: Status::Pass,
            elapsed: started.elapsed(),
            metrics,
        },
        Err(reason) => {
            let mut metrics = Map::new();
            metrics.insert("reason".to_owned(), Value::String(reason));
            Outcome {
                engine: Engine::LiburingRs,
                case_id: "stress_mode_matrix",
                status: Status::Fail,
                elapsed: started.elapsed(),
                metrics,
            }
        }
    };
    write_outcome(&args.out, &outcome)
}
