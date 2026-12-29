//! Contends a polled ring and isolated futex words across cores while `perf c2c` records.
use std::{error::Error, path::PathBuf, time::Duration};

use clap::Parser;
use mimalloc::MiMalloc;
use qual_soak::contention::{Placement, contend};
use serde_json::json;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[derive(Parser)]
struct Options {
    #[arg(long)]
    duration_s: f64,
    #[arg(long)]
    ring_cpu: usize,
    #[arg(long)]
    sq_cpu: usize,
    #[arg(long)]
    futex_cpu: usize,
    #[arg(long)]
    peer_cpu: usize,
    /// File for the work done and the addresses of the shared words.
    #[arg(long)]
    out: PathBuf,
}

fn main() -> Result<(), Box<dyn Error>> {
    let options = Options::parse();
    let placement = Placement {
        ring_owner: options.ring_cpu,
        ring_sq_thread: options.sq_cpu,
        futex_owner: options.futex_cpu,
        futex_peer: options.peer_cpu,
    };
    let done = contend(placement, Duration::try_from_secs_f64(options.duration_s)?)?;
    let report = json!({
        "ring_operations": done.ring_operations,
        "futex_handoffs": done.futex_handoffs,
        "request_address": done.request_address,
        "answer_address": done.answer_address,
    });
    std::fs::write(&options.out, format!("{report}\n"))?;
    Ok(())
}
