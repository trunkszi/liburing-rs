//! Rebuilds a `Proactor` under mixed traffic again and again and checks what each one leaves
//! behind.
use std::{
    error::Error,
    path::PathBuf,
    process::ExitCode,
    time::{Duration, Instant},
};

use clap::Parser;
use liburing::ProactorMode;
use mimalloc::MiMalloc;
use qual_harness::{
    cpu::pin_current_thread,
    outcome::{Engine, Outcome, OutcomeWriter, Status},
};
use qual_soak::{
    leaks::{Leak, LeakGate, MemoryUse},
    peer::Peer,
    session::{self, Storage, Tally},
};
use serde_json::{Map, Value, json};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// One cycle per mode fills the allocator's caches before the starting point is taken.
const WARMUP: Duration = Duration::from_millis(300);
const REPORTED_LEAKS: usize = 8;

#[derive(Parser)]
struct Options {
    /// Time under load. Alternatively give a number of cycles.
    #[arg(long, required_unless_present = "cycles", conflicts_with = "cycles")]
    duration_s: Option<f64>,
    #[arg(long)]
    cycles: Option<u32>,
    #[arg(long)]
    teardown_every_s: f64,
    #[arg(long)]
    cpu: usize,
    /// CPU of the submission queue thread in every second cycle.
    #[arg(long)]
    sq_cpu: usize,
    /// CPU of the thread that answers futex requests.
    #[arg(long)]
    peer_cpu: usize,
    #[arg(long)]
    io_dir: PathBuf,
    #[arg(long)]
    out: PathBuf,
    /// Keep one ring descriptor open per cycle.
    #[arg(long, group = "leak")]
    neg_leak_fd: bool,
    /// Keep one ring mapping per cycle.
    #[arg(long, group = "leak")]
    neg_leak_mmap: bool,
    /// Keep one page of ordinary memory mapped per cycle.
    #[arg(long, group = "leak")]
    neg_leak_anon: bool,
}

impl Options {
    const fn leak(&self) -> Option<Leak> {
        if self.neg_leak_fd {
            Some(Leak::RingDescriptor)
        } else if self.neg_leak_mmap {
            Some(Leak::RingMapping)
        } else if self.neg_leak_anon {
            Some(Leak::AnonymousMapping)
        } else {
            None
        }
    }

    fn mode(&self, cycle: u32) -> ProactorMode {
        if cycle.is_multiple_of(2) {
            ProactorMode::event_driven()
        } else {
            ProactorMode::sq_poll(self.sq_cpu as u32)
        }
    }
}

/// What the cycles showed.
#[derive(Default)]
struct Findings {
    cycles: u32,
    tally: Tally,
    /// Cycles after which the gate reported something.
    leaking_cycles: u32,
    last_leaks: Vec<String>,
    defect: Option<String>,
    before: MemoryUse,
    after: MemoryUse,
}

fn soak(options: &Options) -> Result<Findings, Box<dyn Error>> {
    pin_current_thread(options.cpu)?;
    let storage = Storage::create(&options.io_dir)?;
    let peer = Peer::start(options.peer_cpu, 0)?;
    for cycle in 0..2 {
        session::run(options.mode(cycle), WARMUP, &storage, peer.words())?;
    }
    let gate = LeakGate::open()?;
    let mut findings = Findings {
        before: MemoryUse::capture()?,
        ..Findings::default()
    };

    let period = Duration::try_from_secs_f64(options.teardown_every_s)?;
    let duration = options
        .duration_s
        .map(Duration::try_from_secs_f64)
        .transpose()?;
    let started = Instant::now();
    loop {
        let finished = match (options.cycles, duration) {
            (Some(cycles), _) => findings.cycles >= cycles,
            (None, Some(duration)) => started.elapsed() >= duration,
            (None, None) => true,
        };
        if finished {
            break;
        }
        match session::run(
            options.mode(findings.cycles),
            period,
            &storage,
            peer.words(),
        ) {
            Ok(tally) => findings.tally.add(&tally),
            Err(error) => {
                findings.defect = Some(format!("cycle {}: {error}", findings.cycles));
                break;
            }
        }
        findings.cycles += 1;
        if let Some(leak) = options.leak() {
            leak.commit()?;
        }
        let leaks = gate.leaks()?;
        if !leaks.is_empty() {
            findings.leaking_cycles += 1;
            findings.last_leaks = leaks;
            if options.leak().is_none() {
                break;
            }
        }
    }
    findings.after = MemoryUse::capture()?;
    Ok(findings)
}

/// Positive runs need complete traffic and no leak. A negative control needs the committed leak
/// to be reported after every single cycle.
fn judge(findings: &Findings, leak: Option<Leak>) -> Result<Status, String> {
    if let Some(defect) = &findings.defect {
        return Err(defect.clone());
    }
    if findings.cycles == 0 {
        return Err("no cycle ran".into());
    }
    let idle = findings.tally.idle_kinds();
    match leak {
        None if !findings.last_leaks.is_empty() => Err(format!(
            "leaked after cycle {}: {}",
            findings.cycles,
            findings.last_leaks.join("; ")
        )),
        None if !idle.is_empty() => Err(format!("no traffic of kind: {}", idle.join(", "))),
        None => Ok(Status::Pass),
        Some(leak)
            if findings.leaking_cycles == findings.cycles
                && findings
                    .last_leaks
                    .iter()
                    .any(|report| leak.explains(report)) =>
        {
            Ok(Status::NegCaught)
        }
        Some(_) => Err(format!(
            "the leak was reported after {} of {} cycles: {:?}",
            findings.leaking_cycles, findings.cycles, findings.last_leaks
        )),
    }
}

fn metrics(findings: &Findings) -> serde_json::Result<Map<String, Value>> {
    let mut metrics = match serde_json::to_value(findings.tally)? {
        Value::Object(tally) => tally,
        _ => Map::new(),
    };
    metrics.extend([
        ("cycles".into(), json!(findings.cycles)),
        (
            "lost_frames".into(),
            json!(findings.tally.frames_sent - findings.tally.frames_verified),
        ),
        ("leaking_cycles".into(), json!(findings.leaking_cycles)),
        ("leak_count".into(), json!(findings.last_leaks.len())),
        (
            "leaks".into(),
            json!(
                findings
                    .last_leaks
                    .iter()
                    .take(REPORTED_LEAKS)
                    .collect::<Vec<_>>()
            ),
        ),
        ("memory_before".into(), json!(findings.before)),
        ("memory_after".into(), json!(findings.after)),
    ]);
    Ok(metrics)
}

fn main() -> Result<ExitCode, Box<dyn Error>> {
    let options = Options::parse();
    let started = Instant::now();
    let findings = soak(&options)?;
    let mut metrics = metrics(&findings)?;
    let leak = options.leak();
    let status = judge(&findings, leak).unwrap_or_else(|reason| {
        metrics.insert("reason".into(), json!(reason));
        Status::Fail
    });
    OutcomeWriter::create(&options.out)?.append(&Outcome {
        engine: Engine::LiburingRs,
        case_id: if leak.is_some() {
            "neg_ring_fd_or_mmap_leak"
        } else {
            "soak_mixed_stream"
        },
        status,
        elapsed: started.elapsed(),
        metrics,
    })?;
    Ok(if matches!(status, Status::Fail) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
