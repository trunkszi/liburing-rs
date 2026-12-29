//! Measures one engine under one paced workload and reports the outcome as one JSON line.
use std::{
    error::Error,
    fs, io,
    path::PathBuf,
    process,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use clap::{Parser, ValueEnum};
use liburing::ProactorMode;
use mimalloc::MiMalloc;
use qual_harness::{
    alloc::CountingAllocator,
    cpu::pin_current_thread,
    outcome::{self, Outcome, OutcomeWriter, Status},
};
use qual_paced::{
    blocks::{self, BlockFile},
    c_liburing, epoll,
    handoff::{self, Requester, Signal, Words},
    pace::{Blocking, Engine, Instruments, Load, Measurement, measure},
    rust_liburing,
    stream::{self, EchoClient, StreamEngine},
};
use serde_json::{Map, Value, json};

#[global_allocator]
static GLOBAL: CountingAllocator<MiMalloc> = CountingAllocator(MiMalloc);

/// Named after the cases of `specs/matrix.json`.
#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Workload {
    #[value(name = "paced_nop_event_driven")]
    NopEventDriven,
    #[value(name = "paced_nop_sqpoll")]
    NopSqpoll,
    #[value(name = "paced_tcp_pbuf_zc")]
    TcpPbufZc,
    #[value(name = "paced_direct_fixed_io")]
    DirectFixedIo,
    #[value(name = "paced_direct_iopoll")]
    DirectIopoll,
    #[value(name = "paced_futex2_same_ccx")]
    FutexSameCcx,
    #[value(name = "paced_futex2_cross_ccx")]
    FutexCrossCcx,
    #[value(name = "paced_futex2_cross_numa")]
    FutexCrossNuma,
}

#[derive(Clone, Copy, ValueEnum)]
enum EngineName {
    LiburingRs,
    LiburingC,
    Epoll,
}

#[derive(Parser)]
struct Options {
    #[arg(long)]
    workload: Workload,
    #[arg(long)]
    engine: EngineName,
    /// Operations per second.
    #[arg(long)]
    rate: u64,
    #[arg(long)]
    warmup_s: f64,
    #[arg(long)]
    duration_s: f64,
    /// CPU of the paced thread.
    #[arg(long)]
    cpu_a: usize,
    /// CPU of the other thread: echo server, responder or submission queue thread.
    #[arg(long)]
    cpu_b: usize,
    /// Directory for the file of the direct I/O workloads.
    #[arg(long)]
    io_dir: PathBuf,
    /// File for the outcome.
    #[arg(long)]
    out: PathBuf,
    /// Count system calls in the measured window. Needs the preloaded interposer.
    #[arg(long)]
    count_syscalls: bool,
    /// Allocate once in the measured window.
    #[arg(long)]
    neg_inject_alloc: bool,
    /// Call `fcntl` once in the measured window.
    #[arg(long)]
    neg_inject_syscall: bool,
}

/// Runs the other thread of a workload. Its failure ends the process, because the paced thread
/// would wait for it forever.
fn companion(cpu: usize, body: impl FnOnce() -> io::Result<()> + Send + 'static) -> JoinHandle<()> {
    thread::spawn(move || {
        if let Err(error) = pin_current_thread(cpu).and_then(|()| body()) {
            eprintln!("the companion thread failed: {error}");
            process::exit(1);
        }
    })
}

fn join(thread: JoinHandle<()>) -> io::Result<()> {
    thread
        .join()
        .map_err(|_| io::Error::other("the companion thread panicked"))
}

fn numa_node(cpu: usize) -> io::Result<Option<String>> {
    for entry in fs::read_dir(format!("/sys/devices/system/cpu/cpu{cpu}"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let number = name.strip_prefix("node").unwrap_or_default();
        if !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

impl Options {
    fn measure(&self, engine: &mut impl Engine) -> io::Result<Measurement> {
        let load = Load {
            rate_ops_s: self.rate,
            warmup: Duration::try_from_secs_f64(self.warmup_s).map_err(io::Error::other)?,
            duration: Duration::try_from_secs_f64(self.duration_s).map_err(io::Error::other)?,
        };
        let instruments = Instruments {
            count_syscalls: self.count_syscalls,
            inject_allocation: self.neg_inject_alloc,
            inject_syscall: self.neg_inject_syscall,
        };
        measure(engine, &load, instruments)
    }

    fn nops(&self, sqpoll: bool) -> io::Result<Measurement> {
        match self.engine {
            EngineName::LiburingRs => {
                let mode = if sqpoll {
                    ProactorMode::sq_poll(self.cpu_b as u32)
                } else {
                    ProactorMode::event_driven()
                };
                self.measure(&mut rust_liburing::Nops::new(mode)?)
            }
            EngineName::LiburingC => {
                let mode = if sqpoll {
                    c_liburing::Mode::SqPoll
                } else {
                    c_liburing::Mode::EventDriven
                };
                self.measure(&mut c_liburing::Nops::new(mode, self.cpu_b)?)
            }
            EngineName::Epoll => self.measure(&mut Blocking::new(epoll::EventRoundTrip::new()?)),
        }
    }

    fn echo<S: StreamEngine>(
        &self,
        server: impl FnOnce(std::net::TcpStream) -> io::Result<S> + Send + 'static,
    ) -> io::Result<Measurement> {
        let (client, accepted) = stream::loopback_pair()?;
        let thread = companion(self.cpu_b, || stream::echo(&mut server(accepted)?));
        let mut client = EchoClient::new(client)?;
        let measurement = self.measure(&mut client)?;
        client.close()?;
        join(thread)?;
        Ok(measurement)
    }

    fn reads(&self, polled: bool) -> io::Result<Measurement> {
        let file = BlockFile::create(&self.io_dir)?;
        match self.engine {
            EngineName::LiburingRs => {
                let mode = if polled {
                    ProactorMode::io_poll()
                } else {
                    ProactorMode::event_driven()
                };
                self.measure(&mut rust_liburing::DirectReads::new(mode, file.path())?)
            }
            EngineName::LiburingC => {
                let mode = if polled {
                    c_liburing::Mode::IoPoll
                } else {
                    c_liburing::Mode::EventDriven
                };
                self.measure(&mut c_liburing::DirectReads::new(mode, file.path())?)
            }
            EngineName::Epoll => {
                self.measure(&mut Blocking::new(epoll::DirectPread::new(file.path())?))
            }
        }
    }

    fn handoffs<S: Signal, P: Signal>(
        &self,
        own: S,
        peer: impl FnOnce() -> io::Result<P> + Send + 'static,
    ) -> io::Result<Measurement> {
        let words = Words::new();
        let shared = words.clone();
        let thread = companion(self.cpu_b, move || handoff::respond(peer()?, &shared));
        let mut requester = Blocking::new(Requester::new(own, words));
        let measurement = self.measure(&mut requester)?;
        requester.into_inner().stop()?;
        join(thread)?;
        Ok(measurement)
    }

    fn futexes(&self, metrics: &mut Map<String, Value>) -> io::Result<Measurement> {
        match self.engine {
            EngineName::LiburingRs => {
                let ring = self.handoffs(
                    rust_liburing::RingSignal::new()?,
                    rust_liburing::RingSignal::new,
                )?;
                // The interposer supports one counting window per process.
                if !self.count_syscalls {
                    let direct = self.handoffs(rust_liburing::SyscallSignal, || {
                        Ok(rust_liburing::SyscallSignal)
                    })?;
                    metrics.insert("futex2_syscalls".into(), serde_json::to_value(direct)?);
                }
                Ok(ring)
            }
            EngineName::LiburingC => {
                self.handoffs(c_liburing::RingSignal::new()?, c_liburing::RingSignal::new)
            }
            EngineName::Epoll => {
                let (own, peer) = epoll::EventSignal::pair()?;
                self.handoffs(own, || Ok(peer))
            }
        }
    }

    fn run(&self, metrics: &mut Map<String, Value>) -> io::Result<Measurement> {
        match self.workload {
            Workload::NopEventDriven => self.nops(false),
            Workload::NopSqpoll => self.nops(true),
            Workload::TcpPbufZc => match self.engine {
                EngineName::LiburingRs => self.echo(rust_liburing::ZeroCopyStream::new),
                EngineName::LiburingC => self.echo(c_liburing::ZeroCopyStream::new),
                EngineName::Epoll => self.echo(epoll::PolledStream::new),
            },
            Workload::DirectFixedIo => self.reads(false),
            Workload::DirectIopoll => self.reads(true),
            Workload::FutexSameCcx | Workload::FutexCrossCcx | Workload::FutexCrossNuma => {
                self.futexes(metrics)
            }
        }
    }

    /// What the engine does for one operation.
    const fn mechanism(&self) -> &'static str {
        match (self.workload, self.engine) {
            (Workload::NopEventDriven, EngineName::Epoll)
            | (Workload::NopSqpoll, EngineName::Epoll) => "eventfd write, epoll_wait, read",
            (Workload::NopEventDriven, _) => "IORING_OP_NOP",
            (Workload::NopSqpoll, _) => "IORING_OP_NOP, SQPOLL",
            (Workload::TcpPbufZc, EngineName::Epoll) => "epoll_wait, recv, send",
            (Workload::TcpPbufZc, _) => {
                "fixed file, multishot receive into a buffer ring, SEND_ZC from fixed buffers"
            }
            (Workload::DirectFixedIo | Workload::DirectIopoll, EngineName::Epoll) => {
                "O_DIRECT pread"
            }
            (Workload::DirectFixedIo, _) => "O_DIRECT READ_FIXED",
            (Workload::DirectIopoll, _) => "O_DIRECT READ_FIXED, IOPOLL",
            (_, EngineName::Epoll) => "eventfd write, epoll_wait, read on both sides",
            (_, EngineName::LiburingRs) => "FUTEX_WAKE and FUTEX_WAIT in one submission",
            (_, EngineName::LiburingC) => {
                "FUTEX_WAKE and FUTEX_WAIT in one submission, SQEs filled by hand"
            }
        }
    }

    /// Why this host cannot run the workload with any engine.
    fn hindrance(&self) -> io::Result<Option<(Status, &'static str)>> {
        Ok(match self.workload {
            Workload::FutexCrossNuma if numa_node(self.cpu_a)? == numa_node(self.cpu_b)? => Some((
                Status::SkippedSingleNuma,
                "both CPUs belong to one NUMA node",
            )),
            Workload::DirectFixedIo if !blocks::direct_io_supported(&self.io_dir)? => Some((
                Status::UnsupportedKernelFeature,
                "the file system refuses direct I/O",
            )),
            _ => None,
        })
    }

    /// Explains an error that means the device cannot be polled. Only the attempt itself tells.
    fn unpolled(&self, error: &io::Error) -> Option<String> {
        let refused = matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP));
        (self.workload == Workload::DirectIopoll && refused)
            .then(|| format!("{} failed: {error}", self.mechanism()))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let options = Options::parse();
    let started = Instant::now();
    let mut metrics = Map::new();
    metrics.insert("mechanism".into(), json!(options.mechanism()));
    metrics.insert("cpus".into(), json!([options.cpu_a, options.cpu_b]));
    pin_current_thread(options.cpu_a)?;

    if matches!(options.engine, EngineName::LiburingC) {
        metrics.insert(
            "unmatched_configuration".into(),
            json!(c_liburing::UNMATCHED_CONFIGURATION),
        );
    }
    let status = if let Some((status, reason)) = options.hindrance()? {
        metrics.insert("reason".into(), json!(reason));
        status
    } else {
        match options.run(&mut metrics) {
            Ok(measurement) => {
                if let Value::Object(measured) = serde_json::to_value(measurement)? {
                    metrics.extend(measured);
                }
                Status::Pass
            }
            Err(error) => {
                let reason = options.unpolled(&error).ok_or(error)?;
                metrics.insert("reason".into(), json!(reason));
                Status::UnsupportedKernelFeature
            }
        }
    };
    let case = options
        .workload
        .to_possible_value()
        .ok_or("the workload has no name")?;
    OutcomeWriter::create(&options.out)?.append(&Outcome {
        engine: match options.engine {
            EngineName::LiburingRs => outcome::Engine::LiburingRs,
            EngineName::LiburingC => outcome::Engine::LiburingC,
            EngineName::Epoll => outcome::Engine::Epoll,
        },
        case_id: case.get_name(),
        status,
        elapsed: started.elapsed(),
        metrics,
    })?;
    Ok(())
}
