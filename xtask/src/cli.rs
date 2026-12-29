//! Command-line selection of gates.

use clap::{Args, Parser, Subcommand};

use crate::{
    Result, failure,
    probes::{self, Probe},
    tier1::{self, Check},
    tier2,
};

#[derive(Parser)]
#[command(
    name = "xtask",
    about = "Microarchitecture gates for the liburing hot path"
)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Run every Tier-1 static gate
    Verify,
    /// Check that value probes pass arguments and results in registers
    AbiCheck,
    /// Check LLVM IR for division, calls, unwinding and lost branch weights
    IrCheck,
    /// Check native instructions, relocations and cold section placement
    AsmCheck,
    /// Check symbol sizes against their instruction-cache budgets
    SizeReport,
    /// Check modeled throughput on Zen 4, Zen 5 and Sapphire Rapids
    McaGate,
    /// Simulate the probes on gem5 O3 models at three iteration counts
    Gem5Gate(Gem5Args),
    /// Measure the probes on a pinned core with AMDuProfPcm
    PmuGate(PmuArgs),
}

#[derive(Args)]
struct Gem5Args {
    /// Probe to simulate; repeat to select several (default: all)
    #[arg(long = "probe", value_name = "NAME")]
    probes: Vec<String>,
    /// O3 models to simulate
    #[arg(long, value_delimiter = ',', default_value = "zen5-o3,zen4-o3")]
    cpu: Vec<String>,
    /// Run one probe as the measured guest and print its checksum
    #[arg(
        long,
        num_args = 2,
        value_names = ["NAME", "ITERATIONS"],
        conflicts_with_all = ["probes", "cpu"]
    )]
    guest_probe: Option<Vec<String>>,
}

#[derive(Args)]
struct PmuArgs {
    /// Probe to measure; repeat to select several (default: all)
    #[arg(long = "probe", value_name = "NAME")]
    probes: Vec<String>,
    /// Operations per measurement
    #[arg(long, default_value_t = 1_000_000_000)]
    iterations: u64,
    /// Core to pin to (default: the quietest physical core)
    #[arg(long)]
    core: Option<u32>,
}

/// Parses the process arguments and runs the selected gate.
///
/// # Errors
///
/// Returns the first violated budget, or the reason a gate could not run.
/// A gate that cannot measure never reports success.
pub fn run() -> Result<()> {
    match Cli::parse().action {
        Action::Verify => tier1::run(&Check::ALL),
        Action::AbiCheck => tier1::run(&[Check::Abi]),
        Action::IrCheck => tier1::run(&[Check::Ir]),
        Action::AsmCheck => tier1::run(&[Check::Asm]),
        Action::SizeReport => tier1::run(&[Check::Size]),
        Action::McaGate => tier1::run(&[Check::Mca]),
        Action::Gem5Gate(args) => match args.guest_probe.as_deref() {
            Some([name, iterations]) => {
                println!(
                    "{}",
                    probes::guest::run(name, iterations)
                        .map_err(|error| failure("guest", error))?
                );
                Ok(())
            }
            _ => tier2::gem5::run(&select(&args.probes)?, &args.cpu),
        },
        Action::PmuGate(args) => {
            tier2::pmu::run(&select(&args.probes)?, args.iterations, args.core)
        }
    }
}

fn select(names: &[String]) -> Result<Vec<&'static Probe>> {
    if names.is_empty() {
        return Ok(probes::PROBES.iter().collect());
    }
    names
        .iter()
        .map(|name| {
            probes::find(name).ok_or_else(|| failure("cli", format!("unknown probe {name}")))
        })
        .collect()
}
