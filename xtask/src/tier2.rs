//! Measured gates: gem5 out-of-order simulation and the host PMU.

pub mod gem5;
pub mod pmu;

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use uarch_audit::process;

use crate::{Result, failure, probes::Probe};

/// Highest branch misprediction rate of a probe whose guards are predictable.
const MAX_MISPREDICTS_PER_OP: f64 = 0.005;

fn guest_args(probe: &Probe, count: u64) -> [String; 4] {
    [
        "gem5-gate".to_owned(),
        "--guest-probe".to_owned(),
        probe.name.to_owned(),
        format!("{count:010}"),
    ]
}

/// Runs the guest natively and compares its checksum with the arithmetic model.
fn check_native(binary: &Path, probe: &Probe, count: u64) -> Result<()> {
    let output = process::text(Command::new(binary).args(guest_args(probe, count)))?;
    check_signature(&output, probe, count)
}

fn check_signature(output: &str, probe: &Probe, count: u64) -> Result<()> {
    let expected = probe.expected(count);
    if output.lines().filter(|line| *line == expected).count() == 1 {
        Ok(())
    } else {
        Err(failure(
            "guest",
            format!("{}: output does not contain {expected}", probe.name),
        ))
    }
}

/// Finds an executable in `PATH`.
fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|file| file.is_file())
}
