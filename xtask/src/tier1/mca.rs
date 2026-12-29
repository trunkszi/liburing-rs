//! Static throughput model of the hot probes.

use std::path::Path;

use super::{object::Object, toolchain::Toolchain};
use crate::{
    Result, failure,
    probes::{PROBES, Probe},
};

/// Scheduling models covering the deployed AMD and Intel server cores.
const CPUS: [&str; 3] = ["znver4", "znver5", "sapphirerapids"];

/// Models every hot probe on each CPU and stores the full reports.
pub(crate) fn check(
    tools: &Toolchain,
    native: &Object,
    assembly: &Path,
    reports: &Path,
    isa: &str,
) -> Result<()> {
    let source = reports.join("marked.s");
    let object = reports.join("marked.o");
    std::fs::write(&source, mark_regions(&std::fs::read_to_string(assembly)?)?)?;
    tools.text("llvm-mc", |command| {
        command
            .args(["--filetype=obj", "--triple=x86_64-unknown-linux-gnu", "-o"])
            .args([&object, &source])
    })?;
    let marked = Object::load(tools, &object)?;
    for probe in &PROBES {
        // The model describes shipped code only if both decode identically.
        if marked.body(probe.name)? != native.body(probe.name)? {
            return Err(failure(
                "mca",
                format!("{}: marked assembly differs from the object", probe.name),
            ));
        }
    }
    for cpu in CPUS {
        let report = tools.text("llvm-mca", |command| {
            command
                .args(["--bottleneck-analysis", "--timeline"])
                .arg(format!("--mcpu={cpu}"))
                .arg(&source)
        })?;
        std::fs::write(reports.join(format!("{cpu}.mca.txt")), &report)?;
        let mut line = format!("mca {isa} {cpu}:");
        for probe in &PROBES {
            let cycles = check_report(&report, probe)?;
            let short = probe.name.trim_start_matches("uring_probe_");
            line.push_str(&format!(" {short}={cycles}"));
        }
        println!("{line}");
    }
    Ok(())
}

/// Returns the modeled reciprocal throughput of one probe in cycles.
///
/// # Errors
///
/// Rejects a report without exactly one region for the probe and a throughput
/// above its budget.
pub fn check_report(report: &str, probe: &Probe) -> Result<f64> {
    let header = format!("Code Region - {}\n", probe.name);
    let mut regions = report.split(&header).skip(1);
    let (Some(region), None) = (regions.next(), regions.next()) else {
        return Err(failure(
            "mca",
            format!("{}: missing or duplicate region", probe.name),
        ));
    };
    let region = region.split("Code Region - ").next().unwrap_or(region);
    let cycles = region
        .lines()
        .find_map(|line| line.strip_prefix("Block RThroughput:"))
        .and_then(|value| value.trim().parse::<f64>().ok())
        .ok_or_else(|| failure("mca", format!("{}: no throughput in report", probe.name)))?;
    if cycles > 0.0 && cycles <= probe.max_rthroughput {
        Ok(cycles)
    } else {
        Err(failure(
            "mca",
            format!(
                "{}: {cycles} cycles, budget {}",
                probe.name, probe.max_rthroughput
            ),
        ))
    }
}

/// Wraps each hot function body in analysis markers.
///
/// `.prefalign` is dropped because `llvm-mca` rejects it and it emits no code
/// inside a function that starts its own section.
fn mark_regions(assembly: &str) -> Result<String> {
    let mut output = String::with_capacity(assembly.len() + 4096);
    let mut open = None;
    let mut marked = 0;
    for line in assembly
        .lines()
        .filter(|line| !line.trim_start().starts_with(".prefalign"))
    {
        if let Some(name) = open
            && line.starts_with(".Lfunc_end")
        {
            output.push_str(&format!("# LLVM-MCA-END {name}\n"));
            open = None;
        }
        output.push_str(line);
        output.push('\n');
        if let Some(probe) = PROBES
            .iter()
            .find(|probe| line.strip_suffix(':') == Some(probe.name))
        {
            output.push_str(&format!("# LLVM-MCA-BEGIN {}\n", probe.name));
            open = Some(probe.name);
            marked += 1;
        }
    }
    if open.is_none() && marked == PROBES.len() {
        Ok(output)
    } else {
        Err(failure(
            "mca",
            format!("marked {marked} of {} probes", PROBES.len()),
        ))
    }
}
