//! Static gates over source syntax and generated code.

pub mod mca;
pub mod object;
pub mod syntax;
mod toolchain;

use uarch_audit::artifacts;

use self::{object::Object, toolchain::Toolchain};
use crate::{Result, build::AuditBuild, probes::PROBES};

/// One independently selectable static check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Banned constructs in the `liburing` sources.
    Syntax,
    /// Register-only signatures in LLVM IR.
    Abi,
    /// Arithmetic, calls, unwinding and branch weights in LLVM IR.
    Ir,
    /// Native instructions, relocations and section placement.
    Asm,
    /// Native symbol sizes.
    Size,
    /// Modeled port pressure and throughput.
    Mca,
}

impl Check {
    /// Every check in the order `verify` runs them.
    pub const ALL: [Self; 6] = [
        Self::Syntax,
        Self::Abi,
        Self::Ir,
        Self::Asm,
        Self::Size,
        Self::Mca,
    ];
}

/// Instruction-set levels a `liburing` consumer may select.
const ISA_LEVELS: [&str; 3] = ["x86-64", "x86-64-v3", "x86-64-v4"];

/// Runs the selected checks for every instruction-set level.
///
/// # Errors
///
/// Returns the first violation, or the reason a build or tool failed.
pub fn run(checks: &[Check]) -> Result<()> {
    let build = AuditBuild::locate()?;
    if checks.contains(&Check::Syntax) {
        let sources = build.root().join("crates/liburing/src");
        let files = syntax::check(&sources)?;
        println!("syntax: {files} source files, no banned constructs");
    }
    if checks.iter().all(|check| *check == Check::Syntax) {
        return Ok(());
    }
    let tools = Toolchain::discover()?;
    for isa in ISA_LEVELS {
        inspect(checks, &build, &tools, isa)?;
    }
    Ok(())
}

fn inspect(checks: &[Check], build: &AuditBuild, tools: &Toolchain, isa: &str) -> Result<()> {
    let emitted = build.probes(isa)?;
    let ir = std::fs::read_to_string(&emitted.ir)?;
    let object = Object::load(tools, &emitted.object)?;
    for probe in &PROBES {
        if checks.contains(&Check::Abi) {
            object::check_abi(&ir, probe)?;
        }
        if checks.contains(&Check::Ir) {
            object::check_ir(&ir, probe)?;
            artifacts::verify_hot_symbol(object.disassembly(), &ir, probe.name, false)?;
        }
        if checks.contains(&Check::Asm) {
            object.check_instructions(probe, isa)?;
            object.check_hot_section(probe.name)?;
        }
        if checks.contains(&Check::Size) {
            let bytes = object.check_size(probe)?;
            println!(
                "size {isa} {}: {bytes}/{} bytes",
                probe.name, probe.max_bytes
            );
        }
    }
    if checks.contains(&Check::Asm) {
        let library = Object::load(tools, &build.library(isa)?.object)?;
        let expected = |path: &str| syntax::cold_functions(&build.root().join(path));
        let cold = object.check_cold_sections(&expected("xtask/src/probes.rs")?)?
            + library.check_cold_sections(&expected("crates/liburing/src")?)?;
        println!(
            "asm {isa}: {} hot probes and {cold} cold symbols",
            PROBES.len()
        );
    }
    if checks.contains(&Check::Abi) || checks.contains(&Check::Ir) {
        println!("ir {isa}: {} hot probes", PROBES.len());
    }
    if checks.contains(&Check::Size) {
        print!(
            "{}",
            tools.text("llvm-size", |command| command.arg(&emitted.object))?
        );
    }
    if checks.contains(&Check::Mca) {
        mca::check(tools, &object, &emitted.assembly, &build.reports(isa)?, isa)?;
    }
    Ok(())
}
