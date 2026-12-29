//! Contracts on LLVM IR and native objects.

use std::path::Path;

use super::toolchain::Toolchain;
use crate::{
    Result, failure,
    probes::{Probe, WideImmediate},
};

/// Weight ratio below which a branch hint no longer describes a rare path.
const MIN_GUARD_RATIO: u64 = 100;

/// Text dumps of one native object.
pub struct Object {
    disassembly: String,
    sizes: String,
    symbols: Vec<Symbol>,
}

struct Symbol {
    name: String,
    section: String,
    is_function: bool,
}

/// One decoded instruction with the relocation that patches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Instruction {
    pub(crate) mnemonic: String,
    pub(crate) operands: String,
    relocation: Option<String>,
}

impl Object {
    pub(crate) fn load(tools: &Toolchain, path: &Path) -> Result<Self> {
        let disassembly = tools.text("llvm-objdump", |command| {
            command
                .args(["-d", "-r", "--no-show-raw-insn", "-M", "intel"])
                .arg(path)
        })?;
        let sizes = tools.text("llvm-nm", |command| {
            command
                .args(["--print-size", "--defined-only", "--format=posix"])
                .arg(path)
        })?;
        let symbols = tools.text("llvm-readobj", |command| command.arg("--symbols").arg(path))?;
        Ok(Self::from_dumps(disassembly, sizes, &symbols))
    }

    /// Builds an object view from `llvm-objdump -d -r`, POSIX `llvm-nm` and
    /// `llvm-readobj --symbols` output.
    #[must_use]
    pub fn from_dumps(disassembly: String, sizes: String, symbols: &str) -> Self {
        let symbols = symbols
            .split("  Symbol {")
            .skip(1)
            .filter_map(|block| {
                let field = |name: &str| {
                    block
                        .lines()
                        .find_map(|line| line.trim().strip_prefix(name))
                        .map(|value| value.split(" (").next().unwrap_or(value).trim().to_owned())
                };
                Some(Symbol {
                    name: field("Name:")?,
                    section: field("Section:")?,
                    is_function: field("Type:")? == "Function",
                })
            })
            .collect();
        Self {
            disassembly,
            sizes,
            symbols,
        }
    }

    pub(crate) fn disassembly(&self) -> &str {
        &self.disassembly
    }

    /// Returns the instructions of one symbol.
    pub(crate) fn body(&self, symbol: &str) -> Result<Vec<Instruction>> {
        let header = format!(" <{symbol}>:");
        let mut sections = self
            .disassembly
            .split("\n")
            .skip_while(|line| !line.ends_with(&header));
        if sections.next().is_none() {
            return Err(failure("asm", format!("{symbol}: missing native symbol")));
        }
        let mut body: Vec<Instruction> = Vec::new();
        for line in
            sections.take_while(|line| !line.ends_with(">:") && !line.starts_with("Disassembly"))
        {
            let Some((_, text)) = line.split_once(':') else {
                continue;
            };
            let text = text.split('#').next().unwrap_or(text).trim();
            if text.starts_with("R_") {
                if let Some(instruction) = body.last_mut() {
                    instruction.relocation = Some(text.to_owned());
                }
            } else if !text.is_empty() {
                let (mnemonic, operands) =
                    text.split_once(char::is_whitespace).unwrap_or((text, ""));
                body.push(Instruction {
                    mnemonic: mnemonic.to_owned(),
                    operands: operands.trim().to_owned(),
                    relocation: None,
                });
            }
        }
        if body.is_empty() {
            return Err(failure("asm", format!("{symbol}: empty native symbol")));
        }
        Ok(body)
    }

    /// Checks one hot symbol instruction by instruction.
    ///
    /// # Errors
    ///
    /// Rejects division, traps, calls, tail jumps, external references, wide
    /// immediates, stack traffic and conditional jumps outside the probe's budget.
    pub fn check_instructions(&self, probe: &Probe, isa: &str) -> Result<()> {
        let wide_allowed = match probe.wide_immediate {
            WideImmediate::Never => false,
            WideImmediate::WithoutBmi2 => isa == "x86-64",
            WideImmediate::Always => true,
        };
        let mut jumps = 0;
        for instruction in self.body(probe.name)? {
            let Instruction {
                mnemonic,
                operands,
                relocation,
            } = &instruction;
            let is_jump = mnemonic.starts_with('j');
            jumps += usize::from(is_jump && mnemonic != "jmp");
            let violation = match mnemonic.as_str() {
                "div" | "idiv" => Some("hardware division"),
                "ud2" | "int3" | "hlt" => Some("trap"),
                "call" => Some("call"),
                "movabs" if !wide_allowed => Some("64-bit immediate"),
                "push" | "pop" if probe.leaf => Some("register spill"),
                _ if is_jump && !operands.contains(&format!("<{}", probe.name)) => {
                    Some("tail jump")
                }
                _ if relocation
                    .as_ref()
                    .is_some_and(|text| !text.contains(".rodata")) =>
                {
                    Some("external reference")
                }
                _ if probe.leaf && ["rsp", "rbp"].iter().any(|name| operands.contains(name)) => {
                    Some("stack access")
                }
                _ => None,
            };
            if let Some(violation) = violation {
                return Err(failure(
                    "asm",
                    format!(
                        "{} on {isa}: {violation}: {mnemonic} {operands}",
                        probe.name
                    ),
                ));
            }
        }
        if jumps > probe.max_jumps {
            return Err(failure(
                "asm",
                format!(
                    "{} on {isa}: {jumps} conditional jumps, budget {}",
                    probe.name, probe.max_jumps
                ),
            ));
        }
        Ok(())
    }

    /// Checks that a hot symbol stays out of the cold text section.
    ///
    /// # Errors
    ///
    /// Rejects a missing symbol and any section other than its own hot section.
    pub fn check_hot_section(&self, name: &str) -> Result<()> {
        match self
            .symbols
            .iter()
            .find(|symbol| symbol.name == name && symbol.is_function)
        {
            Some(symbol) if symbol.section == format!(".text.{name}") => Ok(()),
            Some(symbol) => Err(failure(
                "asm",
                format!("{name}: placed in {}", symbol.section),
            )),
            None => Err(failure(
                "asm",
                format!("{name}: missing from the symbol table"),
            )),
        }
    }

    /// Checks every function named `cold_*` and returns how many were found.
    ///
    /// `expected` lists the functions that the source defines. One without a
    /// symbol was inlined, so its code sits in its callers.
    ///
    /// # Errors
    ///
    /// Rejects an expected function without a symbol, a cold function outside
    /// `.text.unlikely` and an object without any.
    pub fn check_cold_sections(&self, expected: &[String]) -> Result<usize> {
        for name in expected {
            // Mangled names prefix each path segment with its length.
            let segment = format!("{}{name}", name.len());
            if !self.symbols.iter().any(|symbol| {
                symbol.is_function && (symbol.name == *name || symbol.name.contains(&segment))
            }) {
                return Err(failure(
                    "asm",
                    format!("{name}: cold function was inlined or removed"),
                ));
            }
        }
        let mut found = 0;
        for symbol in self
            .symbols
            .iter()
            .filter(|symbol| symbol.is_function && symbol.name.contains("cold_"))
        {
            if !symbol.section.starts_with(".text.unlikely.") {
                return Err(failure(
                    "asm",
                    format!("{}: cold code in {}", symbol.name, symbol.section),
                ));
            }
            found += 1;
        }
        if found == 0 {
            return Err(failure("asm", "object contains no cold functions to check"));
        }
        Ok(found)
    }

    /// Returns the size of one symbol in bytes.
    ///
    /// # Errors
    ///
    /// Rejects a missing, duplicate or empty symbol and one above its budget.
    pub fn check_size(&self, probe: &Probe) -> Result<u64> {
        let mut rows = self.sizes.lines().filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(probe.name)).then(|| fields.nth(2))
        });
        let (Some(Some(size)), None) = (rows.next(), rows.next()) else {
            return Err(failure(
                "size",
                format!("{}: missing or duplicate symbol", probe.name),
            ));
        };
        match u64::from_str_radix(size, 16) {
            Ok(bytes) if (1..=probe.max_bytes).contains(&bytes) => Ok(bytes),
            Ok(bytes) => Err(failure(
                "size",
                format!(
                    "{}: {bytes} bytes, budget 1..={}",
                    probe.name, probe.max_bytes
                ),
            )),
            Err(error) => Err(failure("size", format!("{}: {error}", probe.name))),
        }
    }
}

/// Checks that a value probe has a register-only LLVM signature.
///
/// # Errors
///
/// Rejects a missing definition and, for register-only probes, any parameter
/// or result passed through memory.
pub fn check_abi(ir: &str, probe: &Probe) -> Result<()> {
    let (definition, _) = function(ir, probe.name)?;
    // The unwinder's personality pointer follows the parameters and is no argument.
    let signature = definition
        .split(" personality ")
        .next()
        .unwrap_or(definition);
    let words = signature.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let memory = ["ptr", "sret", "byval", "dereferenceable", "dead_on_return"];
    match words.into_iter().find(|word| memory.contains(word)) {
        Some(word) if probe.registers_only => Err(failure(
            "abi",
            format!("{}: {word} in signature: {signature}", probe.name),
        )),
        _ => Ok(()),
    }
}

/// Checks arithmetic, calls and branches of one probe in LLVM IR.
///
/// # Errors
///
/// Rejects integer division, calls other than LLVM intrinsics, branches in a
/// branchless probe, and too few guards whose weights mark one side as rare.
pub fn check_ir(ir: &str, probe: &Probe) -> Result<()> {
    let (_, body) = function(ir, probe.name)?;
    let mut weighted = 0;
    for line in body.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        let violation = if words.any(|word| matches!(word, "udiv" | "sdiv" | "urem" | "srem")) {
            Some("integer division")
        } else if line.contains("call ") && !line.contains("@llvm.") {
            Some("call")
        } else if probe.max_jumps == 0
            && (line.starts_with("br i1 ") || line.starts_with("switch "))
        {
            Some("branch")
        } else {
            None
        };
        if let Some(violation) = violation {
            return Err(failure(
                "ir",
                format!("{}: {violation}: {line}", probe.name),
            ));
        }
        if line.starts_with("br i1 ")
            && let Some((_, id)) = line.split_once("!prof ")
        {
            weighted += usize::from(is_lopsided(ir, id));
        }
    }
    if weighted < probe.min_weighted_guards {
        return Err(failure(
            "ir",
            format!(
                "{}: {weighted} guards carry branch weights, expected {}",
                probe.name, probe.min_weighted_guards
            ),
        ));
    }
    Ok(())
}

fn is_lopsided(ir: &str, id: &str) -> bool {
    let id = id.split(',').next().unwrap_or(id).trim();
    let definition = format!("{id} = !{{!\"branch_weights\"");
    let weights: Vec<u64> = ir
        .lines()
        .find_map(|line| line.strip_prefix(&definition))
        .into_iter()
        .flat_map(|line| line.split("i32 ").skip(1))
        .filter_map(|text| text.trim_end_matches(['}', ' ', ',']).parse().ok())
        .collect();
    matches!(weights[..], [a, b] if a.max(b) >= MIN_GUARD_RATIO.saturating_mul(a.min(b).max(1)))
}

/// Splits the unique definition of `name` into its signature and body.
fn function<'a>(ir: &'a str, name: &str) -> Result<(&'a str, &'a str)> {
    let marker = format!("@{name}(");
    let mut definitions = ir.split("\ndefine ").skip(1).filter(|text| {
        text.lines()
            .next()
            .is_some_and(|line| line.contains(&marker))
    });
    let (Some(text), None) = (definitions.next(), definitions.next()) else {
        return Err(failure(
            "ir",
            format!("{name}: missing or duplicate definition"),
        ));
    };
    let definition = text.split("\n}").next().unwrap_or(text);
    definition
        .split_once('\n')
        .ok_or_else(|| failure("ir", format!("{name}: definition has no body")))
}
