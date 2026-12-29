//! Syntax-tree scan for constructs banned from production sources.

use std::{path::Path, process::Command};

use uarch_audit::process;

use crate::{Result, failure};

const RULES: &str = r#"
id: panicking-extraction
language: rust
severity: warning
message: unwrap and expect are banned
rule:
  kind: field_identifier
  regex: ^(unwrap|expect)$
---
id: panicking-path
language: rust
severity: warning
message: unwrap and expect are banned
rule:
  kind: identifier
  regex: ^(unwrap|expect)$
  any:
    - inside: { kind: scoped_identifier }
    - inside: { kind: token_tree, inside: { kind: macro_invocation, stopBy: end } }
---
id: raw-target-feature
language: rust
severity: warning
message: use uarch multiversion dispatch
rule:
  kind: attribute_item
  regex: target_feature\s*\(
---
id: write-prefetch
language: rust
severity: warning
message: write prefetch steals shared cache lines
rule:
  any:
    - { kind: identifier, regex: ^(prefetchw|PrefetchWrite)$ }
    - { kind: type_identifier, regex: ^(prefetchw|PrefetchWrite)$ }
---
id: inline-assembly
language: rust
severity: warning
message: inline assembly is banned
rule:
  kind: macro_invocation
  has: { field: macro, regex: '(^|::)(asm|global_asm|naked_asm)$' }
"#;

/// Scans every Rust file below `directory` and returns how many were scanned.
///
/// # Errors
///
/// Lists each banned construct with its location. Also fails when `ast-grep`
/// is unavailable or the directory holds no Rust sources.
pub fn check(directory: &Path) -> Result<usize> {
    let files = count_sources(directory)?;
    if files == 0 {
        return Err(failure(
            "syntax",
            format!("no Rust sources in {}", directory.display()),
        ));
    }
    let findings = process::text(
        Command::new("ast-grep")
            .args([
                "scan",
                "--report-style=short",
                "--color=never",
                "--no-ignore=hidden",
            ])
            .args(["--inline-rules", RULES])
            .arg(directory),
    )?;
    if findings.trim().is_empty() {
        Ok(files)
    } else {
        Err(failure("syntax", findings.trim_end()))
    }
}

fn count_sources(directory: &Path) -> Result<usize> {
    let mut files = 0;
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            files += count_sources(&entry.path())?;
        } else if entry
            .path()
            .extension()
            .is_some_and(|extension| extension == "rs")
        {
            files += 1;
        }
    }
    Ok(files)
}
