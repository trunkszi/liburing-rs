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

/// Captures each function that names itself cold; tests are not production code.
const COLD_FUNCTIONS: &str = r#"
id: cold-function
language: rust
severity: warning
message: $NAME
rule:
  kind: function_item
  has: { field: name, pattern: $NAME, regex: (^|_)cold_ }
  not:
    follows:
      kind: attribute_item
      regex: ^#\[test\]$
      stopBy: { not: { any: [{ kind: attribute_item }, { kind: line_comment }] } }
"#;

/// Lists the `cold_*` functions defined in a source file or directory.
///
/// # Errors
///
/// Fails when `ast-grep` is unavailable.
pub fn cold_functions(sources: &Path) -> Result<Vec<String>> {
    let findings = scan(COLD_FUNCTIONS, sources)?;
    Ok(findings
        .lines()
        .filter_map(|line| line.rsplit_once(": "))
        .map(|(_, name)| name.trim().to_owned())
        .collect())
}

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
    let findings = scan(RULES, directory)?;
    if findings.trim().is_empty() {
        Ok(files)
    } else {
        Err(failure("syntax", findings.trim_end()))
    }
}

fn scan(rules: &str, sources: &Path) -> Result<String> {
    process::text(
        Command::new("ast-grep")
            .args([
                "scan",
                "--report-style=short",
                "--color=never",
                "--no-ignore=hidden",
            ])
            .args(["--inline-rules", rules])
            .arg(sources),
    )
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
