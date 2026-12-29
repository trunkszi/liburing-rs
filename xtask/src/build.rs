//! Isolated builds whose object, IR and assembly describe the same code.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

use uarch_audit::{
    artifacts::{EmittedArtifacts, select_artifact},
    process,
};

use crate::{Result, failure};

const TARGET: &str = "x86_64-unknown-linux-gnu";
const COMMON_ARGS: [&str; 4] = ["--locked", "--release", "--target", TARGET];
const FLAG_SEPARATOR: &str = "\u{1f}";

/// Workspace root and the build tree reserved for audits.
pub(crate) struct AuditBuild {
    root: PathBuf,
    output: PathBuf,
}

impl AuditBuild {
    pub(crate) fn locate() -> Result<Self> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| failure("build", "xtask has no workspace root"))?
            .to_owned();
        let target = match std::env::var_os("CARGO_TARGET_DIR") {
            Some(path) if !path.is_empty() => std::path::absolute(path)?,
            _ => root.join("target"),
        };
        let output = target.join("uarch-audit");
        std::fs::create_dir_all(output.join("tmp"))?;
        Ok(Self { root, output })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Returns an existing directory for the reports of one configuration.
    pub(crate) fn reports(&self, name: &str) -> Result<PathBuf> {
        let directory = self.output.join("reports").join(name);
        std::fs::create_dir_all(&directory)?;
        Ok(directory)
    }

    pub(crate) fn probes(&self, isa: &str) -> Result<EmittedArtifacts> {
        self.emit(isa, "xtask", "xtask", &["--no-default-features"])
    }

    pub(crate) fn library(&self, isa: &str) -> Result<EmittedArtifacts> {
        self.emit(isa, "liburing", "crates/liburing", &[])
    }

    fn emit(
        &self,
        isa: &str,
        package: &str,
        path: &str,
        features: &[&str],
    ) -> Result<EmittedArtifacts> {
        let messages = process::text(
            self.cargo(isa)
                .arg("rustc")
                .args(COMMON_ARGS)
                .args(["--lib", "--message-format=json", "-p", package])
                .args(features)
                .args(["--", "--emit=llvm-ir,asm,obj,link"])
                .stderr(std::process::Stdio::inherit()),
        )?;
        let manifest = self.root.join(path).join("Cargo.toml");
        select_artifact(&messages, &manifest, package)?.emitted()
    }

    /// Builds the baseline-ISA executable that Tier 2 measures.
    pub(crate) fn guest(&self) -> Result<PathBuf> {
        process::run(
            self.cargo("guest")
                .arg("build")
                .args(COMMON_ARGS)
                .args(["--bin", "xtask", "-p", "xtask"]),
        )?;
        let binary = self.output.join("guest").join(TARGET).join("release/xtask");
        if binary.is_file() {
            Ok(binary)
        } else {
            Err(failure(
                "build",
                format!("missing guest {}", binary.display()),
            ))
        }
    }

    /// Starts a release build with LTO off, so objects contain native code.
    fn cargo(&self, name: &str) -> Command {
        let isa = if name == "guest" { "x86-64" } else { name };
        let flags = [
            format!("-Ctarget-cpu={isa}"),
            "-Cforce-unwind-tables=no".to_owned(),
        ];
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
        let mut command = Command::new(cargo);
        command
            .current_dir(&self.root)
            .env("CARGO_PROFILE_RELEASE_LTO", "off")
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join(FLAG_SEPARATOR))
            .env("CARGO_TARGET_DIR", self.output.join(name))
            .env("TMPDIR", self.output.join("tmp"));
        command
    }
}
