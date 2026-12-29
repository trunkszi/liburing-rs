//! Discovery of LLVM tools that match the compiler's LLVM.

use std::{path::PathBuf, process::Command};

use uarch_audit::process;

use crate::{Result, failure};

pub(crate) struct Toolchain {
    major: String,
    directories: Vec<PathBuf>,
}

impl Toolchain {
    /// Reads the LLVM version of the active `rustc` and the directories to search.
    pub(crate) fn discover() -> Result<Self> {
        let version = process::text(Command::new("rustc").arg("-vV"))?;
        let field = |name: &str| version.lines().find_map(|line| line.strip_prefix(name));
        let (Some(llvm), Some(host)) = (field("LLVM version: "), field("host: ")) else {
            return Err(failure(
                "toolchain",
                "rustc does not report its host and LLVM version",
            ));
        };
        let major = llvm.split('.').next().unwrap_or(llvm).to_owned();
        let sysroot = process::text(Command::new("rustc").args(["--print", "sysroot"]))?;
        let bundled = PathBuf::from(sysroot.trim())
            .join("lib/rustlib")
            .join(host)
            .join("bin");
        let configured = std::env::var_os("UARCH_LLVM_BIN_DIR").map(PathBuf::from);
        Ok(Self {
            major,
            directories: configured.into_iter().chain([bundled]).collect(),
        })
    }

    /// Runs a tool and returns its standard output.
    pub(crate) fn text(
        &self,
        name: &str,
        arguments: impl FnOnce(&mut Command) -> &mut Command,
    ) -> Result<String> {
        process::text(arguments(&mut Command::new(self.find(name)?)))
    }

    /// Returns the first candidate built from the compiler's LLVM major version.
    ///
    /// Other versions can decode or model instructions differently, so they are
    /// skipped instead of used.
    fn find(&self, name: &str) -> Result<PathBuf> {
        let candidates = self
            .directories
            .iter()
            .map(|directory| directory.join(name))
            .chain([
                PathBuf::from(format!("{name}-{}", self.major)),
                PathBuf::from(name),
            ]);
        let expected = format!("LLVM version {}.", self.major);
        for candidate in candidates {
            let version = Command::new(&candidate).arg("--version").output();
            if version
                .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains(&expected))
            {
                return Ok(candidate);
            }
        }
        Err(failure(
            "toolchain",
            format!(
                "{name} for LLVM {} not found; set UARCH_LLVM_BIN_DIR",
                self.major
            ),
        ))
    }
}
