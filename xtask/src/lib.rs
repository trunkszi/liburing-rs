//! Microarchitecture gates for the liburing hot path.
//!
//! [`probes`] exports audited symbols that wrap the public hot-path API of
//! `liburing`. [`tier1`] inspects their generated code without running it, and
//! [`tier2`] measures them in gem5 and on the host PMU. Codegen audits build
//! this library without the `gates` feature, so only the probes are compiled.
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod probes;

#[cfg(feature = "gates")]
mod build;
#[cfg(feature = "gates")]
pub mod cli;
#[cfg(feature = "gates")]
pub mod tier1;
#[cfg(feature = "gates")]
pub mod tier2;

#[cfg(feature = "gates")]
pub use uarch_audit::{Error, Result};

#[cfg(feature = "gates")]
fn failure(gate: &str, detail: impl std::fmt::Display) -> Error {
    Error::Gate(format!("[{gate}] {detail}"))
}
