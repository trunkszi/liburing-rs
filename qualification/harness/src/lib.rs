//! Measurement and evidence primitives shared by the qualification probes.
//!
//! A probe reports what only it can know, one [`outcome::Outcome`] per case. The Python ledger adds
//! the command, log, host and commit, so a probe cannot claim evidence it does not have.
//! Instruments that would read zero when they are not wired up, such as [`alloc::AllocationWindow`]
//! and [`syscalls::SyscallWindow`], fail to open instead.

pub mod alloc;
pub mod cpu;
pub mod frame;
pub mod latency;
pub mod outcome;
pub mod resources;
pub mod syscalls;
