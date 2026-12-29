//! Open-loop latency comparison of `liburing`, the C `liburing` and `epoll`.
//!
//! [`pace`] owns the schedule, the clock and the counters. [`stream`], [`handoff`] and [`blocks`]
//! define what one operation is. The engine modules only carry operations out, so a difference
//! between two results comes from the engine.

pub mod blocks;
pub mod c_liburing;
pub mod epoll;
pub mod handoff;
pub mod pace;
pub mod rust_liburing;
pub mod stream;

/// Operations an asynchronous engine keeps in flight. Later ones wait, and their wait is measured.
pub const DEPTH: usize = 64;
