//! Loom models of the ordering protocols between the runtime and the kernel.
//!
//! The models restate each protocol with Loom atomics. They do not instrument `liburing` itself.
