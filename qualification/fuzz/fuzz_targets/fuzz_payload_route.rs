//! Operation identifiers, payload codecs and subsystem routing.
#![no_main]
#![feature(cfg_sanitize)]

use libfuzzer_sys::fuzz_target;

// AddressSanitizer must own the heap to see invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fuzz_target!(|_input: &[u8]| {});
