//! Prints the UAPI layout compiled into `liburing` in the format of `abi_oracle_c.c`.
use std::process::ExitCode;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    eprintln!("uapi_oracle_rs does not export the liburing layout yet");
    ExitCode::FAILURE
}
