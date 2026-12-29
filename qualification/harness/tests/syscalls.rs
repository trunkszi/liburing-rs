//! Runs this test binary again with the interposer preloaded, as a Rust runtime under test would
//! be.
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use qual_harness::syscalls::SyscallWindow;

const CHILD: &str = "QUAL_TEST_CHILD";

fn setup_ring() -> io::Result<()> {
    let mut params = [0_u32; 30];
    // SAFETY: The zeroed array has the 120 bytes of io_uring_params and outlives the call.
    let ring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4, params.as_mut_ptr()) };
    if ring < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The descriptor is owned here and not used again.
    unsafe { libc::close(ring as i32) };
    Ok(())
}

fn build_interposer() -> io::Result<PathBuf> {
    let library = Path::new(env!("CARGO_TARGET_TMPDIR")).join("libqual_interposer.so");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../stress/csrc/interposer.c");
    let status = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(source)
        .arg("-o")
        .arg(&library)
        .status()?;
    assert!(status.success());
    Ok(library)
}

fn run_child(test: &str, settings: &[(&str, &Path)]) -> io::Result<Output> {
    Command::new(env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, "1")
        .env("LD_PRELOAD", build_interposer()?)
        .envs(settings.iter().copied())
        .output()
}

#[test]
fn window_excludes_setup_and_teardown() -> io::Result<()> {
    if env::var_os(CHILD).is_some() {
        setup_ring()?;
        let window = SyscallWindow::open()?;
        setup_ring()?;
        setup_ring()?;
        drop(window);
        return setup_ring();
    }
    let counts = Path::new(env!("CARGO_TARGET_TMPDIR")).join("window_counts.json");
    let output = run_child(
        "window_excludes_setup_and_teardown",
        &[("QUAL_SYSCALL_COUNT_FILE", &counts)],
    )?;
    assert!(output.status.success(), "{output:?}");
    let counts = fs::read_to_string(counts)?;
    assert!(counts.contains(r#""io_uring_setup": 2,"#), "{counts}");
    Ok(())
}

#[test]
fn injected_error_reaches_libc_syscall() -> io::Result<()> {
    if env::var_os(CHILD).is_some() {
        let error = setup_ring().err().and_then(|error| error.raw_os_error());
        assert_eq!(error, Some(libc::ENOMEM));
        return setup_ring();
    }
    let hits = Path::new(env!("CARGO_TARGET_TMPDIR")).join("injection_hits.txt");
    let output = run_child(
        "injected_error_reaches_libc_syscall",
        &[
            ("QUAL_INJECT_OP", Path::new("io_uring_setup")),
            ("QUAL_INJECT_AT", Path::new("1")),
            ("QUAL_INJECT_ERRNO", Path::new("12")),
            ("QUAL_INJECT_HIT_FILE", &hits),
        ],
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(hits)?, "hits=1\n");
    Ok(())
}

#[test]
fn window_needs_an_active_interposer() -> io::Result<()> {
    if env::var_os(CHILD).is_some() {
        assert!(SyscallWindow::open().is_err());
        return setup_ring();
    }
    assert!(SyscallWindow::open().is_err());
    let output = run_child("window_needs_an_active_interposer", &[])?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}
