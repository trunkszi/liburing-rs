//! Builds the C baseline driver and links it against the host's liburing.

fn main() {
    println!("cargo::rerun-if-changed=csrc/liburing_c_driver.c");
    cc::Build::new()
        .file("csrc/liburing_c_driver.c")
        .warnings(true)
        .extra_warnings(true)
        .compile("qual_liburing_c_driver");
    println!("cargo::rustc-link-lib=uring");
}
