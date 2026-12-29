//! Guest results against the arithmetic model.

use xtask::probes::{self, PROBES};

#[test]
fn probes_match_arithmetic_model() {
    for probe in &PROBES {
        let output = probes::guest::run(probe.name, "0000000512").expect("valid guest arguments");
        assert_eq!(output, probe.expected(512), "{}", probe.name);
        assert_ne!(output, probe.expected(511), "{}", probe.name);
    }
}

#[test]
fn guest_rejects_malformed_arguments() {
    let name = PROBES[0].name;
    for iterations in ["512", "0000000000", "00000005x2", "00000000512"] {
        assert!(
            probes::guest::run(name, iterations).is_err(),
            "{iterations}"
        );
    }
    assert!(probes::guest::run("uring_probe_unknown", "0000000512").is_err());
}
