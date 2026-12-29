//! Compile-time acceptance and diagnostics of the payload codec derive.

#[test]
fn payload_ui_contracts_hold() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/ui/pass/payload_*.rs");
    cases.compile_fail("tests/ui/fail/payload_*.rs");
}
