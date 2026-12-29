//! Compile-time acceptance and diagnostics of subsystem declarations.

#[test]
fn subsystem_ui_contracts_hold() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/ui/pass/subsystems_*.rs");
    cases.compile_fail("tests/ui/fail/subsystems_*.rs");
}
