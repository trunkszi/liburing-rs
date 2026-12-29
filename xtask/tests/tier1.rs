//! Violations that each static gate must report.

use std::path::PathBuf;

use xtask::{
    probes::{Probe, find},
    tier1::{
        mca,
        object::{Object, check_abi, check_ir},
        syntax,
    },
};

const VALUE: &str = "uring_probe_id_subsystem";
const MASKED: &str = "uring_probe_id_payload";
const GUARDED: &str = "uring_probe_slab_cycle";

fn probe(name: &str) -> &'static Probe {
    find(name).expect("known probe")
}

/// Renders instructions the way `llvm-objdump -d -r` prints one section.
fn object(name: &str, instructions: &[&str]) -> Object {
    let mut dump = format!("Disassembly of section .text.{name}:\n\n0000000000000000 <{name}>:\n");
    for (address, text) in instructions.iter().enumerate() {
        dump.push_str(&format!("{address:8x}:      \t{text}\n"));
    }
    Object::from_dumps(dump, String::new(), "")
}

fn symbols(name: &str, section: &str) -> Object {
    let table = format!(
        "Symbols [\n  Symbol {{\n    Name: {name} (7)\n    Type: Function (0x2)\n    Section: \
         {section} (0x4)\n  }}\n]\n"
    );
    Object::from_dumps(String::new(), String::new(), &table)
}

fn definition(signature: &str, body: &str) -> String {
    format!("; module\ndefine {signature} {{\nstart:\n{body}\n  ret i8 0\n}}\n")
}

#[test]
fn register_only_leaf_passes() {
    let object = object(VALUE, &["mov\trax, rdi", "shr\trax, 0x38", "ret"]);
    object
        .check_instructions(probe(VALUE), "x86-64")
        .expect("clean body");
}

#[test]
fn forbidden_instructions_are_rejected() {
    let jump = format!("jne\t0x7 <{VALUE}+0x7>");
    for (instruction, reason) in [
        ("div\trcx", "division"),
        ("idiv\tecx", "division"),
        ("movabs\trax, 0xffffffffffffff", "64-bit immediate"),
        ("call\t0x9 <other>", "call"),
        ("call\tqword ptr [rip]", "call"),
        ("jmp\t0x9 <other>", "tail jump"),
        ("push\trbx", "spill"),
        ("mov\trax, qword ptr [rsp + 0x8]", "stack"),
        ("ud2", "trap"),
        (jump.as_str(), "conditional jumps"),
    ] {
        let error = object(VALUE, &[instruction, "ret"])
            .check_instructions(probe(VALUE), "x86-64")
            .expect_err(instruction);
        assert!(error.to_string().contains(reason), "{instruction}: {error}");
    }
}

#[test]
fn external_relocation_is_rejected() {
    let object = object(
        VALUE,
        &[
            "mov\trax, qword ptr [rip]",
            "R_X86_64_GOTPCREL\tcounter-0x4",
            "ret",
        ],
    );
    let error = object
        .check_instructions(probe(VALUE), "x86-64")
        .expect_err("reads a global");
    assert!(error.to_string().contains("external reference"), "{error}");
}

#[test]
fn payload_mask_needs_bmi2_level() {
    let object = object(
        MASKED,
        &["movabs\trax, 0xffffffffffffff", "and\trax, rdi", "ret"],
    );
    object
        .check_instructions(probe(MASKED), "x86-64")
        .expect("no bzhi at the baseline");
    object
        .check_instructions(probe(MASKED), "x86-64-v3")
        .expect_err("bzhi is available");
}

#[test]
fn inlined_cold_function_is_rejected() {
    let object = symbols("_ZN8liburing11cold_submit17h0E", ".text.unlikely.x");
    let expected =
        |names: &[&str]| -> Vec<String> { names.iter().map(ToString::to_string).collect() };
    assert_eq!(
        object
            .check_cold_sections(&expected(&["cold_submit"]))
            .expect("placed out of line"),
        1
    );
    let error = object
        .check_cold_sections(&expected(&["cold_submit", "cold_wait"]))
        .expect_err("no symbol left");
    assert!(error.to_string().contains("cold_wait"), "{error}");
}

#[test]
fn cold_functions_are_listed_from_source() {
    let text = "
/// Builds an error.
#[cold_sink]
pub fn cold_marked() {}
pub fn cold_unmarked() {}
fn probe_cold_nested() {}
fn scold_other() {}
#[test]
// Not production code.
fn cold_test() {}
";
    assert_eq!(
        syntax::cold_functions(&source("cold_names", text)).expect("scan"),
        ["cold_marked", "cold_unmarked", "probe_cold_nested"]
    );
}

#[test]
fn misplaced_sections_are_rejected() {
    symbols(VALUE, &format!(".text.{VALUE}"))
        .check_hot_section(VALUE)
        .expect("hot section");
    symbols(VALUE, &format!(".text.unlikely.{VALUE}"))
        .check_hot_section(VALUE)
        .expect_err("cold section");
    symbols("cold_path_fn", ".text.unlikely.cold_path_fn")
        .check_cold_sections(&[])
        .expect("cold section");
    symbols("cold_path_fn", ".text.cold_path_fn")
        .check_cold_sections(&[])
        .expect_err("hot section");
    symbols(VALUE, ".text")
        .check_cold_sections(&[])
        .expect_err("nothing to check");
}

#[test]
fn symbol_size_budget_is_enforced() {
    let sized = |rows: &str| {
        Object::from_dumps(String::new(), rows.to_owned(), "").check_size(probe(VALUE))
    };
    assert_eq!(
        sized(&format!("{VALUE} T 0 8\n")).expect("within budget"),
        8
    );
    for rows in [
        String::new(),
        format!("{VALUE} T 0 0\n"),
        format!("{VALUE} T 0 400\n"),
        format!("{VALUE} T 0 8\n{VALUE} T 0 8\n"),
    ] {
        sized(&rows).expect_err(&rows);
    }
}

#[test]
fn memory_passing_signature_is_rejected() {
    let personality = format!("i8 @{VALUE}(i64 %id) personality ptr @rust_eh_personality");
    check_abi(&definition(&personality, ""), probe(VALUE)).expect("the personality is no argument");
    for signature in [
        format!("void @{VALUE}(ptr sret([16 x i8]) %out, i64 %id)"),
        format!("i8 @{VALUE}(ptr dereferenceable(16) %id)"),
        "i8 @another(i64 %id)".to_owned(),
    ] {
        check_abi(&definition(&signature, ""), probe(VALUE)).expect_err(&signature);
    }
}

#[test]
fn costly_ir_is_rejected() {
    let signature = format!("i8 @{VALUE}(i64 %id)");
    for body in [
        "  %q = udiv i64 %id, %n",
        "  %q = srem i64 %id, 7",
        "  %q = tail call i64 @helper(i64 %id)",
        "  br i1 %flag, label %a, label %b",
    ] {
        check_ir(&definition(&signature, body), probe(VALUE)).expect_err(body);
    }
    let intrinsic = "  %q = tail call i64 @llvm.umin.i64(i64 %id, i64 7)";
    check_ir(&definition(&signature, intrinsic), probe(VALUE)).expect("intrinsics lower inline");
}

#[test]
fn lost_guard_weights_are_rejected() {
    let signature = format!("i8 @{GUARDED}(ptr %slab)");
    let guards = ["%x", "%y", "%z"]
        .map(|flag| format!("  br i1 {flag}, label %a, label %b, !prof !10"))
        .join("\n");
    let ir = |weights: &str| {
        format!(
            "{}!10 = !{{!\"branch_weights\", {weights}}}\n",
            definition(&signature, &guards)
        )
    };
    check_ir(&ir("!\"expected\", i32 2000, i32 1"), probe(GUARDED)).expect("weighted guards");
    check_ir(&ir("i32 1, i32 1"), probe(GUARDED)).expect_err("even odds carry no direction");
    let one_lost = ir("!\"expected\", i32 2000, i32 1").replacen(", !prof !10", "", 1);
    check_ir(&one_lost, probe(GUARDED)).expect_err("one guard lost its weights");
}

#[test]
fn throughput_budget_is_enforced() {
    let report =
        |cycles: &str| format!("[0] Code Region - {VALUE}\n\nBlock RThroughput: {cycles}\n");
    assert_eq!(
        mca::check_report(&report("0.5"), probe(VALUE)).expect("within budget"),
        0.5
    );
    for text in [
        report("40.0"),
        report("nan"),
        report("0.0"),
        String::new(),
        report("0.5").repeat(2),
    ] {
        mca::check_report(&text, probe(VALUE)).expect_err(&text);
    }
}

fn source(name: &str, text: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&directory).expect("create fixture directory");
    std::fs::write(directory.join("lib.rs"), text).expect("write fixture");
    directory
}

#[test]
fn banned_syntax_is_reported() {
    for (name, text) in [
        ("unwrap", "fn f(x: Option<u8>) -> u8 { x.unwrap() }"),
        ("expect", "fn f(x: Option<u8>) -> u8 { x.expect(\"set\") }"),
        (
            "unwrap_path",
            "fn f(x: Option<u8>) -> Option<u8> { Some(x).map(Option::unwrap) }",
        ),
        (
            "unwrap_macro",
            "fn f(x: Option<u8>) { assert_eq!(x.unwrap(), 1); }",
        ),
        (
            "target_feature",
            "#[target_feature(enable = \"avx2\")]\nfn f() {}",
        ),
        (
            "target_feature_cfg",
            "#[cfg_attr(feature = \"simd\", target_feature(enable = \"avx2\"))]\nfn f() {}",
        ),
        (
            "prefetchw",
            "fn f(p: *const u8) { unsafe { prefetchw(p) } }",
        ),
        (
            "prefetch_write",
            "fn f(p: &Pool) { p.prefetch::<PrefetchWrite>(0) }",
        ),
        ("asm", "fn f() { unsafe { core::arch::asm!(\"nop\") } }"),
        ("bare_asm", "fn f() { unsafe { asm!(\"nop\") } }"),
    ] {
        syntax::check(&source(name, text)).expect_err(name);
    }
}

#[test]
fn permitted_syntax_passes() {
    let text = r#"
//! Never call unwrap() or asm!() here.
#[expect(dead_code, reason = "prefetchw is only text")]
#[cfg(target_feature = "avx2")]
fn f(x: Option<u8>) -> u8 { x.unwrap_or(0) }
"#;
    assert_eq!(
        syntax::check(&source("permitted", text)).expect("clean source"),
        1
    );
}

#[test]
fn missing_sources_are_an_error() {
    let empty = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("empty");
    std::fs::create_dir_all(&empty).expect("create empty directory");
    syntax::check(&empty).expect_err("nothing was scanned");
}
