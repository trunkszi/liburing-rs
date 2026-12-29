//! Measurements that the simulation and PMU gates must reject.

use uarch_audit::gem5_stats::{Gem5Counters, Gem5Point};
use xtask::{
    probes::PROBES,
    tier2::{
        gem5::{loop_block, verify_budgets},
        pmu::{measure, parse_report},
    },
};

type Mutation = fn(&mut [Gem5Point; 3]);

/// Builds a run costing ten cycles and twenty instructions per operation.
fn point(operations: u64) -> Gem5Point {
    let n = operations as f64;
    Gem5Point {
        operations,
        counters: Gem5Counters {
            num_cycles: 10.0 * n + 40.0,
            committed_insts: 20.0 * n + 90.0,
            committed_ops: 30.0 * n + 120.0,
            renamed_insts: 30.0 * n + 150.0,
            rename_squash_cycles: 10.0,
            commit_squashed_insts: 200.0,
            has_mem_order: true,
            has_rename_slots: true,
            has_structure: true,
            cpu_prefix: "system.cpu".to_owned(),
            ..Gem5Counters::default()
        },
    }
}

fn verdict(edit: impl FnOnce(&mut [Gem5Point; 3])) -> Result<String, String> {
    let mut points = [512, 2560, 4608].map(point);
    edit(&mut points);
    verify_budgets(&points, &PROBES[0], 8).map_err(|error| error.to_string())
}

#[test]
fn linear_simulation_passes() {
    assert!(
        verdict(|_| {})
            .expect("linear")
            .starts_with("10.00 cycles/op, 20.00 insts/op")
    );
}

#[test]
fn simulation_budget_violations_are_rejected() {
    let cases: [(&str, Mutation); 6] = [
        ("cycles per interval drift", |points| {
            points[2].counters.num_cycles *= 1.05
        }),
        ("instructions per interval drift", |points| {
            points[2].counters.committed_insts *= 1.05
        }),
        ("memory-order violations", |points| {
            points[2].counters.mem_order_violations = 1.0
        }),
        ("mispredicts/op", |points| {
            points[2].counters.branch_mispredicts = 11.0
        }),
        ("no memory-order counter", |points| {
            points[0].counters.has_mem_order = false
        }),
        ("no misprediction counter", |points| {
            for point in points {
                point.counters.has_structure = false;
            }
        }),
    ];
    for (reason, edit) in cases {
        let error = verdict(edit).expect_err(reason);
        assert!(error.contains(reason), "{reason}: {error}");
    }
}

#[test]
fn only_edge_jitter_is_absorbed() {
    verdict(|points| points[2].counters.commit_squashed_insts = 20.0).expect("one exit squash");
    verdict(|points| points[0].counters.commit_squashed_insts = 2000.0)
        .expect_err("beyond one reorder buffer");
    verdict(|points| points[0].counters.rename_squash_cycles = 200.0)
        .expect_err("beyond edge stalls");
}

#[test]
fn statistics_need_both_blocks() {
    let block = "---------- Begin Simulation Statistics ----------\nsystem.cpu.numCycles \
                 7\n---------- End Simulation Statistics   ----------";
    let measured = loop_block(&format!("{block}\n{}\n", block.replace('7', "9")))
        .expect("two blocks")
        .to_owned();
    assert!(measured.contains("numCycles 7") && !measured.contains("numCycles 9"));
    for text in [
        String::new(),
        block.to_owned(),
        format!("{block}\n{block}\n{block}\n"),
    ] {
        loop_block(&text).expect_err(&text);
    }
}

const REPORT: &str = "\
CORE METRICS
Metric,System (Aggregated)
Retired Instructions,17000.00
Cycles Not in Halt,6000.00
Retired Branches Mispredicted (pti),0.10
SMT_Disp_contention,5.00
Frontend_Bound,19.00
Bad_Speculation,0.00
Backend_Bound,38.00
Retiring,38.00
Retiring.Fastpath,37.00
";

#[test]
fn sibling_slots_are_excluded() {
    let core = parse_report(REPORT, 1000).expect("quiet core");
    assert_eq!(core.insts_per_op, 17.0);
    assert!((core.slots.retiring - 40.0).abs() < 1e-9, "{core:?}");
    core.check_budgets().expect("within budgets");
}

#[test]
fn unusable_pmu_reports_are_rejected() {
    for (from, to, reason) in [
        ("Retiring,38.00", "", "no Retiring"),
        (
            "Instructions,17000.00",
            "Instructions,0.00",
            "0 instructions",
        ),
        ("Halt,6000.00", "Halt,nan", "no Cycles Not in Halt"),
        ("contention,5.00", "contention,30.00", "sibling thread"),
        ("Backend_Bound,38.00", "Backend_Bound,20.00", "TMA"),
    ] {
        let error = parse_report(&REPORT.replace(from, to), 1000).expect_err(reason);
        assert!(error.to_string().contains(reason), "{reason}: {error}");
    }
    parse_report("", 1000).expect_err("empty report");
}

#[test]
fn pmu_budget_violations_are_rejected() {
    let missing = REPORT.replace("(pti),0.10", "(pti),0.90");
    let speculative = REPORT
        .replace("Bad_Speculation,0.00", "Bad_Speculation,9.00")
        .replace("Retiring,38", "Retiring,29");
    for (text, reason) in [(missing, "branch misses/op"), (speculative, "TMA budget")] {
        let core = parse_report(&text, 1000).expect("consistent report");
        let error = core.check_budgets().expect_err(reason);
        assert!(error.to_string().contains(reason), "{reason}: {error}");
    }
}

#[test]
fn failed_attempts_are_logged() {
    let run = |failures: u32| {
        let (mut core, mut calls, mut log) = (10, 0, Vec::new());
        let result = measure(
            "probe",
            || {
                core += 1;
                Ok(core)
            },
            |_| {
                calls += 1;
                if calls <= failures {
                    Err(xtask::Error::Gate(format!("[pmu] reason {calls}")))
                } else {
                    Ok(calls)
                }
            },
            &mut log,
        );
        (result, String::from_utf8(log).expect("text log"))
    };
    let (result, log) = run(2);
    assert_eq!(result.expect("third attempt is clean"), (13, 3));
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        [
            "pmu core 11 probe: attempt 1/3 failed: [pmu] reason 1",
            "pmu core 12 probe: attempt 2/3 failed: [pmu] reason 2",
        ]
    );
    let (result, log) = run(3);
    let error = result.expect_err("every attempt failed").to_string();
    assert!(
        error.contains("core 13 probe: attempt 3/3 failed") && error.contains("reason 3"),
        "{error}"
    );
    assert_eq!(log.lines().count(), 2);
}
