use std::{fs, io, path::Path, time::Duration};

use qual_harness::outcome::{Engine, Outcome, OutcomeWriter, Status};
use serde_json::{Map, Value, json};

fn metrics(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

fn outcome(status: Status, value: Value) -> Outcome<'static> {
    Outcome {
        engine: Engine::LiburingC,
        case_id: "paced_nop_sqpoll",
        status,
        elapsed: Duration::from_micros(1500),
        metrics: metrics(value),
    }
}

#[test]
fn outcomes_use_the_contract_spelling() -> io::Result<()> {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("outcome_spelling.jsonl");
    let mut writer = OutcomeWriter::create(&path)?;
    writer.append(&outcome(Status::Pass, json!({"p50_ns": 7})))?;
    writer.append(&Outcome {
        engine: Engine::LiburingRs,
        ..outcome(Status::SkippedSingleNuma, json!({"reason": "one node"}))
    })?;
    assert_eq!(
        fs::read_to_string(&path)?,
        concat!(
            r#"{"engine":"liburing-c","case_id":"paced_nop_sqpoll","status":"PASS","#,
            r#""elapsed_ms":1.5,"metrics":{"p50_ns":7}}"#,
            "\n",
            r#"{"engine":"liburing-rs","case_id":"paced_nop_sqpoll","#,
            r#""status":"SKIPPED_SINGLE_NUMA","elapsed_ms":1.5,"metrics":{"reason":"one node"}}"#,
            "\n"
        )
    );
    Ok(())
}

#[test]
fn incomplete_evidence_is_refused() -> io::Result<()> {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("outcome_refused.jsonl");
    let mut writer = OutcomeWriter::create(&path)?;
    for (status, value) in [
        (Status::Pass, json!({"p50_ns": f64::NAN})),
        (Status::Pass, json!({"rounds": [{"rate": f64::INFINITY}]})),
        (Status::Fail, json!({})),
        (Status::Unavailable, json!({"reason": ""})),
    ] {
        assert!(writer.append(&outcome(status, value)).is_err());
    }
    assert_eq!(fs::read_to_string(&path)?, "");
    Ok(())
}
