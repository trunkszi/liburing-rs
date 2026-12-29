//! JSON Lines hand-over from a native probe to the Python ledger.
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
    time::Duration,
};

use serde::Serialize;
use serde_json::{Map, Value};

/// Implementation that a measurement belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Engine {
    LiburingRs,
    LiburingC,
    Epoll,
}

/// Verdict of one case, spelled as in the result contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Pass,
    Fail,
    NegCaught,
    UnsupportedKernelFeature,
    Unavailable,
    SkippedSingleNuma,
}

/// What the probe observed for one case and engine.
#[derive(Clone, Debug)]
pub struct Outcome<'a> {
    pub engine: Engine,
    pub case_id: &'a str,
    pub status: Status,
    pub elapsed: Duration,
    /// Every status except `Pass` and `NegCaught` needs a `reason` string.
    pub metrics: Map<String, Value>,
}

#[derive(Serialize)]
struct Line<'a> {
    engine: Engine,
    case_id: &'a str,
    status: Status,
    elapsed_ms: f64,
    metrics: &'a Map<String, Value>,
}

/// Appends outcomes to a file, one complete line per write.
pub struct OutcomeWriter(File);

fn holds_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(holds_null),
        Value::Object(fields) => fields.values().any(holds_null),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

impl OutcomeWriter {
    /// Creates or truncates the outcome file.
    ///
    /// # Errors
    ///
    /// Returns the file creation error.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        File::create(path).map(Self)
    }

    /// Writes one outcome.
    ///
    /// # Errors
    ///
    /// Returns `InvalidData` for a null metric, which is how `serde_json` stores NaN and infinity,
    /// and for a missing `reason`. Returns the write error otherwise.
    pub fn append(&mut self, outcome: &Outcome<'_>) -> io::Result<()> {
        let invalid = |message| Err(io::Error::new(io::ErrorKind::InvalidData, message));
        if outcome.metrics.values().any(holds_null) {
            return invalid("metrics must be finite and present");
        }
        let explained = outcome
            .metrics
            .get("reason")
            .and_then(Value::as_str)
            .is_some_and(|reason| !reason.is_empty());
        if !matches!(outcome.status, Status::Pass | Status::NegCaught) && !explained {
            return invalid("this status needs a reason");
        }
        let mut line = serde_json::to_vec(&Line {
            engine: outcome.engine,
            case_id: outcome.case_id,
            status: outcome.status,
            elapsed_ms: outcome.elapsed.as_secs_f64() * 1e3,
            metrics: &outcome.metrics,
        })?;
        line.push(b'\n');
        self.0.write_all(&line)
    }
}
