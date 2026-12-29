//! Latency distribution of an open-loop run.
use std::{io, time::Duration};

use hdrhistogram::Histogram;
use serde::Serialize;

const HIGHEST_NS: u64 = 60_000_000_000;
const SIGNIFICANT_DIGITS: u8 = 3;

/// Records latencies from 1 ns to 60 s within 0.1%, without allocating after construction.
///
/// Measure from the intended start of each operation, not from its submission; otherwise a stall
/// hides the delay of every operation that queued behind it.
pub struct LatencyRecorder {
    histogram: Histogram<u64>,
    max_ns: u64,
}

/// Percentiles and rate under the metric names of the result contract.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct LatencySummary {
    pub p50_ns: u64,
    pub p99_ns: u64,
    pub p999_ns: u64,
    pub p9999_ns: u64,
    pub max_ns: u64,
    pub throughput_ops_s: f64,
}

impl LatencyRecorder {
    /// Allocates the fixed bucket array.
    ///
    /// # Errors
    ///
    /// Returns an error when the histogram refuses its bounds.
    pub fn new() -> io::Result<Self> {
        let histogram = Histogram::new_with_bounds(1, HIGHEST_NS, SIGNIFICANT_DIGITS)
            .map_err(io::Error::other)?;
        Ok(Self {
            histogram,
            max_ns: 0,
        })
    }

    /// Records one latency. Values beyond 60 s are kept in the maximum and fail the summary.
    pub fn record(&mut self, latency_ns: u64) {
        self.histogram.saturating_record(latency_ns);
        self.max_ns = self.max_ns.max(latency_ns);
    }

    /// Adds the samples of another round.
    ///
    /// # Errors
    ///
    /// Returns an error when the bucket layouts differ.
    pub fn merge(&mut self, other: &Self) -> io::Result<()> {
        self.histogram
            .add(&other.histogram)
            .map_err(io::Error::other)?;
        self.max_ns = self.max_ns.max(other.max_ns);
        Ok(())
    }

    /// Summarizes the samples completed during `elapsed`.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty recorder, a zero duration, or a latency beyond the range,
    /// because the percentiles would be meaningless.
    pub fn summary(&self, elapsed: Duration) -> io::Result<LatencySummary> {
        if self.histogram.is_empty() || elapsed.is_zero() {
            return Err(io::Error::other("no latency samples"));
        }
        if self.max_ns > HIGHEST_NS {
            return Err(io::Error::other(format!(
                "latency of {} ns exceeds the recorder range",
                self.max_ns
            )));
        }
        // The bucket boundary can lie just above the largest sample.
        let at = |quantile| self.histogram.value_at_quantile(quantile).min(self.max_ns);
        Ok(LatencySummary {
            p50_ns: at(0.5),
            p99_ns: at(0.99),
            p999_ns: at(0.999),
            p9999_ns: at(0.9999),
            max_ns: self.max_ns,
            throughput_ops_s: self.histogram.len() as f64 / elapsed.as_secs_f64(),
        })
    }
}
