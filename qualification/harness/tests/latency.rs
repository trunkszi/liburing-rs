use std::{io, time::Duration};

use qual_harness::latency::LatencyRecorder;

#[test]
fn percentiles_follow_the_nearest_rank() -> io::Result<()> {
    let mut recorder = LatencyRecorder::new()?;
    for value in (1..=10_000).rev() {
        recorder.record(value * 100);
    }
    let summary = recorder.summary(Duration::from_secs(2))?;
    for (measured, exact) in [
        (summary.p50_ns, 500_000_u64),
        (summary.p99_ns, 990_000),
        (summary.p999_ns, 999_000),
        (summary.p9999_ns, 999_900),
    ] {
        assert!(
            measured.abs_diff(exact) * 1000 <= exact,
            "{measured} {exact}"
        );
    }
    assert_eq!(summary.max_ns, 1_000_000);
    assert_eq!(summary.throughput_ops_s, 5_000.0);
    Ok(())
}

#[test]
fn merged_rounds_keep_every_sample() -> io::Result<()> {
    let mut total = LatencyRecorder::new()?;
    let mut round = LatencyRecorder::new()?;
    total.record(100);
    round.record(7_777);
    total.merge(&round)?;
    let summary = total.summary(Duration::from_secs(1))?;
    assert_eq!((summary.p50_ns, summary.max_ns), (100, 7_777));
    assert_eq!(summary.throughput_ops_s, 2.0);
    Ok(())
}

#[test]
fn meaningless_distributions_are_refused() -> io::Result<()> {
    let mut recorder = LatencyRecorder::new()?;
    assert!(recorder.summary(Duration::from_secs(1)).is_err());
    recorder.record(1);
    assert!(recorder.summary(Duration::ZERO).is_err());
    recorder.record(60_000_000_001);
    assert!(recorder.summary(Duration::from_secs(1)).is_err());
    Ok(())
}
