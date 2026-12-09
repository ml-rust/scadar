use super::*;
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::TagId;

const GOOD: Quality = Quality::Good;

fn totalizer() -> RuntimeTotalizer {
    RuntimeTotalizer::new(TagId(7))
}

#[test]
fn first_sample_is_baseline_only() -> CoreResult<()> {
    let mut rt = totalizer();
    let update = rt.update(true, GOOD, 1_000)?;
    assert_eq!(update, RuntimeUpdate::default());
    assert_eq!(rt.state().start_count, 0);
    assert_eq!(rt.state().total_run_ms, 0);
    assert_eq!(rt.state().last_running, Some(true));
    Ok(())
}

#[test]
fn accumulates_running_time_with_zero_order_hold() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(true, GOOD, 0)?;
    assert_eq!(rt.update(true, GOOD, 1_000)?.credited_ms, 1_000);
    assert_eq!(rt.update(false, GOOD, 2_500)?.credited_ms, 1_500);
    assert_eq!(rt.update(false, GOOD, 4_000)?.credited_ms, 0);
    assert_eq!(rt.state().total_run_ms, 2_500);
    Ok(())
}

#[test]
fn counts_start_and_stop_edges() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(false, GOOD, 0)?;
    let start = rt.update(true, GOOD, 100)?;
    assert!(start.started && !start.stopped);
    let stop = rt.update(false, GOOD, 300)?;
    assert!(stop.stopped && !stop.started);
    let state = rt.state();
    assert_eq!(state.start_count, 1);
    assert_eq!(state.last_start_ms, Some(100));
    assert_eq!(state.last_stop_ms, Some(300));
    assert_eq!(state.total_run_ms, 200);
    Ok(())
}

#[test]
fn rapid_toggles_count_half_as_starts() -> CoreResult<()> {
    let mut rt = totalizer();
    let n: u64 = 100;
    for i in 0..n {
        let ts = i64::try_from(i).map_err(|e| CoreError::Serialization(e.to_string()))?;
        rt.update(i % 2 == 1, GOOD, ts)?;
    }
    assert_eq!(rt.state().start_count, n / 2);
    assert_eq!(rt.state().total_run_ms, n / 2 - 1);
    Ok(())
}

#[test]
fn bad_and_stale_spans_are_excluded_and_frozen() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(true, GOOD, 0)?;
    let bad = rt.update(false, Quality::BadCommFailure, 1_000)?;
    assert_eq!(bad.credited_ms, 1_000);
    assert!(bad.frozen && !bad.stopped);
    assert_eq!(rt.state().last_running, Some(true));
    assert_eq!(rt.state().frozen_since_ms, Some(1_000));

    let stale = rt.update(false, Quality::Stale, 3_000)?;
    assert_eq!(stale.excluded_ms, 2_000);
    assert_eq!(stale.credited_ms, 0);
    assert_eq!(rt.state().frozen_since_ms, Some(1_000));

    let recovered = rt.update(false, GOOD, 4_000)?;
    assert_eq!(recovered.excluded_ms, 1_000);
    assert!(recovered.stopped && !recovered.frozen);
    let state = rt.state();
    assert_eq!(state.total_run_ms, 1_000);
    assert_eq!(state.excluded_ms, 3_000);
    assert!(!state.frozen);
    assert_eq!(state.frozen_since_ms, None);
    Ok(())
}

#[test]
fn edge_across_bad_gap_counts_against_last_good_state() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(false, GOOD, 0)?;
    rt.update(true, Quality::BadSensorFailure, 100)?;
    assert_eq!(rt.state().start_count, 0);
    let recovered = rt.update(true, GOOD, 200)?;
    assert!(recovered.started);
    assert_eq!(rt.state().start_count, 1);
    Ok(())
}

#[test]
fn regression_is_rejected_and_state_unchanged() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(true, GOOD, 1_000)?;
    rt.update(true, GOOD, 2_000)?;
    let before = rt.clone();
    let result = rt.update(false, GOOD, 1_999);
    assert!(matches!(
        result,
        Err(CoreError::NonMonotonicTimestamp {
            previous_ms: 2_000,
            found_ms: 1_999
        })
    ));
    assert_eq!(rt, before);
    Ok(())
}

#[test]
fn equal_timestamp_adds_nothing() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(true, GOOD, 1_000)?;
    let update = rt.update(true, GOOD, 1_000)?;
    assert_eq!(update.credited_ms, 0);
    assert_eq!(rt.state().total_run_ms, 0);
    Ok(())
}

#[test]
fn serde_roundtrip_continues_identically() -> CoreResult<()> {
    let mut live = totalizer();
    live.update(false, GOOD, 0)?;
    live.update(true, GOOD, 500)?;
    let json =
        serde_json::to_string(live.state()).map_err(|e| CoreError::Serialization(e.to_string()))?;
    let state: RuntimeState =
        serde_json::from_str(&json).map_err(|e| CoreError::Serialization(e.to_string()))?;
    let mut restored = RuntimeTotalizer::from_state(state)?;
    assert_eq!(restored, live);

    for (running, ts) in [(true, 900), (false, 1_400), (true, 2_000)] {
        assert_eq!(
            restored.update(running, GOOD, ts)?,
            live.update(running, GOOD, ts)?
        );
    }
    assert_eq!(restored, live);
    Ok(())
}

#[test]
fn resume_excludes_downtime() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(true, GOOD, 0)?;
    rt.update(true, GOOD, 1_000)?;
    let mut restored = RuntimeTotalizer::from_state(rt.state().clone())?;
    assert_eq!(restored.resume(61_000)?, 60_000);
    assert!(restored.state().frozen);

    let update = restored.update(true, GOOD, 62_000)?;
    assert_eq!(update.credited_ms, 0);
    assert_eq!(update.excluded_ms, 1_000);
    assert!(!update.started);
    restored.update(true, GOOD, 63_000)?;
    let state = restored.state();
    assert_eq!(state.total_run_ms, 2_000);
    assert_eq!(state.excluded_ms, 61_000);

    let mut fresh = totalizer();
    assert_eq!(fresh.resume(5_000)?, 0);
    assert!(matches!(
        restored.resume(1),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    Ok(())
}

#[test]
fn rejects_unknown_schema_version() {
    let mut state = totalizer().state().clone();
    state.schema_version = 2;
    assert!(matches!(
        RuntimeTotalizer::from_state(state),
        Err(CoreError::UnsupportedRuntimeSchemaVersion {
            expected: 1,
            found: 2
        })
    ));
}

#[test]
fn snapshot_delta_and_regression() -> CoreResult<()> {
    let mut rt = totalizer();
    rt.update(false, GOOD, 0)?;
    let shift_a = rt.snapshot("shift-a", 0);
    rt.update(true, GOOD, 1_000)?;
    rt.update(false, GOOD, 4_000)?;
    let shift_b = rt.snapshot("shift-b", 5_000);

    let delta = shift_b.delta_since(&shift_a)?;
    assert_eq!(delta.run_ms, 3_000);
    assert_eq!(delta.starts, 1);
    assert_eq!(delta.span_ms, 5_000);
    assert_eq!(delta.from_label, "shift-a");

    let mut regressed = shift_b.clone();
    regressed.at_ms = 6_000;
    regressed.start_count = 0;
    assert!(matches!(
        regressed.delta_since(&shift_b),
        Err(CoreError::CounterRegression {
            counter: "start_count",
            earlier: 1,
            later: 0
        })
    ));
    assert!(matches!(
        shift_a.delta_since(&shift_b),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    let other = RuntimeTotalizer::new(TagId(8)).snapshot("x", 6_000);
    assert!(matches!(
        other.delta_since(&shift_a),
        Err(CoreError::RuntimeTagMismatch {
            expected: 7,
            found: 8
        })
    ));
    Ok(())
}

#[test]
fn counters_and_spans_saturate() -> CoreResult<()> {
    let mut state = totalizer().state().clone();
    state.total_run_ms = u64::MAX - 1;
    state.start_count = u64::MAX;
    state.last_running = Some(false);
    state.last_sample_ms = Some(i64::MIN);
    let mut rt = RuntimeTotalizer::from_state(state)?;
    let update = rt.update(true, GOOD, i64::MAX)?;
    assert!(update.started);
    assert_eq!(rt.state().start_count, u64::MAX);
    rt.update(true, GOOD, i64::MAX)?;
    assert_eq!(rt.state().total_run_ms, u64::MAX - 1);

    let mut state = rt.state().clone();
    state.last_sample_ms = Some(0);
    let mut rt = RuntimeTotalizer::from_state(state)?;
    rt.update(true, GOOD, i64::MAX)?;
    assert_eq!(rt.state().total_run_ms, u64::MAX);
    Ok(())
}
