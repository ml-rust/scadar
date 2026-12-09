//! Hand-computed checks of the aggregation math.

use scadar_core::{Quality, TagId};

use super::aggregate::{Aggregator, interpolate_at};
use super::types::{AggregateSpec, Interpolation, IntervalAggregate, IntervalQuality};
use crate::error::{StoreError, StoreResult};
use crate::traits::HistorianSample;

fn s(t: i64, v: f64, quality: Quality) -> HistorianSample {
    HistorianSample {
        tag_id: TagId(1),
        timestamp_ms: t,
        value: v,
        quality,
    }
}

fn g(t: i64, v: f64) -> HistorianSample {
    s(t, v, Quality::Good)
}

fn spec(start_ms: i64, end_ms: i64, step_ms: i64, interpolation: Interpolation) -> AggregateSpec {
    AggregateSpec {
        start_ms,
        end_ms,
        step_ms,
        interpolation,
        total_unit_ms: 1_000,
    }
}

fn run(spec: AggregateSpec, samples: &[HistorianSample]) -> StoreResult<Vec<IntervalAggregate>> {
    let mut agg = Aggregator::new(spec)?;
    for sample in samples {
        agg.push(*sample)?;
    }
    Ok(agg.finish())
}

fn only(spec: AggregateSpec, samples: &[HistorianSample]) -> StoreResult<IntervalAggregate> {
    run(spec, samples)?
        .first()
        .copied()
        .ok_or_else(|| StoreError::InvalidQuery("no interval".into()))
}

fn close(got: Option<f64>, want: f64) -> bool {
    got.is_some_and(|g| (g - want).abs() < 1e-9)
}

#[test]
fn stepped_average_weights_uneven_spacing() -> StoreResult<()> {
    // 10 for 2 ms, then 20 for 8 ms: (20 + 160) / 10 = 18.
    let r = only(
        spec(0, 10, 10, Interpolation::Step),
        &[g(0, 10.0), g(2, 20.0), g(10, 0.0)],
    )?;
    assert!(close(r.average, 18.0), "{r:?}");
    assert!(close(r.total, 0.18), "{r:?}");
    assert_eq!(r.count, 2);
    assert!(close(r.minimum, 10.0) && close(r.maximum, 20.0));
    assert!(close(r.first, 10.0) && close(r.last, 20.0) && close(r.delta, 10.0));
    assert_eq!(r.quality, IntervalQuality::Good);
    assert_eq!(r.duration_bad_ms, 0);
    Ok(())
}

#[test]
fn linear_average_uses_trapezoids_between_vertices() -> StoreResult<()> {
    // (10 + 20) / 2 * 2 + (20 + 0) / 2 * 8 = 30 + 80 = 110 over 10 ms.
    let r = only(
        spec(0, 10, 10, Interpolation::Linear),
        &[g(0, 10.0), g(2, 20.0), g(10, 0.0)],
    )?;
    assert!(close(r.average, 11.0), "{r:?}");
    assert!(close(r.minimum, 0.0) && close(r.maximum, 20.0), "{r:?}");
    Ok(())
}

#[test]
fn sample_before_start_reconstructs_the_left_edge() -> StoreResult<()> {
    let samples = [g(-10, 0.0), g(10, 20.0)];
    let linear = only(spec(0, 10, 10, Interpolation::Linear), &samples)?;
    // 10 at the start rising to 20 at the end.
    assert!(close(linear.average, 15.0), "{linear:?}");
    assert!(close(linear.minimum, 10.0), "{linear:?}");
    assert_eq!(linear.count, 0);
    assert_eq!(linear.first, None);
    assert_eq!(linear.quality, IntervalQuality::Good);
    let step = only(spec(0, 10, 10, Interpolation::Step), &samples)?;
    assert!(close(step.average, 0.0), "{step:?}");
    Ok(())
}

#[test]
fn partial_coverage_is_uncertain() -> StoreResult<()> {
    let r = only(
        spec(0, 10, 10, Interpolation::Linear),
        &[g(0, 5.0), g(4, 5.0)],
    )?;
    assert!(close(r.average, 5.0));
    assert_eq!(r.quality, IntervalQuality::Uncertain);
    assert!((r.percent_good - 40.0).abs() < 1e-9);
    assert_eq!(r.duration_bad_ms, 6);
    Ok(())
}

#[test]
fn bad_samples_are_excluded_and_hold_the_previous_value() -> StoreResult<()> {
    let r = only(
        spec(0, 10, 10, Interpolation::Linear),
        &[g(0, 1.0), s(5, 100.0, Quality::BadCommFailure), g(10, 1.0)],
    )?;
    // Toward a bad sample the good value is held; the bad half counts as bad.
    assert!(close(r.average, 1.0) && close(r.maximum, 1.0), "{r:?}");
    assert_eq!(r.count, 1);
    assert_eq!(r.duration_bad_ms, 5);
    assert_eq!(r.quality, IntervalQuality::Uncertain);
    Ok(())
}

#[test]
fn uncertain_sample_makes_a_full_interval_uncertain() -> StoreResult<()> {
    let r = only(
        spec(0, 10, 10, Interpolation::Step),
        &[g(0, 1.0), s(5, 2.0, Quality::Uncertain), g(10, 1.0)],
    )?;
    assert_eq!(r.duration_bad_ms, 0);
    assert_eq!(r.quality, IntervalQuality::Uncertain);
    Ok(())
}

#[test]
fn empty_interval_is_bad_with_no_values() -> StoreResult<()> {
    let rs = run(
        spec(0, 20, 10, Interpolation::Linear),
        &[g(0, 1.0), g(5, 1.0)],
    )?;
    assert_eq!(rs.len(), 2);
    let empty = rs.get(1).ok_or(StoreError::QueryDeadline)?;
    assert_eq!(empty.quality, IntervalQuality::Bad);
    assert_eq!(
        (empty.average, empty.minimum, empty.total),
        (None, None, None)
    );
    assert_eq!(empty.count, 0);
    assert_eq!(empty.duration_bad_ms, 10);
    assert!(empty.percent_good.abs() < 1e-9);
    Ok(())
}

#[test]
fn one_segment_spreads_across_intervals_and_totalizes() -> StoreResult<()> {
    let mut sp = spec(0, 30, 10, Interpolation::Linear);
    sp.total_unit_ms = 10;
    let rs = run(sp, &[g(0, 0.0), g(30, 30.0)])?;
    let avgs: Vec<Option<f64>> = rs.iter().map(|r| r.average).collect();
    assert!(close(avgs.first().copied().flatten(), 5.0));
    assert!(close(avgs.get(1).copied().flatten(), 15.0));
    assert!(close(avgs.get(2).copied().flatten(), 25.0));
    // Integral 50 over the first interval, in units of 10 ms.
    assert!(close(rs.first().and_then(|r| r.total), 5.0));
    Ok(())
}

#[test]
fn last_interval_is_cut_at_the_window_end() -> StoreResult<()> {
    let rs = run(
        spec(0, 25, 10, Interpolation::Step),
        &[g(0, 1.0), g(30, 1.0)],
    )?;
    assert_eq!(rs.len(), 3);
    let last = rs.get(2).ok_or(StoreError::QueryDeadline)?;
    assert_eq!((last.start_ms, last.end_ms), (20, 25));
    assert_eq!(last.quality, IntervalQuality::Good);
    Ok(())
}

#[test]
fn oversized_and_malformed_windows_are_refused() {
    assert!(matches!(
        Aggregator::new(spec(0, 10_001, 1, Interpolation::Linear)),
        Err(StoreError::QueryTooLarge {
            what: "intervals",
            requested: 10_001,
            ..
        })
    ));
    assert!(Aggregator::new(spec(0, 10_000, 1, Interpolation::Linear)).is_ok());
    assert!(matches!(
        Aggregator::new(spec(10, 10, 1, Interpolation::Linear)),
        Err(StoreError::InvalidQuery(_))
    ));
    assert!(matches!(
        Aggregator::new(spec(0, 10, 0, Interpolation::Linear)),
        Err(StoreError::InvalidQuery(_))
    ));
}

#[test]
fn non_increasing_samples_are_refused() -> StoreResult<()> {
    let mut agg = Aggregator::new(spec(0, 10, 10, Interpolation::Linear))?;
    agg.push(g(5, 1.0))?;
    assert!(matches!(
        agg.push(g(5, 2.0)),
        Err(StoreError::InvalidSample(_))
    ));
    Ok(())
}

#[test]
fn interpolate_at_linear_step_and_edges() {
    let (p, q) = (g(0, 0.0), g(10, 100.0));
    let lin = interpolate_at(Some(&p), Some(&q), 3, Interpolation::Linear);
    assert!(close(lin.map(|v| v.value), 30.0));
    assert_eq!(lin.map(|v| v.quality), Some(Quality::Good));
    let step = interpolate_at(Some(&p), Some(&q), 3, Interpolation::Step);
    assert!(close(step.map(|v| v.value), 0.0));
    let held = interpolate_at(Some(&q), None, 20, Interpolation::Linear);
    assert!(close(held.map(|v| v.value), 100.0));
    assert_eq!(held.map(|v| v.quality), Some(Quality::Uncertain));
    assert_eq!(
        interpolate_at(None, Some(&q), 3, Interpolation::Linear),
        None
    );
    let exact = interpolate_at(Some(&q), None, 10, Interpolation::Linear);
    assert_eq!(exact.map(|v| v.quality), Some(Quality::Good));
    let u = s(10, 100.0, Quality::Uncertain);
    let mixed = interpolate_at(Some(&p), Some(&u), 5, Interpolation::Linear);
    assert_eq!(mixed.map(|v| v.quality), Some(Quality::Uncertain));
}
