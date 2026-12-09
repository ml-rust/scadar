//! Store round trips: write samples, then query them through a read-only connection.

use std::time::{Duration, Instant};

use scadar_core::{Quality, TagId};

use super::types::{AggregateSpec, Interpolation, IntervalQuality, MAX_RAW_LIMIT, RawQuery};
use crate::error::{StoreError, StoreResult};
use crate::sqlite::SqliteStore;
use crate::test_support::TempPath;
use crate::traits::{HistorianSample, HistorianStore};

fn sample(tag: u32, t: i64, v: f64) -> HistorianSample {
    HistorianSample {
        tag_id: TagId(tag),
        timestamp_ms: t,
        value: v,
        quality: Quality::Good,
    }
}

fn soon() -> StoreResult<Instant> {
    Instant::now()
        .checked_add(Duration::from_secs(5))
        .ok_or(StoreError::QueryDeadline)
}

/// Writer with tag 1 ramping 0, 10, 20, 30 at 0, 10, 20, 30 ms and a noise tag 2.
fn seeded(path: &TempPath) -> StoreResult<SqliteStore> {
    let mut writer = SqliteStore::open(path.path())?;
    let mut samples: Vec<HistorianSample> = (0..4_i32)
        .map(|i| sample(1, i64::from(i) * 10, f64::from(i) * 10.0))
        .collect();
    samples.push(sample(2, 5, 99.0));
    writer.write_samples(&samples)?;
    Ok(writer)
}

#[test]
fn raw_read_is_half_open_ordered_and_limited() -> StoreResult<()> {
    let path = TempPath::new("hist-raw.db");
    let _writer = seeded(&path)?;
    let reader = SqliteStore::open_read_only(path.path())?;
    let mut query = RawQuery {
        tag_id: TagId(1),
        start_ms: 0,
        end_ms: 30,
        limit: 100,
    };
    let rows = reader.read_raw(&query, soon()?)?;
    let times: Vec<i64> = rows.iter().map(|s| s.timestamp_ms).collect();
    assert_eq!(times, [0, 10, 20]);
    query.limit = 2;
    assert_eq!(reader.read_raw(&query, soon()?)?.len(), 2);
    query.limit = MAX_RAW_LIMIT + 1;
    assert!(matches!(
        reader.read_raw(&query, soon()?),
        Err(StoreError::QueryTooLarge {
            what: "samples",
            ..
        })
    ));
    query.limit = 0;
    assert!(matches!(
        reader.read_raw(&query, soon()?),
        Err(StoreError::InvalidQuery(_))
    ));
    Ok(())
}

#[test]
fn aggregates_use_neighbours_outside_the_window() -> StoreResult<()> {
    let path = TempPath::new("hist-agg.db");
    let _writer = seeded(&path)?;
    let reader = SqliteStore::open_read_only(path.path())?;
    let spec = AggregateSpec {
        start_ms: 5,
        end_ms: 25,
        step_ms: 10,
        interpolation: Interpolation::Linear,
        total_unit_ms: 1_000,
    };
    let rs = reader.read_aggregates(TagId(1), spec, soon()?)?;
    assert_eq!(rs.len(), 2);
    // The ramp is value = t, so [5, 15) averages 10 and [15, 25) averages 20.
    let avgs: Vec<f64> = rs.iter().filter_map(|r| r.average).collect();
    assert_eq!(avgs.len(), 2);
    assert!(
        avgs.iter()
            .zip([10.0, 20.0])
            .all(|(a, b)| (a - b).abs() < 1e-9)
    );
    assert!(rs.iter().all(|r| r.quality == IntervalQuality::Good));
    assert!(rs.iter().all(|r| r.count == 1));
    Ok(())
}

#[test]
fn interpolated_value_and_expired_deadline() -> StoreResult<()> {
    let path = TempPath::new("hist-interp.db");
    let _writer = seeded(&path)?;
    let reader = SqliteStore::open_read_only(path.path())?;
    let v = reader.read_interpolated(TagId(1), 15, Interpolation::Linear, soon()?)?;
    assert!(v.is_some_and(|v| (v.value - 15.0).abs() < 1e-9 && v.quality == Quality::Good));
    let exact = reader.read_interpolated(TagId(1), 20, Interpolation::Step, soon()?)?;
    assert!(exact.is_some_and(|v| (v.value - 20.0).abs() < 1e-9));
    assert_eq!(
        reader.read_interpolated(TagId(1), -1, Interpolation::Step, soon()?)?,
        None
    );
    let past = Instant::now();
    assert!(matches!(
        reader.read_interpolated(TagId(1), 15, Interpolation::Step, past),
        Err(StoreError::QueryDeadline)
    ));
    Ok(())
}
