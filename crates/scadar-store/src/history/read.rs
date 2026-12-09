//! Bounded historian reads on [`SqliteStore`]; the math lives in [`super::aggregate`].

use std::time::Instant;

use rusqlite::{Statement, params};
use scadar_core::{Quality, TagId};

use super::aggregate::{Aggregator, interpolate_at};
use super::types::{
    AggregateSpec, InterpolatedValue, Interpolation, IntervalAggregate, MAX_RAW_LIMIT, RawQuery,
    window_span,
};
use crate::error::{StoreError, StoreResult};
use crate::sqlite::{SqliteStore, quality_code};
use crate::traits::HistorianSample;

/// Rows read between deadline checks.
const DEADLINE_STRIDE: u32 = 256;

const BEFORE_SQL: &str = "SELECT timestamp_ms, value, quality FROM historian_samples
     WHERE tag_id = ?1 AND timestamp_ms < ?2 ORDER BY timestamp_ms DESC LIMIT 1";
const AT_OR_AFTER_SQL: &str = "SELECT timestamp_ms, value, quality FROM historian_samples
     WHERE tag_id = ?1 AND timestamp_ms >= ?2 ORDER BY timestamp_ms ASC LIMIT 1";
const RANGE_SQL: &str = "SELECT timestamp_ms, value, quality FROM historian_samples
     WHERE tag_id = ?1 AND timestamp_ms >= ?2 AND timestamp_ms < ?3
     ORDER BY timestamp_ms ASC LIMIT ?4";

fn check(deadline: Instant) -> StoreResult<()> {
    if Instant::now() >= deadline {
        Err(StoreError::QueryDeadline)
    } else {
        Ok(())
    }
}

fn decode(tag_id: TagId, row: &rusqlite::Row<'_>) -> StoreResult<HistorianSample> {
    let quality_raw: i64 = row.get(2)?;
    Ok(HistorianSample {
        tag_id,
        timestamp_ms: row.get(0)?,
        value: row.get(1)?,
        quality: Quality::from_u8(quality_code(quality_raw)?)?,
    })
}

fn one(
    stmt: &mut Statement<'_>,
    tag_id: TagId,
    at_ms: i64,
) -> StoreResult<Option<HistorianSample>> {
    let mut rows = stmt.query(params![i64::from(tag_id.0), at_ms])?;
    rows.next()?.map(|row| decode(tag_id, row)).transpose()
}

impl SqliteStore {
    /// Stream samples of `tag_id` in `[start_ms, end_ms)` into `f`, at most `limit` rows.
    fn scan(
        &self,
        tag_id: TagId,
        (start_ms, end_ms): (i64, i64),
        limit: usize,
        deadline: Instant,
        mut f: impl FnMut(HistorianSample) -> StoreResult<()>,
    ) -> StoreResult<()> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn().prepare(RANGE_SQL)?;
        let mut rows = stmt.query(params![i64::from(tag_id.0), start_ms, end_ms, limit])?;
        let mut since_check = 0_u32;
        while let Some(row) = rows.next()? {
            since_check = since_check.saturating_add(1);
            if since_check >= DEADLINE_STRIDE {
                since_check = 0;
                check(deadline)?;
            }
            f(decode(tag_id, row)?)?;
        }
        Ok(())
    }

    /// Stored samples in `[start_ms, end_ms)` ordered by time, at most `limit`.
    ///
    /// Refuses `limit` of 0 or above [`MAX_RAW_LIMIT`] and stops at `deadline`.
    pub fn read_raw(
        &self,
        query: &RawQuery,
        deadline: Instant,
    ) -> StoreResult<Vec<HistorianSample>> {
        window_span(query.start_ms, query.end_ms)?;
        if query.limit == 0 {
            return Err(StoreError::InvalidQuery("limit must be at least 1".into()));
        }
        if query.limit > MAX_RAW_LIMIT {
            return Err(StoreError::QueryTooLarge {
                what: "samples",
                requested: u64::try_from(query.limit).unwrap_or(u64::MAX),
                max: u64::try_from(MAX_RAW_LIMIT).unwrap_or(u64::MAX),
            });
        }
        check(deadline)?;
        let mut out = Vec::new();
        self.scan(
            query.tag_id,
            (query.start_ms, query.end_ms),
            query.limit,
            deadline,
            |s| {
                out.push(s);
                Ok(())
            },
        )?;
        Ok(out)
    }

    /// Fixed-interval aggregates of `tag_id` over `spec`, using the samples just outside
    /// the window to reconstruct its edges. Stops at `deadline`.
    pub fn read_aggregates(
        &self,
        tag_id: TagId,
        spec: AggregateSpec,
        deadline: Instant,
    ) -> StoreResult<Vec<IntervalAggregate>> {
        let mut agg = Aggregator::new(spec)?;
        check(deadline)?;
        let before = one(&mut self.conn().prepare(BEFORE_SQL)?, tag_id, spec.start_ms)?;
        if let Some(s) = before {
            agg.push(s)?;
        }
        self.scan(
            tag_id,
            (spec.start_ms, spec.end_ms),
            usize::MAX,
            deadline,
            |s| agg.push(s),
        )?;
        check(deadline)?;
        let after = one(
            &mut self.conn().prepare(AT_OR_AFTER_SQL)?,
            tag_id,
            spec.end_ms,
        )?;
        if let Some(s) = after {
            agg.push(s)?;
        }
        Ok(agg.finish())
    }

    /// Value of `tag_id` reconstructed at `at_ms`, or `None` before its first sample.
    pub fn read_interpolated(
        &self,
        tag_id: TagId,
        at_ms: i64,
        interpolation: Interpolation,
        deadline: Instant,
    ) -> StoreResult<Option<InterpolatedValue>> {
        check(deadline)?;
        let after_start = at_ms.saturating_add(1);
        let before = one(&mut self.conn().prepare(BEFORE_SQL)?, tag_id, after_start)?;
        let after = one(
            &mut self.conn().prepare(AT_OR_AFTER_SQL)?,
            tag_id,
            after_start,
        )?;
        Ok(interpolate_at(
            before.as_ref(),
            after.as_ref(),
            at_ms,
            interpolation,
        ))
    }
}
