//! Time-window audit queries used by incident exports.

use rusqlite::params;
use scadar_worm::WormRecord;

use crate::error::{StoreError, StoreResult};
use crate::sqlite::{AUDIT_COLUMNS, SqliteStore, audit_from_row};

/// Sequence as the signed column type, refusing values SQLite cannot hold.
fn to_i64(v: u64) -> StoreResult<i64> {
    i64::try_from(v).map_err(|e| StoreError::Serialization(format!("sequence out of range: {e}")))
}

/// Aggregate sequence column back to `u64`, refusing negatives.
fn from_i64(v: Option<i64>) -> StoreResult<Option<u64>> {
    v.map(|n| u64::try_from(n).map_err(|e| StoreError::Serialization(format!("bad sequence: {e}"))))
        .transpose()
}

impl SqliteStore {
    /// Lowest and highest audit sequence whose timestamp lies in `from_ms..=to_ms`.
    ///
    /// `None` when no record falls in the window. Records between the two sequences with
    /// timestamps outside the window (after a clock step) belong to the span too.
    pub fn audit_window_span(&self, from_ms: i64, to_ms: i64) -> StoreResult<Option<(u64, u64)>> {
        let (lo, hi): (Option<i64>, Option<i64>) = self.conn().query_row(
            "SELECT MIN(sequence), MAX(sequence) FROM worm_audit \
             WHERE timestamp_ms BETWEEN ?1 AND ?2",
            params![from_ms, to_ms],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(from_i64(lo)?.zip(from_i64(hi)?))
    }

    /// Audit records with sequences in `first..=last`, in sequence order.
    ///
    /// The caller bounds the span; this reads every record in it.
    pub fn audit_range(&self, first: u64, last: u64) -> StoreResult<Vec<WormRecord>> {
        let mut stmt = self.conn().prepare(&format!(
            "SELECT {AUDIT_COLUMNS} FROM worm_audit \
             WHERE sequence BETWEEN ?1 AND ?2 ORDER BY sequence ASC"
        ))?;
        let rows = stmt.query_map(params![to_i64(first)?, to_i64(last)?], audit_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TempPath, chain_with_seed};
    use crate::traits::AuditStore;

    #[test]
    fn window_span_and_range_read_back() -> StoreResult<()> {
        let tmp = TempPath::new("window.db");
        let mut store = SqliteStore::open(tmp.path())?;
        for rec in &chain_with_seed(3, 10, "{}")? {
            store.append_audit(rec)?;
        }
        let ro = SqliteStore::open_read_only(tmp.path())?;
        assert_eq!(ro.audit_window_span(3, 6)?, Some((3, 6)));
        assert_eq!(ro.audit_window_span(100, 200)?, None);
        let records = ro.audit_range(3, 6)?;
        assert_eq!(records.len(), 4);
        assert_eq!(records.first().map(|r| r.sequence), Some(3));
        Ok(())
    }
}
