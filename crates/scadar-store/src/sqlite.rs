use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use scadar_core::{Quality, TagId};
use scadar_worm::WormRecord;

use crate::error::{StoreError, StoreResult};
use crate::traits::{
    AuditStore, HistorianSample, HistorianStore, HistoryQuery, LabSample, LabSampleQuery,
};

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS historian_samples (
    tag_id       INTEGER NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    value        REAL    NOT NULL,
    quality      INTEGER NOT NULL,
    PRIMARY KEY (tag_id, timestamp_ms)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS worm_audit (
    sequence     INTEGER PRIMARY KEY,
    timestamp_ms INTEGER NOT NULL,
    signer_kid   TEXT    NOT NULL,
    event_type   TEXT    NOT NULL,
    payload      TEXT    NOT NULL,
    prev_hash    TEXT    NOT NULL,
    record_hash  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS lab_samples (
    parameter              TEXT    NOT NULL,
    sample_collected_ts_ns INTEGER NOT NULL,
    revision               INTEGER NOT NULL,
    entered_ts_ns          INTEGER NOT NULL,
    value                  REAL    NOT NULL,
    unit                   TEXT    NOT NULL,
    lab_id                 TEXT    NOT NULL,
    operator_id            TEXT    NOT NULL,
    PRIMARY KEY (parameter, sample_collected_ts_ns, revision)
) WITHOUT ROWID;
";

/// Permanent Tier-1 embedded SQLite store implementing [`HistorianStore`] and [`AuditStore`].
#[derive(Debug)]
pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    /// Open or create a persistent WAL-mode SQLite store at `path`.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    /// Open an isolated in-memory SQLite store (useful for testing and ephemeral edge nodes).
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { conn })
    }

    /// Record a bitemporal manual laboratory sample.
    ///
    /// Rejects non-finite values, empty metadata fields, `revision == 0`, or duplicate
    /// `(parameter, sample_collected_ts_ns, revision)` keys to preserve append-only revision history.
    pub fn record_lab_sample(&mut self, sample: &LabSample) -> StoreResult<()> {
        if !sample.value.is_finite() {
            return Err(StoreError::InvalidLabSample(
                "lab sample value must be finite".to_owned(),
            ));
        }
        if sample.parameter.trim().is_empty() {
            return Err(StoreError::InvalidLabSample(
                "lab sample parameter must not be empty".to_owned(),
            ));
        }
        if sample.unit.trim().is_empty() {
            return Err(StoreError::InvalidLabSample(
                "lab sample unit must not be empty".to_owned(),
            ));
        }
        if sample.lab_id.trim().is_empty() {
            return Err(StoreError::InvalidLabSample(
                "lab_id must not be empty".to_owned(),
            ));
        }
        if sample.operator_id.trim().is_empty() {
            return Err(StoreError::InvalidLabSample(
                "operator_id must not be empty".to_owned(),
            ));
        }
        if sample.revision == 0 {
            return Err(StoreError::InvalidLabSample(
                "revision must be >= 1".to_owned(),
            ));
        }

        self.conn.execute(
            "INSERT INTO lab_samples
             (parameter, sample_collected_ts_ns, revision, entered_ts_ns, value, unit, lab_id, operator_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                sample.parameter,
                sample.sample_collected_ts_ns,
                i64::from(sample.revision),
                sample.entered_ts_ns,
                sample.value,
                sample.unit,
                sample.lab_id,
                sample.operator_id,
            ],
        )?;
        Ok(())
    }

    /// Query bitemporal manual laboratory samples by valid time range, optional parameter,
    /// and optional transaction-time cutoff (`as_of_entered_ts_ns`).
    pub fn query_lab_samples(&self, query: &LabSampleQuery) -> StoreResult<Vec<LabSample>> {
        let mut stmt = self.conn.prepare(
            "SELECT parameter, sample_collected_ts_ns, revision, entered_ts_ns, value, unit, lab_id, operator_id
             FROM lab_samples
             WHERE sample_collected_ts_ns >= ?1
               AND sample_collected_ts_ns <= ?2
               AND (?3 IS NULL OR parameter = ?3)
               AND (?4 IS NULL OR entered_ts_ns <= ?4)
             ORDER BY sample_collected_ts_ns ASC, parameter ASC, revision ASC",
        )?;

        let rows = stmt.query_map(
            params![
                query.valid_start_ns,
                query.valid_end_ns,
                query.parameter.as_deref(),
                query.as_of_entered_ts_ns,
            ],
            |row| {
                let rev: i64 = row.get(2)?;
                Ok(LabSample {
                    parameter: row.get(0)?,
                    sample_collected_ts_ns: row.get(1)?,
                    revision: u32::try_from(rev).unwrap_or(0),
                    entered_ts_ns: row.get(3)?,
                    value: row.get(4)?,
                    unit: row.get(5)?,
                    lab_id: row.get(6)?,
                    operator_id: row.get(7)?,
                })
            },
        )?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

impl HistorianStore for SqliteStore {
    fn write_samples(&mut self, samples: &[HistorianSample]) -> StoreResult<usize> {
        let tx = self.conn.transaction()?;
        let mut written = 0usize;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO historian_samples (tag_id, timestamp_ms, value, quality)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for sample in samples {
                stmt.execute(params![
                    i64::from(sample.tag_id.0),
                    sample.timestamp_ms,
                    sample.value,
                    i64::from(sample.quality.to_u8()),
                ])?;
                written += 1;
            }
        }
        tx.commit()?;
        Ok(written)
    }

    fn query_range(&self, query: HistoryQuery) -> StoreResult<Vec<HistorianSample>> {
        let mut out = Vec::new();
        let limit = query.limit.map_or(-1_i64, |n| n as i64);
        let mut stmt = self.conn.prepare(
            "SELECT tag_id, timestamp_ms, value, quality
             FROM historian_samples
             WHERE tag_id = ?1 AND timestamp_ms >= ?2 AND timestamp_ms <= ?3
             ORDER BY timestamp_ms ASC
             LIMIT ?4",
        )?;

        let rows = stmt.query_map(
            params![
                i64::from(query.tag_id.0),
                query.start_ms,
                query.end_ms,
                limit
            ],
            |row| {
                let tag_id: i64 = row.get(0)?;
                let timestamp_ms: i64 = row.get(1)?;
                let value: f64 = row.get(2)?;
                let quality_raw: i64 = row.get(3)?;
                Ok((tag_id, timestamp_ms, value, quality_raw))
            },
        )?;

        for row in rows {
            let (tag_id, timestamp_ms, value, quality_raw) = row?;
            let quality = Quality::from_u8(quality_raw as u8)?;
            out.push(HistorianSample {
                tag_id: TagId(tag_id as u32),
                timestamp_ms,
                value,
                quality,
            });
        }
        Ok(out)
    }
}

impl AuditStore for SqliteStore {
    fn append_audit(&mut self, record: &WormRecord) -> StoreResult<()> {
        self.conn.execute(
            "INSERT INTO worm_audit
             (sequence, timestamp_ms, signer_kid, event_type, payload, prev_hash, record_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.sequence as i64,
                record.timestamp_ms,
                record.signer_kid,
                record.event_type,
                record.payload,
                record.prev_hash,
                record.record_hash,
            ],
        )?;
        Ok(())
    }

    fn load_all_audit(&self) -> StoreResult<Vec<WormRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT sequence, timestamp_ms, signer_kid, event_type, payload, prev_hash, record_hash
             FROM worm_audit
             ORDER BY sequence ASC",
        )?;

        let rows = stmt.query_map([], |row| {
            let seq: i64 = row.get(0)?;
            Ok(WormRecord {
                sequence: seq as u64,
                timestamp_ms: row.get(1)?,
                signer_kid: row.get(2)?,
                event_type: row.get(3)?,
                payload: row.get(4)?,
                prev_hash: row.get(5)?,
                record_hash: row.get(6)?,
            })
        })?;

        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    fn latest_audit(&self) -> StoreResult<Option<WormRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT sequence, timestamp_ms, signer_kid, event_type, payload, prev_hash, record_hash
             FROM worm_audit
             ORDER BY sequence DESC
             LIMIT 1",
        )?;

        let rec = stmt
            .query_row([], |row| {
                let seq: i64 = row.get(0)?;
                Ok(WormRecord {
                    sequence: seq as u64,
                    timestamp_ms: row.get(1)?,
                    signer_kid: row.get(2)?,
                    event_type: row.get(3)?,
                    payload: row.get(4)?,
                    prev_hash: row.get(5)?,
                    record_hash: row.get(6)?,
                })
            })
            .optional()?;
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use scadar_worm::HashChain;

    use super::*;

    #[test]
    fn sqlite_store_historian_and_worm_audit_roundtrip() -> StoreResult<()> {
        let mut store = SqliteStore::open_in_memory()?;

        let samples = [
            HistorianSample {
                tag_id: TagId(42),
                timestamp_ms: 1_000,
                value: 12.5,
                quality: Quality::Good,
            },
            HistorianSample {
                tag_id: TagId(42),
                timestamp_ms: 2_000,
                value: 15.0,
                quality: Quality::Uncertain,
            },
        ];
        assert_eq!(store.write_samples(&samples)?, 2);

        let rows = store.query_range(HistoryQuery {
            tag_id: TagId(42),
            start_ms: 1_000,
            end_ms: 2_000,
            limit: None,
        })?;
        assert_eq!(rows, samples);

        let mut chain = HashChain::new();
        chain.append(1_000, "tpm-k1", "boot", "{}");
        chain.append(2_000, "tpm-k1", "alarm.ack", r#"{"tag":42}"#);
        for rec in chain.records() {
            store.append_audit(rec)?;
        }

        let loaded = store.load_all_audit()?;
        HashChain::verify_slice(&loaded)?;
        assert_eq!(loaded.len(), 2);
        assert_eq!(store.latest_audit()?.map(|r| r.sequence), Some(1));
        Ok(())
    }
}
