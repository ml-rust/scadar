use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use scadar_core::{Quality, TagId};
use scadar_worm::{SigAlg, WormRecord};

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
    epoch        INTEGER NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    signer_kid   TEXT    NOT NULL,
    event_type   TEXT    NOT NULL,
    payload      TEXT    NOT NULL,
    prev_hash    TEXT    NOT NULL,
    record_hash  TEXT    NOT NULL,
    sig_alg      TEXT    NOT NULL,
    signature    TEXT    NOT NULL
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

/// Database schema version stored in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 2;

/// Longest wait for a lock held by the writer before a read-only query fails.
const READ_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Column list shared by every `worm_audit` read, in [`audit_from_row`] order.
pub(crate) const AUDIT_COLUMNS: &str = "sequence, epoch, timestamp_ms, signer_kid, event_type, payload, \
     prev_hash, record_hash, sig_alg, signature";

/// Create the schema on an empty database, or check the version of an existing one.
///
/// Databases from an older schema are refused rather than migrated, because audit records
/// would have to be re-hashed and re-signed.
fn init_schema(conn: &Connection) -> StoreResult<()> {
    let found: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found == SCHEMA_VERSION {
        conn.execute_batch(SCHEMA_SQL)?;
        return Ok(());
    }
    let existing_tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
        [],
        |row| row.get(0),
    )?;
    if found == 0 && existing_tables == 0 {
        conn.execute_batch(SCHEMA_SQL)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        return Ok(());
    }
    Err(StoreError::UnsupportedSchemaVersion {
        found,
        expected: SCHEMA_VERSION,
    })
}

/// Stored quality column to its 1-byte code; out-of-range values are refused.
pub(crate) fn quality_code(raw: i64) -> StoreResult<u8> {
    u8::try_from(raw)
        .map_err(|_| StoreError::Serialization(format!("stored quality {raw} out of range")))
}

fn sig_alg_from_sql(raw: &str) -> rusqlite::Result<SigAlg> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn u64_column(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    let raw: i64 = row.get(idx)?;
    u64::try_from(raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Integer, Box::new(e))
    })
}

pub(crate) fn audit_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WormRecord> {
    let sequence = u64_column(row, 0)?;
    let epoch = u64_column(row, 1)?;
    let sig_alg: String = row.get(8)?;
    Ok(WormRecord {
        sequence,
        epoch,
        timestamp_ms: row.get(2)?,
        signer_kid: row.get(3)?,
        event_type: row.get(4)?,
        payload: row.get(5)?,
        prev_hash: row.get(6)?,
        record_hash: row.get(7)?,
        sig_alg: sig_alg_from_sql(&sig_alg)?,
        signature: row.get(9)?,
    })
}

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
        init_schema(&conn)?;
        Ok(Self { conn })
    }

    /// Open an existing store read-only, for queries beside the writer.
    ///
    /// WAL mode lets this connection read while the storage thread writes. Refuses a
    /// database whose schema version differs from this release.
    pub fn open_read_only(path: impl AsRef<Path>) -> StoreResult<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(READ_BUSY_TIMEOUT)?;
        let found: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if found != SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                found,
                expected: SCHEMA_VERSION,
            });
        }
        Ok(Self { conn })
    }

    /// Underlying connection, for crate-internal readers.
    pub(crate) const fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Open an isolated in-memory SQLite store (useful for testing and ephemeral edge nodes).
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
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
        let limit = query
            .limit
            .map_or(-1_i64, |n| i64::try_from(n).unwrap_or(i64::MAX));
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
            let quality = Quality::from_u8(quality_code(quality_raw)?)?;
            let tag_id = u32::try_from(tag_id).map_err(|e| {
                StoreError::Serialization(format!("stored tag id out of range: {e}"))
            })?;
            out.push(HistorianSample {
                tag_id: TagId(tag_id),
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
        let sequence = i64::try_from(record.sequence)
            .map_err(|e| StoreError::Serialization(format!("audit sequence out of range: {e}")))?;
        let epoch = i64::try_from(record.epoch)
            .map_err(|e| StoreError::Serialization(format!("audit epoch out of range: {e}")))?;
        self.conn.execute(
            &format!(
                "INSERT INTO worm_audit ({AUDIT_COLUMNS})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
            ),
            params![
                sequence,
                epoch,
                record.timestamp_ms,
                record.signer_kid,
                record.event_type,
                record.payload,
                record.prev_hash,
                record.record_hash,
                record.sig_alg.as_str(),
                record.signature,
            ],
        )?;
        Ok(())
    }

    fn load_all_audit(&self) -> StoreResult<Vec<WormRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {AUDIT_COLUMNS} FROM worm_audit ORDER BY sequence ASC"
        ))?;

        let rows = stmt.query_map([], audit_from_row)?;

        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    fn latest_audit(&self) -> StoreResult<Option<WormRecord>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {AUDIT_COLUMNS} FROM worm_audit ORDER BY sequence DESC LIMIT 1"
        ))?;

        let rec = stmt.query_row([], audit_from_row).optional()?;
        Ok(rec)
    }

    fn audit_by_sequence(&self, sequence: u64) -> StoreResult<Option<WormRecord>> {
        let Ok(sequence) = i64::try_from(sequence) else {
            return Ok(None);
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {AUDIT_COLUMNS} FROM worm_audit WHERE sequence = ?1"
        ))?;
        Ok(stmt
            .query_row(params![sequence], audit_from_row)
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use scadar_worm::{Ed25519SoftwareSigner, HashChain};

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

        let signer = Ed25519SoftwareSigner::from_seed("tpm-k1", [7u8; 32]);
        let mut chain = HashChain::with_epoch(3);
        chain.append(&signer, 1_000, "boot", "{}")?;
        chain.append(&signer, 2_000, "alarm.ack", r#"{"tag":42}"#)?;
        for rec in chain.records() {
            store.append_audit(rec)?;
        }

        let loaded = store.load_all_audit()?;
        HashChain::verify_slice(&loaded)?;
        assert_eq!(loaded.as_slice(), chain.records());
        assert_eq!(store.latest_audit()?.map(|r| r.sequence), Some(1));
        Ok(())
    }

    #[test]
    fn fresh_database_records_schema_version() -> StoreResult<()> {
        let store = SqliteStore::open_in_memory()?;
        let version: i64 = store
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        assert_eq!(version, SCHEMA_VERSION);
        Ok(())
    }

    #[test]
    fn v1_database_is_refused_not_migrated() -> StoreResult<()> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE worm_audit (
                sequence INTEGER PRIMARY KEY, timestamp_ms INTEGER NOT NULL,
                signer_kid TEXT NOT NULL, event_type TEXT NOT NULL, payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL
            );",
        )?;
        assert!(matches!(
            init_schema(&conn),
            Err(StoreError::UnsupportedSchemaVersion {
                found: 0,
                expected: SCHEMA_VERSION
            })
        ));
        conn.pragma_update(None, "user_version", 1_i64)?;
        assert!(matches!(
            init_schema(&conn),
            Err(StoreError::UnsupportedSchemaVersion { found: 1, .. })
        ));
        Ok(())
    }
}
