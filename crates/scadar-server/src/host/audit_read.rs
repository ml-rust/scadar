//! Audit export reads for the web API, on the request thread.

use std::path::Path;

use scadar_store::{AuditStore, SqliteStore, StoreError};

use crate::http::{ApiError, MAX_AUDIT_LIMIT};

/// At most `limit` audit records from `from_seq` on, as NDJSON, with their count.
pub(super) fn read_audit(
    db_path: &Path,
    from_seq: u64,
    limit: u32,
) -> Result<(Vec<u8>, u64), ApiError> {
    let unavailable = |e: StoreError| ApiError::Unavailable(e.to_string());
    let store = SqliteStore::open(db_path).map_err(unavailable)?;
    let mut lines = Vec::new();
    let mut count = 0_u64;
    // The route already bounds `limit`; keep the bound where the data is read.
    let limit = limit.min(MAX_AUDIT_LIMIT);
    for sequence in from_seq..from_seq.saturating_add(u64::from(limit)) {
        let Some(record) = store.audit_by_sequence(sequence).map_err(unavailable)? else {
            break;
        };
        serde_json::to_writer(&mut lines, &record).map_err(|e| ApiError::Io(e.to_string()))?;
        lines.push(b'\n');
        count = count.saturating_add(1);
    }
    Ok((lines, count))
}
