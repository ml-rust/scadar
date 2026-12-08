use scadar_core::{Quality, TagId};
use scadar_worm::WormRecord;

use crate::error::StoreResult;

/// Persisted analog/scalar historian sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HistorianSample {
    /// Numeric tag identifier.
    pub tag_id: TagId,
    /// Timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Numeric process value.
    pub value: f64,
    /// Sample quality code.
    pub quality: Quality,
}

/// Time-range query parameters for [`HistorianStore::query_range`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryQuery {
    /// Target tag identifier.
    pub tag_id: TagId,
    /// Inclusive start timestamp in Unix milliseconds.
    pub start_ms: i64,
    /// Inclusive end timestamp in Unix milliseconds.
    pub end_ms: i64,
    /// Optional upper bound on returned rows.
    pub limit: Option<usize>,
}

/// Time-series historian storage contract.
pub trait HistorianStore {
    /// Append a batch of compressed or raw samples to the historian.
    fn write_samples(&mut self, samples: &[HistorianSample]) -> StoreResult<usize>;

    /// Query samples for a tag within `[start_ms, end_ms]` ordered by ascending timestamp.
    fn query_range(&self, query: HistoryQuery) -> StoreResult<Vec<HistorianSample>>;
}

/// Append-only WORM audit persistence contract.
pub trait AuditStore {
    /// Persist a sealed [`WormRecord`]. Implementations must reject duplicate sequences.
    fn append_audit(&mut self, record: &WormRecord) -> StoreResult<()>;

    /// Load all audit records ordered by ascending `sequence`.
    fn load_all_audit(&self) -> StoreResult<Vec<WormRecord>>;

    /// Return the latest stored audit record, if any.
    fn latest_audit(&self) -> StoreResult<Option<WormRecord>>;
}
