use scadar_core::{Quality, TagId};
use scadar_worm::WormRecord;
use serde::{Deserialize, Serialize};

use crate::error::StoreResult;

/// Persisted analog/scalar historian sample.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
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

    /// Return the stored audit record with `sequence`, if any.
    fn audit_by_sequence(&self, sequence: u64) -> StoreResult<Option<WormRecord>>;
}

/// Bitemporal manual laboratory sample separating valid time (collection) from
/// transaction time (entry) for backdated assays such as 5-day BOD (`BOD5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabSample {
    /// Valid time when the physical sample was collected (Unix nanoseconds).
    pub sample_collected_ts_ns: i64,
    /// Transaction time when the laboratory result was entered (Unix nanoseconds).
    pub entered_ts_ns: i64,
    /// Measured parameter code (for example, `"BOD5"`, `"COD"`, `"TSS"`, `"AMMONIA_N"`).
    pub parameter: String,
    /// Measured numeric laboratory value.
    pub value: f64,
    /// Engineering unit (for example, `"mg/L"`, `"pH"`).
    pub unit: String,
    /// Accredited laboratory or sample chain-of-custody identifier.
    pub lab_id: String,
    /// Operator or analyst identifier who recorded the entry.
    pub operator_id: String,
    /// Monotonic revision number (`>= 1`) for append-only bitemporal corrections.
    pub revision: u32,
}

/// Filter parameters for querying bitemporal manual laboratory samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabSampleQuery {
    /// Optional parameter filter (`None` matches all parameters).
    pub parameter: Option<String>,
    /// Inclusive valid-time start in Unix nanoseconds.
    pub valid_start_ns: i64,
    /// Inclusive valid-time end in Unix nanoseconds.
    pub valid_end_ns: i64,
    /// Optional transaction-time cutoff (`entered_ts_ns <= as_of_entered_ts_ns`).
    pub as_of_entered_ts_ns: Option<i64>,
}
