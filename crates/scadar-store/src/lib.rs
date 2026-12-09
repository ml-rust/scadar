//! Tier-1 SCADA storage traits, embedded SQLite historian/audit store,
//! bitemporal manual laboratory sample storage, effluent compliance reporting,
//! Swinging Door Trending (SDT) analog stream compressor, historian range and aggregate
//! queries, durable critical file spill, and at-least-once ingest pipeline.

mod compliance;
mod error;
mod history;
mod pipeline;
mod route;
mod sdt;
mod sdt_defaults;
mod spill;
mod sqlite;
mod sqlite_window;
#[cfg(test)]
mod test_support;
mod traits;

pub use compliance::{
    ComplianceEvaluation, ComplianceProvenance, ComplianceReport, ComplianceReportRequest,
    ComplianceSource, ContinuousParameterSummary, ContinuousTagBinding, EffluentStandard,
    ParameterLimit, SealedComplianceReport,
};
pub use error::{StoreError, StoreResult};
pub use history::{
    Aggregate, AggregateSpec, Aggregator, InterpolatedValue, Interpolation, IntervalAggregate,
    IntervalQuality, MAX_INTERVALS, MAX_RAW_LIMIT, RawQuery, interpolate_at,
};
pub use pipeline::{
    Batch, DeliveryReport, IngestItem, IngestPipeline, IngestQueue, IngestSink, PumpReport,
    recover_audit_head,
};
pub use route::HistorianWriter;
pub use sdt::{SdtConfig, SdtPoint, SwingingDoorCompressor};
pub use sdt_defaults::SdtDefaults;
pub use spill::{FileSpill, MAX_FRAME_PAYLOAD, SpillConfig, SpillStats, SyncPolicy};
pub use sqlite::SqliteStore;
pub use traits::{
    AuditStore, HistorianSample, HistorianStore, HistoryQuery, LabSample, LabSampleQuery,
};
