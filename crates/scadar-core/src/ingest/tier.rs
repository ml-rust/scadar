use serde::{Deserialize, Serialize};

/// Priority tier for bounded SCADA ingest queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IngestTier {
    /// High-rate analog telemetry: latest value per tag wins, oldest tag evicted on saturation.
    Telemetry,
    /// Safety, alarm, and audit events: never dropped; overflow goes to the critical spill.
    Critical,
}
