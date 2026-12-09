use serde::{Deserialize, Serialize};

use crate::ingest::IngestTier;

/// Data-handling class of a tag, deciding historian compression and ingest tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TagClass {
    /// Analog process telemetry: SDT-compressible, latest-value coalescing on ingest.
    #[default]
    Telemetry,
    /// Regulatory compliance value: stored raw, never dropped.
    Compliance,
    /// Sequence-of-events value: stored raw, never dropped.
    Soe,
}

impl TagClass {
    /// True when samples of this class must be archived raw, bypassing SDT compression.
    #[must_use]
    pub const fn bypasses_sdt(self) -> bool {
        !matches!(self, Self::Telemetry)
    }

    /// Ingest tier used for samples of this class.
    #[must_use]
    pub const fn ingest_tier(self) -> IngestTier {
        match self {
            Self::Telemetry => IngestTier::Telemetry,
            Self::Compliance | Self::Soe => IngestTier::Critical,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_routing() {
        assert!(!TagClass::Telemetry.bypasses_sdt());
        assert!(TagClass::Compliance.bypasses_sdt());
        assert!(TagClass::Soe.bypasses_sdt());
        assert_eq!(TagClass::Telemetry.ingest_tier(), IngestTier::Telemetry);
        assert_eq!(TagClass::Soe.ingest_tier(), IngestTier::Critical);
    }
}
