use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::tag_class::TagClass;

/// Per-tag historian compression overrides.
///
/// Unset fields fall back to the catalog-wide defaults chosen by the historian writer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistorianSettings {
    /// Swinging-door deviation band in engineering units; `0.0` archives losslessly.
    ///
    /// Only telemetry tags may set it; compliance and SOE tags are stored raw.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sdt_deviation: Option<f64>,
    /// Maximum time between archived points in milliseconds (heartbeat); must be above zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_interval_ms: Option<u64>,
}

impl HistorianSettings {
    /// Validate the settings of tag `tag_id` declared with `class`.
    pub fn validate(&self, tag_id: u32, class: TagClass) -> CoreResult<()> {
        if let Some(dev) = self.sdt_deviation {
            if !dev.is_finite() || dev < 0.0 {
                return Err(CoreError::InvalidHistorianDeviation {
                    tag_id,
                    sdt_deviation: dev.to_string(),
                });
            }
            if class.bypasses_sdt() {
                return Err(CoreError::HistorianDeviationOnRawTag { tag_id, class });
            }
        }
        if self.max_interval_ms == Some(0) {
            return Err(CoreError::InvalidHistorianInterval { tag_id });
        }
        Ok(())
    }
}
