use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Classification of an active operational bypass carried across a shift handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassKind {
    /// Alarm shelved or removed from service.
    Alarm,
    /// Process or safety interlock temporarily bypassed.
    Interlock,
    /// Sensor measurement manually substituted or forced.
    SensorOverride,
    /// Equipment or control loop isolated for maintenance.
    Maintenance,
}

impl BypassKind {
    /// Return a static canonical label for this bypass category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alarm => "alarm",
            Self::Interlock => "interlock",
            Self::SensorOverride => "sensor_override",
            Self::Maintenance => "maintenance",
        }
    }
}

/// Active operational bypass documented during shift handover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassRecord {
    /// Target SCADA tag identifier affected by the bypass.
    pub tag_id: TagId,
    /// Bypass category.
    pub kind: BypassKind,
    /// Operational justification for the bypass.
    pub reason: String,
    /// Operator or supervisor who authorized the bypass.
    pub authorized_by: String,
    /// Timestamp when the bypass was applied (Unix milliseconds).
    pub applied_at_ms: i64,
    /// Optional planned expiration timestamp (Unix milliseconds).
    pub expires_at_ms: Option<i64>,
    /// Optional maintenance work order identifier.
    pub work_order: Option<String>,
}

impl BypassRecord {
    /// Construct and validate a new [`BypassRecord`].
    pub fn new(
        tag_id: TagId,
        kind: BypassKind,
        reason: impl Into<String>,
        authorized_by: impl Into<String>,
        applied_at_ms: i64,
        expires_at_ms: Option<i64>,
        work_order: Option<String>,
    ) -> CoreResult<Self> {
        let record = Self {
            tag_id,
            kind,
            reason: reason.into(),
            authorized_by: authorized_by.into(),
            applied_at_ms,
            expires_at_ms,
            work_order,
        };
        record.validate()?;
        Ok(record)
    }

    /// Validate required text fields and optional expiration bounds.
    pub fn validate(&self) -> CoreResult<()> {
        if self.reason.trim().is_empty() {
            return Err(CoreError::EmptyField { field: "reason" });
        }
        if self.authorized_by.trim().is_empty() {
            return Err(CoreError::EmptyField {
                field: "authorized_by",
            });
        }
        if let Some(expires_at_ms) = self.expires_at_ms
            && expires_at_ms < self.applied_at_ms
        {
            return Err(CoreError::InvalidTimeRange {
                start_ms: self.applied_at_ms,
                end_ms: expires_at_ms,
            });
        }
        if let Some(work_order) = &self.work_order
            && work_order.trim().is_empty()
        {
            return Err(CoreError::EmptyField {
                field: "work_order",
            });
        }
        Ok(())
    }
}
