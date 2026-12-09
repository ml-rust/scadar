use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::sbo::config::SboAction;
use crate::vtq::{TagId, TagValue};
use crate::write_policy::WritePolicy;

/// Select request for [`SboGate::select_with_policy`](crate::SboGate::select_with_policy).
#[derive(Debug, Clone, PartialEq)]
pub struct SboSelect {
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Caller-supplied command correlation identifier.
    pub command_id: String,
    /// Target setpoint or discrete command value.
    pub target_value: TagValue,
    /// Operator initiating the select.
    pub operator: String,
    /// Operational reason code.
    pub reason_code: String,
    /// Tag write policy; `Single` is rejected.
    pub policy: WritePolicy,
    /// Select timestamp in Unix milliseconds.
    pub now_ms: i64,
}

/// Active Select-Before-Operate lock held for a single [`TagId`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboReservation {
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Caller-supplied command correlation identifier.
    pub command_id: String,
    /// Target setpoint or discrete command value.
    pub target_value: TagValue,
    /// Operator who initiated the `select` phase.
    pub requester: String,
    /// Operational reason code justifying the control action.
    pub reason_code: String,
    /// Timestamp when the reservation was created (Unix milliseconds).
    pub selected_at_ms: i64,
    /// Inclusive expiration deadline in Unix milliseconds.
    pub expires_at_ms: i64,
    /// Second operator who approved the reservation, if any.
    pub approver: Option<String>,
    /// Timestamp when four-eyes approval was granted (Unix milliseconds).
    pub approved_at_ms: Option<i64>,
    /// `true` when `operate` needs a second approver for this reservation.
    #[serde(default)]
    pub four_eyes: bool,
}

/// Canonical audit payload emitted by control lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboAuditPayload {
    /// Lifecycle action performed.
    pub action: SboAction,
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Command correlation identifier.
    pub command_id: String,
    /// Target setpoint or discrete command value.
    pub target_value: TagValue,
    /// Actor executing this lifecycle step (`"system"` for TTL expiry).
    pub operator: String,
    /// Operator who initiated the command.
    pub requester: String,
    /// Second operator who approved the reservation, if approved.
    pub approver: Option<String>,
    /// Reason code attached to the action.
    pub reason_code: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Reservation expiration timestamp in Unix milliseconds (event time for direct writes).
    pub expires_at_ms: i64,
    /// `true` when the command required a second approver.
    #[serde(default)]
    pub four_eyes: bool,
}

impl SboAuditPayload {
    /// Return the canonical audit event type for this action.
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        self.action.event_type()
    }

    /// Serialize this audit payload to deterministic compact JSON.
    pub fn to_canonical_json(&self) -> CoreResult<String> {
        if let TagValue::Float(v) = self.target_value
            && !v.is_finite()
        {
            return Err(CoreError::NonFiniteValue {
                tag_id: self.tag_id.0,
            });
        }
        serde_json::to_string(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}

/// Execution receipt returned when [`SboGate::operate`](crate::SboGate::operate) commits a reserved command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboOperateReceipt {
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Executed command correlation identifier.
    pub command_id: String,
    /// Command value committed to the output tag.
    pub target_value: TagValue,
    /// Operator who selected and executed the command.
    pub requester: String,
    /// Second operator who approved the command, if any.
    pub approver: Option<String>,
    /// Operational reason code for the command.
    pub reason_code: String,
    /// Timestamp when the reservation was created (Unix milliseconds).
    pub selected_at_ms: i64,
    /// Timestamp when the command was executed (Unix milliseconds).
    pub operated_at_ms: i64,
    /// Corresponding `sbo.operate` audit payload.
    pub audit: SboAuditPayload,
}
