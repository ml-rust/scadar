use serde::{Deserialize, Serialize};

use super::bypass::BypassRecord;
use super::signoff::OperatorSignOff;
use super::snapshot::AlarmSnapshotSummary;
use crate::error::{CoreError, CoreResult};

/// Dual-signed operational shift handover record ready for WORM audit sealing once accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShiftHandover {
    /// Unique shift handover identifier.
    pub handover_id: String,
    /// Shift start timestamp in Unix milliseconds.
    pub shift_start_ms: i64,
    /// Shift end timestamp in Unix milliseconds.
    pub shift_end_ms: i64,
    /// Deterministic snapshot of ISA-18.2 alarm states at handover.
    pub alarm_snapshot: AlarmSnapshotSummary,
    /// Canonically sorted list of active operational bypasses.
    pub active_bypasses: Vec<BypassRecord>,
    /// Narrative operational handover notes.
    pub handover_notes: String,
    /// Outgoing operator sign-off recorded at shift end.
    pub outgoing_signoff: OperatorSignOff,
    /// Incoming operator sign-off required to seal the handover.
    pub incoming_signoff: Option<OperatorSignOff>,
}

impl ShiftHandover {
    /// Create an outgoing [`ShiftHandover`] after validating time bounds, bypasses, and sign-off.
    pub fn create(
        handover_id: impl Into<String>,
        shift_start_ms: i64,
        shift_end_ms: i64,
        alarm_snapshot: AlarmSnapshotSummary,
        mut active_bypasses: Vec<BypassRecord>,
        handover_notes: impl Into<String>,
        outgoing_signoff: OperatorSignOff,
    ) -> CoreResult<Self> {
        let handover_id = handover_id.into();
        if handover_id.trim().is_empty() {
            return Err(CoreError::EmptyField {
                field: "handover_id",
            });
        }
        if shift_end_ms < shift_start_ms {
            return Err(CoreError::InvalidTimeRange {
                start_ms: shift_start_ms,
                end_ms: shift_end_ms,
            });
        }
        outgoing_signoff.validate()?;
        for bypass in &active_bypasses {
            bypass.validate()?;
        }

        // Sort bypasses deterministically so canonical JSON is invariant to input ordering.
        active_bypasses.sort_by(|a, b| {
            a.tag_id
                .cmp(&b.tag_id)
                .then_with(|| a.applied_at_ms.cmp(&b.applied_at_ms))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.authorized_by.cmp(&b.authorized_by))
                .then_with(|| a.reason.cmp(&b.reason))
                .then_with(|| a.expires_at_ms.cmp(&b.expires_at_ms))
                .then_with(|| a.work_order.cmp(&b.work_order))
        });

        Ok(Self {
            handover_id,
            shift_start_ms,
            shift_end_ms,
            alarm_snapshot,
            active_bypasses,
            handover_notes: handover_notes.into(),
            outgoing_signoff,
            incoming_signoff: None,
        })
    }

    /// Record the incoming operator's sign-off, enforcing distinct operators and monotonic timing.
    pub fn accept_incoming(&mut self, incoming: OperatorSignOff) -> CoreResult<()> {
        if self.incoming_signoff.is_some() {
            return Err(CoreError::HandoverAlreadySigned {
                handover_id: self.handover_id.clone(),
            });
        }
        incoming.validate()?;
        if incoming.operator == self.outgoing_signoff.operator {
            return Err(CoreError::SameOperatorHandover {
                handover_id: self.handover_id.clone(),
                operator: incoming.operator,
            });
        }
        if incoming.signed_at_ms < self.outgoing_signoff.signed_at_ms {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: self.outgoing_signoff.signed_at_ms,
                found_ms: incoming.signed_at_ms,
            });
        }
        self.incoming_signoff = Some(incoming);
        Ok(())
    }

    /// Return the canonical audit event type for sealed shift handovers (`"shift.handover"`).
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        "shift.handover"
    }

    /// Serialize this dual-signed handover to deterministic compact JSON.
    ///
    /// Rejects unsealed handovers lacking an incoming sign-off with [`CoreError::HandoverNotSigned`].
    pub fn to_canonical_json(&self) -> CoreResult<String> {
        if self.incoming_signoff.is_none() {
            return Err(CoreError::HandoverNotSigned {
                handover_id: self.handover_id.clone(),
            });
        }
        serde_json::to_string(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}
