use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde::{Deserialize, Serialize};

use crate::alarm::{AlarmMachine, AlarmState};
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

/// Point-in-time alarm state snapshot for a single [`TagId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmSnapshotEntry {
    /// Associated SCADA tag identifier.
    pub tag_id: TagId,
    /// ISA-18.2 alarm state at snapshot capture time.
    pub state: AlarmState,
    /// Whether the underlying physical alarm condition is currently active.
    pub condition_active: bool,
}

/// Deterministic ISA-18.2 alarm summary captured at shift handover.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmSnapshotSummary {
    /// Total distinct tags included in the snapshot.
    pub total_tags: usize,
    /// Count of tags in [`AlarmState::Normal`].
    pub normal_count: usize,
    /// Count of tags in [`AlarmState::UnackActive`].
    pub unack_active_count: usize,
    /// Count of tags in [`AlarmState::AckActive`].
    pub ack_active_count: usize,
    /// Count of tags in [`AlarmState::UnackCleared`].
    pub unack_cleared_count: usize,
    /// Count of tags in [`AlarmState::Shelved`].
    pub shelved_count: usize,
    /// Count of tags in [`AlarmState::OutOfService`].
    pub out_of_service_count: usize,
    /// Per-tag alarm states ordered deterministically by [`TagId`].
    pub entries: BTreeMap<TagId, AlarmSnapshotEntry>,
}

impl AlarmSnapshotSummary {
    /// Capture an [`AlarmSnapshotSummary`] from an iterator of [`AlarmMachine`] instances.
    ///
    /// Rejects duplicate [`TagId`] entries with [`CoreError::DuplicateTagId`].
    pub fn from_machines<'a>(
        machines: impl IntoIterator<Item = &'a AlarmMachine>,
    ) -> CoreResult<Self> {
        let mut summary = Self::default();
        for machine in machines {
            let tag_id = machine.tag_id();
            let Entry::Vacant(slot) = summary.entries.entry(tag_id) else {
                return Err(CoreError::DuplicateTagId { id: tag_id.0 });
            };

            let state = machine.state();
            summary.total_tags = summary.total_tags.saturating_add(1);
            match state {
                AlarmState::Normal => summary.normal_count = summary.normal_count.saturating_add(1),
                AlarmState::UnackActive => {
                    summary.unack_active_count = summary.unack_active_count.saturating_add(1);
                }
                AlarmState::AckActive => {
                    summary.ack_active_count = summary.ack_active_count.saturating_add(1);
                }
                AlarmState::UnackCleared => {
                    summary.unack_cleared_count = summary.unack_cleared_count.saturating_add(1);
                }
                AlarmState::Shelved => {
                    summary.shelved_count = summary.shelved_count.saturating_add(1);
                }
                AlarmState::OutOfService => {
                    summary.out_of_service_count = summary.out_of_service_count.saturating_add(1);
                }
            }

            slot.insert(AlarmSnapshotEntry {
                tag_id,
                state,
                condition_active: machine.is_condition_active(),
            });
        }
        Ok(summary)
    }
}

/// Operator attestation attached to an outgoing or incoming shift handover sign-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSignOff {
    /// Operator identifier or username.
    pub operator: String,
    /// Sign-off timestamp in Unix milliseconds.
    pub signed_at_ms: i64,
    /// Optional operator handover remarks.
    pub notes: Option<String>,
}

impl OperatorSignOff {
    /// Create and validate a new [`OperatorSignOff`].
    pub fn new(operator: impl Into<String>, signed_at_ms: i64) -> CoreResult<Self> {
        let signoff = Self {
            operator: operator.into(),
            signed_at_ms,
            notes: None,
        };
        signoff.validate()?;
        Ok(signoff)
    }

    /// Attach optional operator notes to this sign-off.
    #[must_use]
    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    /// Validate that the operator identifier is non-empty.
    pub fn validate(&self) -> CoreResult<()> {
        if self.operator.trim().is_empty() {
            return Err(CoreError::EmptyField { field: "operator" });
        }
        Ok(())
    }
}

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

/// Deterministic in-memory shift handover logbook keyed by handover identifier.
#[derive(Debug, Clone, Default)]
pub struct ShiftLogbook {
    entries: BTreeMap<String, ShiftHandover>,
}

impl ShiftLogbook {
    /// Create an empty [`ShiftLogbook`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a new outgoing [`ShiftHandover`], rejecting duplicate handover identifiers.
    pub fn record_outgoing(&mut self, handover: ShiftHandover) -> CoreResult<()> {
        if handover.handover_id.trim().is_empty() {
            return Err(CoreError::EmptyField {
                field: "handover_id",
            });
        }
        if self.entries.contains_key(&handover.handover_id) {
            return Err(CoreError::DuplicateHandoverId {
                handover_id: handover.handover_id,
            });
        }
        self.entries.insert(handover.handover_id.clone(), handover);
        Ok(())
    }

    /// Apply the incoming operator sign-off to an existing handover record.
    pub fn sign_incoming(
        &mut self,
        handover_id: &str,
        incoming: OperatorSignOff,
    ) -> CoreResult<&ShiftHandover> {
        let entry =
            self.entries
                .get_mut(handover_id)
                .ok_or_else(|| CoreError::HandoverNotFound {
                    handover_id: handover_id.to_owned(),
                })?;
        entry.accept_incoming(incoming)?;
        Ok(entry)
    }

    /// Look up a handover record by identifier.
    #[must_use]
    pub fn get(&self, handover_id: &str) -> Option<&ShiftHandover> {
        self.entries.get(handover_id)
    }

    /// Iterate over all handover records in deterministic identifier order.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &ShiftHandover)> {
        self.entries.iter()
    }

    /// Return the number of handover records in the logbook.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when the logbook contains no handover records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alarm::AlarmEvent;

    #[test]
    fn alarm_snapshot_captures_states_and_rejects_duplicates() -> CoreResult<()> {
        let mut m1 = AlarmMachine::new(TagId(20));
        m1.apply(AlarmEvent::Activate, 1_000)?;

        let mut m2 = AlarmMachine::new(TagId(10));
        m2.shelve(1_100, 60_000, "test", "op")?;

        let m3 = AlarmMachine::new(TagId(30));

        let summary = AlarmSnapshotSummary::from_machines([&m1, &m2, &m3])?;
        assert_eq!(summary.total_tags, 3);
        assert_eq!(summary.unack_active_count, 1);
        assert_eq!(summary.shelved_count, 1);
        assert_eq!(summary.normal_count, 1);
        let ordered_ids: Vec<TagId> = summary.entries.keys().copied().collect();
        assert_eq!(ordered_ids, vec![TagId(10), TagId(20), TagId(30)]);

        let dup = AlarmSnapshotSummary::from_machines([&m1, &m1]);
        assert!(matches!(dup, Err(CoreError::DuplicateTagId { id: 20 })));
        Ok(())
    }

    #[test]
    fn bypass_validation_rejects_empty_fields_and_inverted_time_range() -> CoreResult<()> {
        assert!(matches!(
            BypassRecord::new(
                TagId(1),
                BypassKind::Interlock,
                "   ",
                "sup.tariq",
                1_000,
                None,
                None,
            ),
            Err(CoreError::EmptyField { field: "reason" })
        ));
        assert!(matches!(
            BypassRecord::new(
                TagId(1),
                BypassKind::Interlock,
                "Pump seal inspection",
                "",
                1_000,
                None,
                None,
            ),
            Err(CoreError::EmptyField {
                field: "authorized_by"
            })
        ));
        assert!(matches!(
            BypassRecord::new(
                TagId(1),
                BypassKind::Maintenance,
                "Valve actuator swap",
                "sup.tariq",
                5_000,
                Some(4_000),
                None,
            ),
            Err(CoreError::InvalidTimeRange {
                start_ms: 5_000,
                end_ms: 4_000,
            })
        ));

        let valid = BypassRecord::new(
            TagId(1),
            BypassKind::SensorOverride,
            "Calibration check",
            "sup.tariq",
            5_000,
            Some(9_000),
            Some("WO-2026-44".to_owned()),
        )?;
        assert_eq!(valid.kind.as_str(), "sensor_override");
        Ok(())
    }

    #[test]
    fn handover_signoff_guards_unsealed_rejection_and_logbook_lifecycle() -> CoreResult<()> {
        let m1 = AlarmMachine::new(TagId(1));
        let snapshot = AlarmSnapshotSummary::from_machines([&m1])?;
        let bypass = BypassRecord::new(
            TagId(1),
            BypassKind::Alarm,
            "Sensor cleaning",
            "sup.tariq",
            10_000,
            Some(20_000),
            None,
        )?;
        let outgoing = OperatorSignOff::new("op.amina", 28_800_000)?.with_notes("Night shift ok");

        let handover = ShiftHandover::create(
            "shift-2026-12-09-night",
            0,
            28_800_000,
            snapshot,
            vec![bypass],
            "Clarifier #2 bypass active until maintenance window.",
            outgoing,
        )?;
        assert_eq!(handover.event_type(), "shift.handover");

        // Unsealed handover cannot be serialized to canonical JSON.
        assert!(matches!(
            handover.to_canonical_json(),
            Err(CoreError::HandoverNotSigned { .. })
        ));

        let mut logbook = ShiftLogbook::new();
        logbook.record_outgoing(handover.clone())?;
        assert_eq!(logbook.len(), 1);

        // Duplicate handover id is rejected.
        assert!(matches!(
            logbook.record_outgoing(handover),
            Err(CoreError::DuplicateHandoverId { .. })
        ));

        // Same operator cannot sign incoming handover.
        let same_op = OperatorSignOff::new("op.amina", 28_805_000)?;
        assert!(matches!(
            logbook.sign_incoming("shift-2026-12-09-night", same_op),
            Err(CoreError::SameOperatorHandover { .. })
        ));

        // Distinct incoming operator signs and seals the handover.
        let incoming = OperatorSignOff::new("op.yusuf", 28_810_000)?.with_notes("Accepted");
        let sealed = logbook.sign_incoming("shift-2026-12-09-night", incoming)?;
        assert!(sealed.incoming_signoff.is_some());
        let json = sealed.to_canonical_json()?;
        assert!(json.contains("\"handover_id\":\"shift-2026-12-09-night\""));

        // Second incoming sign-off is rejected.
        let extra = OperatorSignOff::new("op.zara", 28_820_000)?;
        assert!(matches!(
            logbook.sign_incoming("shift-2026-12-09-night", extra),
            Err(CoreError::HandoverAlreadySigned { .. })
        ));
        Ok(())
    }

    #[test]
    fn canonical_json_is_invariant_to_input_ordering() -> CoreResult<()> {
        let mut m1 = AlarmMachine::new(TagId(1));
        m1.apply(AlarmEvent::Activate, 100)?;
        let m2 = AlarmMachine::new(TagId(2));

        let b1 = BypassRecord::new(
            TagId(1),
            BypassKind::Interlock,
            "Flow switch test",
            "sup.tariq",
            1_000,
            None,
            None,
        )?;
        let b2 = BypassRecord::new(
            TagId(2),
            BypassKind::Maintenance,
            "Valve stroke check",
            "sup.tariq",
            2_000,
            None,
            None,
        )?;

        let mut h1 = ShiftHandover::create(
            "shift-det-01",
            0,
            10_000,
            AlarmSnapshotSummary::from_machines([&m1, &m2])?,
            vec![b1.clone(), b2.clone()],
            "All nominal",
            OperatorSignOff::new("op.amina", 10_000)?,
        )?;
        h1.accept_incoming(OperatorSignOff::new("op.yusuf", 10_100)?)?;

        let mut h2 = ShiftHandover::create(
            "shift-det-01",
            0,
            10_000,
            AlarmSnapshotSummary::from_machines([&m2, &m1])?,
            vec![b2, b1],
            "All nominal",
            OperatorSignOff::new("op.amina", 10_000)?,
        )?;
        h2.accept_incoming(OperatorSignOff::new("op.yusuf", 10_100)?)?;

        assert_eq!(h1.to_canonical_json()?, h2.to_canonical_json()?);
        Ok(())
    }
}
