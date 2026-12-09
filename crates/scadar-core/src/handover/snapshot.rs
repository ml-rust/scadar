use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde::{Deserialize, Serialize};

use crate::alarm::{AlarmMachine, AlarmState};
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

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
