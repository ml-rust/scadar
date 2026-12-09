use std::collections::BTreeMap;

use super::shift::ShiftHandover;
use super::signoff::OperatorSignOff;
use crate::error::{CoreError, CoreResult};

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
