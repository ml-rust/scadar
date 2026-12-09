use serde::{Deserialize, Serialize};

use super::controller::HaController;
use crate::error::{CoreError, CoreResult};

/// Residue class of the fencing terms one node may mint: `term % slots == slot`.
///
/// Giving each node of a pair its own slot makes promotion terms disjoint, so two nodes
/// can never lead at the same term and a PLC fence register keeping the highest term always
/// refuses one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TermSlot {
    slot: u64,
    slots: u64,
}

impl TermSlot {
    /// Slot `slot` of `slots`; `slots` must be at least 1 and `slot < slots`.
    pub fn new(slot: u64, slots: u64) -> CoreResult<Self> {
        if slots == 0 || slot >= slots {
            return Err(CoreError::InvalidHaConfig {
                reason: format!("term slot {slot} of {slots} must satisfy slot < slots"),
            });
        }
        Ok(Self { slot, slots })
    }

    /// This node's residue.
    #[must_use]
    pub const fn slot(self) -> u64 {
        self.slot
    }

    /// Number of residue classes.
    #[must_use]
    pub const fn slots(self) -> u64 {
        self.slots
    }

    /// Smallest term `> base` in this slot; `None` past `u64::MAX`.
    #[must_use]
    pub fn next_after(self, base: u64) -> Option<u64> {
        let first = base.checked_add(1)?;
        let rem = first.checked_rem(self.slots)?;
        let gap = self
            .slot
            .checked_add(self.slots)?
            .checked_sub(rem)?
            .checked_rem(self.slots)?;
        first.checked_add(gap)
    }
}

impl HaController {
    /// Restrict the terms this node mints to `slot`; without one every promotion adds 1.
    #[must_use]
    pub fn with_term_slot(mut self, slot: TermSlot) -> Self {
        self.term_slot = Some(slot);
        self
    }

    /// Term slot set by [`HaController::with_term_slot`].
    #[must_use]
    pub const fn term_slot(&self) -> Option<TermSlot> {
        self.term_slot
    }

    /// Term the next promotion mints: the smallest term above the highest term this node
    /// has held or observed, in its slot when one is set.
    ///
    /// Fails with [`CoreError::InvalidHaConfig`] once the term space is exhausted, so a
    /// term never wraps or repeats.
    pub fn next_term(&self) -> CoreResult<u64> {
        let next = match self.term_slot {
            Some(slot) => slot.next_after(self.term),
            None => self.term.checked_add(1),
        };
        next.ok_or_else(|| CoreError::InvalidHaConfig {
            reason: "fencing term space exhausted".to_owned(),
        })
    }
}
