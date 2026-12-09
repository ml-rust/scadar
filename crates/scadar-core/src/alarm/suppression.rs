use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::machine::AlarmMachine;
use super::state::AlarmPriority;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Designed suppression: member annunciations are suppressed while the trigger is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionGroup {
    /// Unique group identifier.
    pub id: String,
    /// Tag whose active alarm condition suppresses the members.
    pub trigger_tag: TagId,
    /// Tags whose annunciations are suppressed.
    pub members: BTreeSet<TagId>,
}

impl SuppressionGroup {
    /// Require a non-empty id, at least one member, and a trigger outside the member set.
    pub fn validate(&self) -> CoreResult<()> {
        if self.id.trim().is_empty() {
            return Err(CoreError::EmptyField {
                field: "suppression_group.id",
            });
        }
        if self.members.is_empty() || self.members.contains(&self.trigger_tag) {
            return Err(CoreError::InvalidAlarmConfig {
                reason: "suppression group needs members and must not include its trigger",
            });
        }
        Ok(())
    }
}

/// Optional flood-only suppression of low-priority annunciations. Disabled by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloodSuppression {
    /// Whether flood suppression is active.
    pub enabled: bool,
    /// Annunciations with priority strictly below this are suppressed during a flood.
    /// May not exceed [`AlarmPriority::Medium`], so High and Critical are never suppressed.
    pub below: AlarmPriority,
}

impl Default for FloodSuppression {
    fn default() -> Self {
        Self {
            enabled: false,
            below: AlarmPriority::Low,
        }
    }
}

impl FloodSuppression {
    /// Reject a `below` level above Medium.
    pub fn validate(&self) -> CoreResult<()> {
        if self.below > AlarmPriority::Medium {
            return Err(CoreError::InvalidAlarmConfig {
                reason: "flood suppression threshold must not exceed medium priority",
            });
        }
        Ok(())
    }
}

/// Why an annunciation is currently suppressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionReason {
    /// Suppressed by a designed group.
    Group {
        /// Group identifier.
        group_id: String,
        /// Trigger tag that is active.
        trigger_tag: TagId,
    },
    /// Suppressed by flood suppression.
    Flood {
        /// Priority of the suppressed alarm.
        priority: AlarmPriority,
    },
}

/// Return the reason an annunciation for `tag` must be suppressed now, if any.
pub(crate) fn reason_for(
    groups: &BTreeMap<String, SuppressionGroup>,
    machines: &BTreeMap<TagId, AlarmMachine>,
    flood: FloodSuppression,
    in_flood: bool,
    tag: TagId,
    priority: AlarmPriority,
) -> Option<SuppressionReason> {
    for group in groups.values() {
        let trigger_active = machines
            .get(&group.trigger_tag)
            .is_some_and(AlarmMachine::is_condition_active);
        if trigger_active && group.members.contains(&tag) {
            return Some(SuppressionReason::Group {
                group_id: group.id.clone(),
                trigger_tag: group.trigger_tag,
            });
        }
    }
    if flood.enabled && in_flood && priority < flood.below {
        return Some(SuppressionReason::Flood { priority });
    }
    None
}
