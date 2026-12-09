use serde::{Deserialize, Serialize};

use super::quality_eval::QualityAlarmKind;
use super::state::AlarmTransition;
use super::suppression::SuppressionReason;
use crate::vtq::TagId;

/// Auditable result of an [`AlarmManager`](super::AlarmManager) operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlarmOutcome {
    /// Lifecycle transition of one alarm.
    Transition(AlarmTransition),
    /// An annunciation was suppressed; the condition stays active and visible.
    Suppressed {
        /// Suppressed tag.
        tag_id: TagId,
        /// Suppression cause.
        reason: SuppressionReason,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
    /// Suppression ended for a tag.
    Unsuppressed {
        /// Released tag.
        tag_id: TagId,
        /// Suppression cause that ended.
        reason: SuppressionReason,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
    /// A quality alarm was raised.
    QualityAlarm {
        /// Affected tag.
        tag_id: TagId,
        /// Quality alarm kind.
        kind: QualityAlarmKind,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
    /// A quality alarm ended.
    QualityRestored {
        /// Affected tag.
        tag_id: TagId,
        /// Quality alarm kind that ended.
        kind: QualityAlarmKind,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
    /// Alarm flood started.
    FloodEntered {
        /// Annunciations in the window.
        count_in_window: usize,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
    /// Alarm flood ended.
    FloodExited {
        /// Annunciations in the window.
        count_in_window: usize,
        /// Flood period length in milliseconds.
        duration_ms: i64,
        /// Event time in Unix milliseconds.
        timestamp_ms: i64,
    },
}
