//! Operator alarm state replicated from the pair leader to its standby.

use scadar_core::OosKind;
use serde::{Deserialize, Serialize};

/// Audit event type sealed once by a pair node that takes the lead, carrying the
/// replication sequence and leadership term it holds.
pub const HA_STATE_ADOPTED: &str = "ha.state_adopted";

/// Active shelve of one alarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShelveState {
    /// End of the shelve, Unix milliseconds.
    pub until_ms: i64,
    /// Operator who shelved the alarm.
    pub by: String,
    /// Reason given.
    pub reason: String,
}

/// Active out-of-service window of one alarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutOfServiceState {
    /// Out-of-service category.
    pub kind: OosKind,
    /// End of the window, Unix milliseconds.
    pub until_ms: i64,
    /// Authorizing actor.
    pub by: String,
    /// Reason given.
    pub reason: String,
    /// Work order reference, if any.
    pub work_order: Option<String>,
}

/// Operator state of one alarm: everything an operator set, nothing the process measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmStateRecord {
    /// Alarm tag name (one alarm condition per tag).
    pub tag: String,
    /// True when no acknowledgement is pending.
    pub acked: bool,
    /// Operator of the last acknowledgement, while acknowledged.
    pub ack_by: Option<String>,
    /// Time of the last acknowledgement, Unix milliseconds, while acknowledged.
    pub ack_at_ms: Option<i64>,
    /// Active shelve.
    pub shelve: Option<ShelveState>,
    /// Active out-of-service window.
    pub out_of_service: Option<OutOfServiceState>,
}

impl AlarmStateRecord {
    /// Record of an alarm in its initial state: acknowledged, not bypassed.
    #[must_use]
    pub const fn normal(tag: String) -> Self {
        Self {
            tag,
            acked: true,
            ack_by: None,
            ack_at_ms: None,
            shelve: None,
            out_of_service: None,
        }
    }
}

/// One change of operator alarm state on the leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmStateDelta {
    /// Replication sequence; grows by one per change and carries over a failover.
    pub seq: u64,
    /// Leader time of the change, Unix milliseconds.
    pub at_ms: i64,
    /// New state of the alarm.
    pub record: AlarmStateRecord,
}

/// Replicated operator alarm state received from the pair leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlarmStateSync {
    /// Every alarm's state at `seq`.
    Snapshot {
        /// Leader term.
        term: u64,
        /// Replication sequence the snapshot reflects.
        seq: u64,
        /// One record per alarm.
        records: Vec<AlarmStateRecord>,
    },
    /// Changes in sequence order.
    Deltas {
        /// Leader term.
        term: u64,
        /// The changes.
        deltas: Vec<AlarmStateDelta>,
    },
}

impl AlarmStateSync {
    /// Leader term the message was sent under.
    #[must_use]
    pub const fn term(&self) -> u64 {
        match self {
            Self::Snapshot { term, .. } | Self::Deltas { term, .. } => *term,
        }
    }
}
