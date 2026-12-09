use serde::{Deserialize, Serialize};

use crate::vtq::TagId;

/// ISA-18.2 alarm lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlarmState {
    /// Process condition is normal and no acknowledgement is pending.
    Normal,
    /// Alarm condition is active and unacknowledged.
    UnackActive,
    /// Alarm condition is active and acknowledged by an operator.
    AckActive,
    /// Alarm condition cleared, but operator acknowledgement is still required.
    UnackCleared,
    /// Alarm is temporarily shelved for a bounded maintenance or operational window.
    Shelved,
    /// Alarm is removed from service by maintenance authorization.
    OutOfService,
}

impl AlarmState {
    /// Return a static human-readable label for diagnostics and audit records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::UnackActive => "UnackActive",
            Self::AckActive => "AckActive",
            Self::UnackCleared => "UnackCleared",
            Self::Shelved => "Shelved",
            Self::OutOfService => "OutOfService",
        }
    }
}

/// Alarm priority used for flood suppression decisions and operator display ordering.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AlarmPriority {
    /// Informational only.
    Advisory,
    /// Low consequence.
    Low,
    /// Default priority.
    #[default]
    Medium,
    /// High consequence; never suppressed.
    High,
    /// Highest consequence; never suppressed.
    Critical,
}

/// Events driving the ISA-18.2 [`AlarmMachine`](super::AlarmMachine).
///
/// [`AlarmEvent::Shelve`] and [`AlarmEvent::RemoveFromService`] carry no duration and are
/// rejected by `apply` with `CoreError::DurationRequired`; use the dedicated methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlarmEvent {
    /// Process value entered the alarm region.
    Activate,
    /// Process value returned to normal (cleared).
    Clear,
    /// Operator acknowledged the alarm.
    Acknowledge,
    /// Operator shelved the alarm (requires a bounded duration).
    Shelve,
    /// Operator unshelved the alarm.
    Unshelve,
    /// Shelf timer reached its deadline.
    ShelveExpired,
    /// Maintenance placed the alarm out of service (requires a bounded duration).
    RemoveFromService,
    /// Maintenance returned the alarm to service.
    ReturnToService,
    /// Out-of-service window reached its deadline.
    BypassExpired,
}

impl AlarmEvent {
    /// Return a static human-readable label for diagnostics and audit records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Activate => "Activate",
            Self::Clear => "Clear",
            Self::Acknowledge => "Acknowledge",
            Self::Shelve => "Shelve",
            Self::Unshelve => "Unshelve",
            Self::ShelveExpired => "ShelveExpired",
            Self::RemoveFromService => "RemoveFromService",
            Self::ReturnToService => "ReturnToService",
            Self::BypassExpired => "BypassExpired",
        }
    }
}

/// Recorded state transition emitted by the alarm machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmTransition {
    /// Associated SCADA tag identifier.
    pub tag_id: TagId,
    /// State prior to applying the event.
    pub from: AlarmState,
    /// Resulting state after applying the event.
    pub to: AlarmState,
    /// Event that caused the transition.
    pub event: AlarmEvent,
    /// Transition timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
}
