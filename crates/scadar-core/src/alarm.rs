use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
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

/// Events driving the ISA-18.2 [`AlarmMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlarmEvent {
    /// Process value entered the alarm region.
    Activate,
    /// Process value returned to normal (cleared).
    Clear,
    /// Operator acknowledged the alarm.
    Acknowledge,
    /// Operator temporarily shelved the alarm.
    Shelve,
    /// Operator unshelved the alarm (or shelf timer expired).
    Unshelve,
    /// Maintenance placed the alarm out of service.
    RemoveFromService,
    /// Maintenance returned the alarm to service.
    ReturnToService,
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
            Self::RemoveFromService => "RemoveFromService",
            Self::ReturnToService => "ReturnToService",
        }
    }
}

/// Recorded state transition emitted by [`AlarmMachine::apply`].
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

/// Deterministic ISA-18.2 alarm state machine for a single tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmMachine {
    tag_id: TagId,
    state: AlarmState,
    condition_active: bool,
    last_transition_ms: i64,
}

impl AlarmMachine {
    /// Create a new alarm state machine initialized in [`AlarmState::Normal`].
    #[must_use]
    pub const fn new(tag_id: TagId) -> Self {
        Self {
            tag_id,
            state: AlarmState::Normal,
            condition_active: false,
            last_transition_ms: 0,
        }
    }

    /// Return the associated [`TagId`].
    #[must_use]
    pub const fn tag_id(&self) -> TagId {
        self.tag_id
    }

    /// Return the current ISA-18.2 [`AlarmState`].
    #[must_use]
    pub const fn state(&self) -> AlarmState {
        self.state
    }

    /// Return `true` if the underlying physical alarm condition is currently active.
    #[must_use]
    pub const fn is_condition_active(&self) -> bool {
        self.condition_active
    }

    /// Apply an [`AlarmEvent`] at `timestamp_ms` and return the resulting [`AlarmTransition`].
    pub fn apply(&mut self, event: AlarmEvent, timestamp_ms: i64) -> CoreResult<AlarmTransition> {
        let from = self.state;
        let next = match (self.state, event) {
            (AlarmState::Normal, AlarmEvent::Activate) => {
                self.condition_active = true;
                AlarmState::UnackActive
            }
            (AlarmState::Normal, AlarmEvent::Shelve) => AlarmState::Shelved,
            (AlarmState::Normal, AlarmEvent::RemoveFromService) => AlarmState::OutOfService,

            (AlarmState::UnackActive, AlarmEvent::Acknowledge) => AlarmState::AckActive,
            (AlarmState::UnackActive, AlarmEvent::Clear) => {
                self.condition_active = false;
                AlarmState::UnackCleared
            }
            (AlarmState::UnackActive, AlarmEvent::Shelve) => AlarmState::Shelved,
            (AlarmState::UnackActive, AlarmEvent::RemoveFromService) => AlarmState::OutOfService,

            (AlarmState::AckActive, AlarmEvent::Clear) => {
                self.condition_active = false;
                AlarmState::Normal
            }
            (AlarmState::AckActive, AlarmEvent::Shelve) => AlarmState::Shelved,
            (AlarmState::AckActive, AlarmEvent::RemoveFromService) => AlarmState::OutOfService,

            (AlarmState::UnackCleared, AlarmEvent::Acknowledge) => AlarmState::Normal,
            (AlarmState::UnackCleared, AlarmEvent::Activate) => {
                self.condition_active = true;
                AlarmState::UnackActive
            }
            (AlarmState::UnackCleared, AlarmEvent::Shelve) => AlarmState::Shelved,
            (AlarmState::UnackCleared, AlarmEvent::RemoveFromService) => AlarmState::OutOfService,

            (AlarmState::Shelved, AlarmEvent::Activate) => {
                self.condition_active = true;
                AlarmState::Shelved
            }
            (AlarmState::Shelved, AlarmEvent::Clear) => {
                self.condition_active = false;
                AlarmState::Shelved
            }
            (AlarmState::Shelved, AlarmEvent::Unshelve) => {
                if self.condition_active {
                    AlarmState::UnackActive
                } else {
                    AlarmState::Normal
                }
            }
            (AlarmState::Shelved, AlarmEvent::RemoveFromService) => AlarmState::OutOfService,

            (AlarmState::OutOfService, AlarmEvent::Activate) => {
                self.condition_active = true;
                AlarmState::OutOfService
            }
            (AlarmState::OutOfService, AlarmEvent::Clear) => {
                self.condition_active = false;
                AlarmState::OutOfService
            }
            (AlarmState::OutOfService, AlarmEvent::ReturnToService) => {
                if self.condition_active {
                    AlarmState::UnackActive
                } else {
                    AlarmState::Normal
                }
            }

            _ => {
                return Err(CoreError::InvalidAlarmTransition {
                    state: from.as_str(),
                    event: event.as_str(),
                });
            }
        };

        self.state = next;
        self.last_transition_ms = timestamp_ms;
        Ok(AlarmTransition {
            tag_id: self.tag_id,
            from,
            to: next,
            event,
            timestamp_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isa_18_2_standard_ack_and_return_to_normal_cycles() -> CoreResult<()> {
        let mut m = AlarmMachine::new(TagId(10));
        assert_eq!(m.state(), AlarmState::Normal);

        // Cycle 1: Normal -> UnackActive -> AckActive -> Normal
        m.apply(AlarmEvent::Activate, 1_000)?;
        assert_eq!(m.state(), AlarmState::UnackActive);
        m.apply(AlarmEvent::Acknowledge, 2_000)?;
        assert_eq!(m.state(), AlarmState::AckActive);
        m.apply(AlarmEvent::Clear, 3_000)?;
        assert_eq!(m.state(), AlarmState::Normal);

        // Cycle 2: Normal -> UnackActive -> UnackCleared -> Normal
        m.apply(AlarmEvent::Activate, 4_000)?;
        m.apply(AlarmEvent::Clear, 5_000)?;
        assert_eq!(m.state(), AlarmState::UnackCleared);
        m.apply(AlarmEvent::Acknowledge, 6_000)?;
        assert_eq!(m.state(), AlarmState::Normal);

        // Invalid transition: acknowledging in Normal must error.
        let err = m.apply(AlarmEvent::Acknowledge, 7_000);
        assert!(matches!(err, Err(CoreError::InvalidAlarmTransition { .. })));
        Ok(())
    }

    #[test]
    fn isa_18_2_shelved_and_out_of_service_restore_active_condition() -> CoreResult<()> {
        let mut m = AlarmMachine::new(TagId(11));

        // Shelve while normal, activate while shelved, unshelve -> UnackActive.
        m.apply(AlarmEvent::Shelve, 1_000)?;
        assert_eq!(m.state(), AlarmState::Shelved);
        m.apply(AlarmEvent::Activate, 2_000)?;
        assert_eq!(m.state(), AlarmState::Shelved);
        m.apply(AlarmEvent::Unshelve, 3_000)?;
        assert_eq!(m.state(), AlarmState::UnackActive);

        // Remove from service while active, clear while OOS, return to service -> Normal.
        m.apply(AlarmEvent::RemoveFromService, 4_000)?;
        assert_eq!(m.state(), AlarmState::OutOfService);
        m.apply(AlarmEvent::Clear, 5_000)?;
        assert_eq!(m.state(), AlarmState::OutOfService);
        m.apply(AlarmEvent::ReturnToService, 6_000)?;
        assert_eq!(m.state(), AlarmState::Normal);
        Ok(())
    }
}
