use serde::{Deserialize, Serialize};

use super::bypass::{BypassCategory, BypassEntry, BypassLimits, RemoveFromServiceRequest};
use super::quality_eval::QualityAlarmKind;
use super::state::{AlarmEvent, AlarmPriority, AlarmState, AlarmTransition};
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Deterministic ISA-18.2 alarm state machine for a single tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmMachine {
    tag_id: TagId,
    state: AlarmState,
    condition_active: bool,
    last_transition_ms: i64,
    #[serde(default)]
    priority: AlarmPriority,
    #[serde(default)]
    bypass: Option<BypassEntry>,
    #[serde(default)]
    limits: BypassLimits,
    #[serde(default)]
    quality_alarm: Option<QualityAlarmKind>,
}

impl AlarmMachine {
    /// Create a new alarm state machine in [`AlarmState::Normal`] with Medium priority.
    #[must_use]
    pub fn new(tag_id: TagId) -> Self {
        Self {
            tag_id,
            state: AlarmState::Normal,
            condition_active: false,
            last_transition_ms: 0,
            priority: AlarmPriority::Medium,
            bypass: None,
            limits: BypassLimits::DEFAULT,
            quality_alarm: None,
        }
    }

    /// Return the machine with `priority` set.
    #[must_use]
    pub fn with_priority(mut self, priority: AlarmPriority) -> Self {
        self.priority = priority;
        self
    }

    /// Return the machine with bypass duration `limits` set.
    #[must_use]
    pub fn with_limits(mut self, limits: BypassLimits) -> Self {
        self.limits = limits;
        self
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

    /// Return the alarm priority.
    #[must_use]
    pub const fn priority(&self) -> AlarmPriority {
        self.priority
    }

    /// Return `true` if the underlying physical alarm condition is currently active.
    #[must_use]
    pub const fn is_condition_active(&self) -> bool {
        self.condition_active
    }

    /// Return the active shelve or out-of-service record, if any.
    #[must_use]
    pub const fn bypass_entry(&self) -> Option<&BypassEntry> {
        self.bypass.as_ref()
    }

    /// Return the active quality alarm, if any.
    #[must_use]
    pub const fn quality_alarm(&self) -> Option<QualityAlarmKind> {
        self.quality_alarm
    }

    pub(crate) const fn set_quality_alarm(&mut self, kind: Option<QualityAlarmKind>) {
        self.quality_alarm = kind;
    }

    /// Record the physical condition without changing the lifecycle state (suppressed alarms).
    pub(crate) const fn set_condition(&mut self, active: bool) {
        self.condition_active = active;
    }

    fn check_time(&self, timestamp_ms: i64) -> CoreResult<()> {
        if timestamp_ms < self.last_transition_ms {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: self.last_transition_ms,
                found_ms: timestamp_ms,
            });
        }
        Ok(())
    }

    const fn restored_state(&self) -> AlarmState {
        if self.condition_active {
            AlarmState::UnackActive
        } else {
            AlarmState::Normal
        }
    }

    fn commit(
        &mut self,
        from: AlarmState,
        to: AlarmState,
        event: AlarmEvent,
        timestamp_ms: i64,
    ) -> AlarmTransition {
        self.state = to;
        self.last_transition_ms = timestamp_ms;
        AlarmTransition {
            tag_id: self.tag_id,
            from,
            to,
            event,
            timestamp_ms,
        }
    }

    /// Apply an [`AlarmEvent`] at `timestamp_ms` and return the resulting [`AlarmTransition`].
    ///
    /// [`AlarmEvent::Shelve`] and [`AlarmEvent::RemoveFromService`] always fail with
    /// [`CoreError::DurationRequired`]; use [`Self::shelve`] and [`Self::remove_from_service`].
    pub fn apply(&mut self, event: AlarmEvent, timestamp_ms: i64) -> CoreResult<AlarmTransition> {
        use AlarmEvent as E;
        use AlarmState as S;
        if matches!(event, E::Shelve | E::RemoveFromService) {
            return Err(CoreError::DurationRequired {
                event: event.as_str(),
            });
        }
        self.check_time(timestamp_ms)?;
        let from = self.state;
        let next = match (from, event) {
            (S::Normal | S::UnackCleared, E::Activate) => {
                self.condition_active = true;
                S::UnackActive
            }
            (S::UnackActive, E::Acknowledge) => S::AckActive,
            (S::UnackActive, E::Clear) => {
                self.condition_active = false;
                S::UnackCleared
            }
            (S::AckActive, E::Clear) => {
                self.condition_active = false;
                S::Normal
            }
            (S::UnackCleared, E::Acknowledge) => S::Normal,
            (S::Shelved | S::OutOfService, E::Activate) => {
                self.condition_active = true;
                from
            }
            (S::Shelved | S::OutOfService, E::Clear) => {
                self.condition_active = false;
                from
            }
            (S::Shelved, E::Unshelve | E::ShelveExpired)
            | (S::OutOfService, E::ReturnToService | E::BypassExpired) => self.restored_state(),
            _ => {
                return Err(CoreError::InvalidAlarmTransition {
                    state: from.as_str(),
                    event: event.as_str(),
                });
            }
        };
        if matches!(
            event,
            E::Unshelve | E::ShelveExpired | E::ReturnToService | E::BypassExpired
        ) {
            self.bypass = None;
        }
        Ok(self.commit(from, next, event, timestamp_ms))
    }

    /// Shelve the alarm for `duration_ms`, bounded by the machine's shelve limit.
    pub fn shelve(
        &mut self,
        now_ms: i64,
        duration_ms: i64,
        reason: &str,
        by: &str,
    ) -> CoreResult<AlarmTransition> {
        self.enter_bypass(
            now_ms,
            BypassCategory::Shelved,
            duration_ms,
            reason,
            ("by", by),
            None,
        )
    }

    /// Remove the alarm from service for `duration_ms`, bounded by the limit for `kind`.
    pub fn remove_from_service(
        &mut self,
        now_ms: i64,
        req: RemoveFromServiceRequest<'_>,
    ) -> CoreResult<AlarmTransition> {
        self.enter_bypass(
            now_ms,
            BypassCategory::Oos(req.kind),
            req.duration_ms,
            req.reason,
            ("authorized_by", req.authorized_by),
            req.work_order,
        )
    }

    fn enter_bypass(
        &mut self,
        now_ms: i64,
        kind: BypassCategory,
        duration_ms: i64,
        reason: &str,
        actor: (&'static str, &str),
        work_order: Option<&str>,
    ) -> CoreResult<AlarmTransition> {
        self.check_time(now_ms)?;
        if reason.trim().is_empty() {
            return Err(CoreError::EmptyField { field: "reason" });
        }
        if actor.1.trim().is_empty() {
            return Err(CoreError::EmptyField { field: actor.0 });
        }
        if work_order.is_some_and(|w| w.trim().is_empty()) {
            return Err(CoreError::EmptyField {
                field: "work_order",
            });
        }
        let expires_at_ms = self.limits.deadline(kind, now_ms, duration_ms)?;
        let from = self.state;
        let (target, event, allowed) = match kind {
            BypassCategory::Shelved => (
                AlarmState::Shelved,
                AlarmEvent::Shelve,
                !matches!(from, AlarmState::Shelved | AlarmState::OutOfService),
            ),
            BypassCategory::Oos(_) => (
                AlarmState::OutOfService,
                AlarmEvent::RemoveFromService,
                from != AlarmState::OutOfService,
            ),
        };
        if !allowed {
            return Err(CoreError::InvalidAlarmTransition {
                state: from.as_str(),
                event: event.as_str(),
            });
        }
        self.bypass = Some(BypassEntry {
            tag_id: self.tag_id,
            kind,
            expires_at_ms,
            reason: reason.to_owned(),
            by: actor.1.to_owned(),
            work_order: work_order.map(str::to_owned),
        });
        Ok(self.commit(from, target, event, now_ms))
    }

    /// Unshelve the alarm; returns to `UnackActive` if the condition is active, else `Normal`.
    pub fn unshelve(&mut self, now_ms: i64) -> CoreResult<AlarmTransition> {
        self.apply(AlarmEvent::Unshelve, now_ms)
    }

    /// Return the alarm to service; returns to `UnackActive` if active, else `Normal`.
    pub fn return_to_service(&mut self, now_ms: i64) -> CoreResult<AlarmTransition> {
        self.apply(AlarmEvent::ReturnToService, now_ms)
    }

    /// Take the operator state another node holds for this alarm: whether no
    /// acknowledgement is pending and the active shelve or out-of-service record.
    ///
    /// The process condition stays as this machine measured it; only the lifecycle state is
    /// rebuilt from it: a bypass gives `Shelved` or `OutOfService`, otherwise an active
    /// condition gives `AckActive` or `UnackActive` and an inactive one `Normal` or
    /// `UnackCleared`. No transition is produced and the transition clock is untouched.
    /// Returns `true` when the state or bypass changed.
    pub fn adopt_operator_state(&mut self, acked: bool, bypass: Option<BypassEntry>) -> bool {
        let state = match (&bypass, self.condition_active, acked) {
            (Some(b), _, _) if b.kind == BypassCategory::Shelved => AlarmState::Shelved,
            (Some(_), _, _) => AlarmState::OutOfService,
            (None, true, true) => AlarmState::AckActive,
            (None, true, false) => AlarmState::UnackActive,
            (None, false, true) => AlarmState::Normal,
            (None, false, false) => AlarmState::UnackCleared,
        };
        let bypass = bypass.map(|b| BypassEntry {
            tag_id: self.tag_id,
            ..b
        });
        let changed = state != self.state || bypass != self.bypass;
        self.state = state;
        self.bypass = bypass;
        changed
    }

    /// End an expired shelve or out-of-service window.
    ///
    /// Returns `Ok(None)` when no bypass is active or its deadline has not been reached;
    /// a bypass expires at exactly `expires_at_ms`.
    pub fn expire(&mut self, now_ms: i64) -> CoreResult<Option<AlarmTransition>> {
        let Some(expires_at_ms) = self.bypass.as_ref().map(|e| e.expires_at_ms) else {
            return Ok(None);
        };
        if now_ms < expires_at_ms {
            return Ok(None);
        }
        let event = match self.state {
            AlarmState::Shelved => AlarmEvent::ShelveExpired,
            AlarmState::OutOfService => AlarmEvent::BypassExpired,
            _ => return Ok(None),
        };
        self.apply(event, now_ms).map(Some)
    }
}
