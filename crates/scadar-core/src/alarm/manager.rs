use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::bypass::{BypassBanner, BypassEntry, BypassLimits, RemoveFromServiceRequest};
use super::flood::{FloodChange, FloodConfig, FloodDetector, FloodReport};
use super::machine::AlarmMachine;
use super::outcome::AlarmOutcome;
use super::quality_eval::quality_delta;
use super::state::{AlarmEvent, AlarmState};
use super::suppression::{self, FloodSuppression, SuppressionGroup, SuppressionReason};
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::TagId;

/// Alarm management policy: bypass limits, flood detection, and optional flood suppression.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmPolicy {
    /// Maximum shelve and out-of-service durations.
    pub bypass: BypassLimits,
    /// Flood detection thresholds.
    pub flood: FloodConfig,
    /// Optional flood-only suppression.
    pub flood_suppression: FloodSuppression,
}

impl AlarmPolicy {
    /// Validate every policy section.
    pub fn validate(&self) -> CoreResult<()> {
        self.bypass.validate()?;
        self.flood.validate()?;
        self.flood_suppression.validate()
    }
}

/// Deterministic alarm manager: one machine per tag plus flood and suppression handling.
///
/// Time is supplied by callers in Unix milliseconds and must not regress across calls.
#[derive(Debug, Clone)]
pub struct AlarmManager {
    machines: BTreeMap<TagId, AlarmMachine>,
    policy: AlarmPolicy,
    flood: FloodDetector,
    groups: BTreeMap<String, SuppressionGroup>,
    suppressed: BTreeMap<TagId, SuppressionReason>,
    last_ms: Option<i64>,
}

fn flood_outcome(change: FloodChange, timestamp_ms: i64) -> AlarmOutcome {
    match change {
        FloodChange::Entered { count_in_window } => AlarmOutcome::FloodEntered {
            count_in_window,
            timestamp_ms,
        },
        FloodChange::Exited {
            count_in_window,
            duration_ms,
        } => AlarmOutcome::FloodExited {
            count_in_window,
            duration_ms,
            timestamp_ms,
        },
    }
}

impl AlarmManager {
    /// Create a manager from a validated `policy`.
    pub fn new(policy: AlarmPolicy) -> CoreResult<Self> {
        policy.validate()?;
        Ok(Self {
            machines: BTreeMap::new(),
            policy,
            flood: FloodDetector::new(policy.flood)?,
            groups: BTreeMap::new(),
            suppressed: BTreeMap::new(),
            last_ms: None,
        })
    }

    /// Register a machine; the policy's bypass limits are applied to it.
    pub fn insert(&mut self, machine: AlarmMachine) -> CoreResult<()> {
        let tag = machine.tag_id();
        if self.machines.contains_key(&tag) {
            return Err(CoreError::DuplicateAlarmTag { tag_id: tag.0 });
        }
        self.machines
            .insert(tag, machine.with_limits(self.policy.bypass));
        Ok(())
    }

    /// Remove the machine for `tag`, with any suppression it carries, and return it.
    ///
    /// Used when a configuration reload drops the alarm; the caller records its last state.
    pub fn remove(&mut self, tag: TagId) -> Option<AlarmMachine> {
        self.suppressed.remove(&tag);
        self.machines.remove(&tag)
    }

    /// Register a designed suppression group.
    pub fn add_group(&mut self, group: SuppressionGroup) -> CoreResult<()> {
        group.validate()?;
        if self.groups.contains_key(&group.id) {
            return Err(CoreError::DuplicateSuppressionGroup { id: group.id });
        }
        self.groups.insert(group.id.clone(), group);
        Ok(())
    }

    /// Return the machine for `tag`.
    #[must_use]
    pub fn machine(&self, tag: TagId) -> Option<&AlarmMachine> {
        self.machines.get(&tag)
    }

    /// Return the active policy.
    #[must_use]
    pub const fn policy(&self) -> &AlarmPolicy {
        &self.policy
    }

    fn advance(&mut self, now_ms: i64) -> CoreResult<()> {
        if let Some(prev) = self.last_ms
            && now_ms < prev
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev,
                found_ms: now_ms,
            });
        }
        self.last_ms = Some(now_ms);
        Ok(())
    }

    fn machine_ref(&self, tag: TagId) -> CoreResult<&AlarmMachine> {
        self.machines
            .get(&tag)
            .ok_or(CoreError::AlarmTagNotFound { tag_id: tag.0 })
    }

    fn machine_mut(&mut self, tag: TagId) -> CoreResult<&mut AlarmMachine> {
        self.machines
            .get_mut(&tag)
            .ok_or(CoreError::AlarmTagNotFound { tag_id: tag.0 })
    }

    fn note_annunciation(&mut self, now_ms: i64, out: &mut Vec<AlarmOutcome>) -> CoreResult<()> {
        if let Some(change) = self.flood.record(now_ms)? {
            out.push(flood_outcome(change, now_ms));
        }
        Ok(())
    }

    fn release_suppression(&mut self, tag: TagId, now_ms: i64, out: &mut Vec<AlarmOutcome>) {
        if let Some(reason) = self.suppressed.remove(&tag) {
            out.push(AlarmOutcome::Unsuppressed {
                tag_id: tag,
                reason,
                timestamp_ms: now_ms,
            });
        }
    }

    /// Evaluate one sample. Bad, stale, or config-error quality never raises or clears the
    /// process alarm; it holds the condition and raises a separate quality alarm instead.
    pub fn evaluate(
        &mut self,
        tag: TagId,
        in_alarm_region: bool,
        quality: Quality,
        now_ms: i64,
    ) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let mut out = Vec::new();
        let delta = quality_delta(self.machine_ref(tag)?.quality_alarm(), quality);
        let bypassed = matches!(
            self.machine_ref(tag)?.state(),
            AlarmState::Shelved | AlarmState::OutOfService
        );
        self.machine_mut(tag)?.set_quality_alarm(delta.next);
        if let Some(kind) = delta.restored {
            out.push(AlarmOutcome::QualityRestored {
                tag_id: tag,
                kind,
                timestamp_ms: now_ms,
            });
        }
        if let Some(kind) = delta.raised {
            out.push(AlarmOutcome::QualityAlarm {
                tag_id: tag,
                kind,
                timestamp_ms: now_ms,
            });
            if !bypassed {
                self.note_annunciation(now_ms, &mut out)?;
            }
        }
        if delta.evaluate_process {
            self.evaluate_process(tag, in_alarm_region, now_ms, &mut out)?;
        }
        Ok(out)
    }

    fn reason_for(&self, tag: TagId, priority: super::AlarmPriority) -> Option<SuppressionReason> {
        suppression::reason_for(
            &self.groups,
            &self.machines,
            self.policy.flood_suppression,
            self.flood.in_flood(),
            tag,
            priority,
        )
    }

    fn evaluate_process(
        &mut self,
        tag: TagId,
        in_region: bool,
        now_ms: i64,
        out: &mut Vec<AlarmOutcome>,
    ) -> CoreResult<()> {
        let (state, active, priority) = {
            let m = self.machine_ref(tag)?;
            (m.state(), m.is_condition_active(), m.priority())
        };
        if in_region == active {
            return Ok(());
        }
        if in_region {
            let annunciates = matches!(state, AlarmState::Normal | AlarmState::UnackCleared);
            if annunciates && let Some(reason) = self.reason_for(tag, priority) {
                self.machine_mut(tag)?.set_condition(true);
                self.suppressed.insert(tag, reason.clone());
                out.push(AlarmOutcome::Suppressed {
                    tag_id: tag,
                    reason,
                    timestamp_ms: now_ms,
                });
                return Ok(());
            }
            let t = self.machine_mut(tag)?.apply(AlarmEvent::Activate, now_ms)?;
            out.push(AlarmOutcome::Transition(t));
            if annunciates {
                self.note_annunciation(now_ms, out)?;
            }
        } else if self.suppressed.contains_key(&tag) {
            self.machine_mut(tag)?.set_condition(false);
            self.release_suppression(tag, now_ms, out);
        } else {
            let t = self.machine_mut(tag)?.apply(AlarmEvent::Clear, now_ms)?;
            out.push(AlarmOutcome::Transition(t));
        }
        Ok(())
    }

    /// Operator acknowledgement.
    pub fn acknowledge(&mut self, tag: TagId, now_ms: i64) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let t = self
            .machine_mut(tag)?
            .apply(AlarmEvent::Acknowledge, now_ms)?;
        Ok(vec![AlarmOutcome::Transition(t)])
    }

    /// Shelve `tag` for a bounded `duration_ms`.
    pub fn shelve(
        &mut self,
        tag: TagId,
        now_ms: i64,
        duration_ms: i64,
        reason: &str,
        by: &str,
    ) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let t = self
            .machine_mut(tag)?
            .shelve(now_ms, duration_ms, reason, by)?;
        let mut out = vec![AlarmOutcome::Transition(t)];
        self.release_suppression(tag, now_ms, &mut out);
        Ok(out)
    }

    /// Unshelve `tag`. Re-entry is not counted as an annunciation.
    pub fn unshelve(&mut self, tag: TagId, now_ms: i64) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let t = self.machine_mut(tag)?.unshelve(now_ms)?;
        Ok(vec![AlarmOutcome::Transition(t)])
    }

    /// Remove `tag` from service for a bounded `duration_ms`.
    pub fn remove_from_service(
        &mut self,
        tag: TagId,
        now_ms: i64,
        req: RemoveFromServiceRequest<'_>,
    ) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let t = self.machine_mut(tag)?.remove_from_service(now_ms, req)?;
        let mut out = vec![AlarmOutcome::Transition(t)];
        self.release_suppression(tag, now_ms, &mut out);
        Ok(out)
    }

    /// Take the operator state another node holds for `tag` without raising or clearing the
    /// process condition; see [`AlarmMachine::adopt_operator_state`]. An alarm held back by
    /// suppression keeps its state unless a bypass arrives, which ends the suppression
    /// without an outcome. Returns `true` when the state or bypass changed.
    pub fn adopt_operator_state(
        &mut self,
        tag: TagId,
        acked: bool,
        bypass: Option<BypassEntry>,
    ) -> CoreResult<bool> {
        self.machine_ref(tag)?;
        if self.suppressed.contains_key(&tag) {
            if bypass.is_none() {
                return Ok(false);
            }
            self.suppressed.remove(&tag);
        }
        self.machine_mut(tag)
            .map(|m| m.adopt_operator_state(acked, bypass))
    }

    /// Return `tag` to service. Re-entry is not counted as an annunciation.
    pub fn return_to_service(&mut self, tag: TagId, now_ms: i64) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let t = self.machine_mut(tag)?.return_to_service(now_ms)?;
        Ok(vec![AlarmOutcome::Transition(t)])
    }

    /// Advance time: end expired bypasses, end flood, and annunciate alarms whose suppression
    /// lifted. Outcomes are ordered by tag within each phase. Repeating the same `now_ms`
    /// yields no further outcomes.
    pub fn tick(&mut self, now_ms: i64) -> CoreResult<Vec<AlarmOutcome>> {
        self.advance(now_ms)?;
        let mut out = Vec::new();
        for machine in self.machines.values_mut() {
            if let Some(t) = machine.expire(now_ms)? {
                out.push(AlarmOutcome::Transition(t));
            }
        }
        if let Some(change) = self.flood.tick(now_ms)? {
            out.push(flood_outcome(change, now_ms));
        }
        let tags: Vec<TagId> = self.suppressed.keys().copied().collect();
        for tag in tags {
            let priority = self.machine_ref(tag)?.priority();
            if self.reason_for(tag, priority).is_some() {
                continue;
            }
            self.release_suppression(tag, now_ms, &mut out);
            let (state, active) = {
                let m = self.machine_ref(tag)?;
                (m.state(), m.is_condition_active())
            };
            if active && matches!(state, AlarmState::Normal | AlarmState::UnackCleared) {
                let t = self.machine_mut(tag)?.apply(AlarmEvent::Activate, now_ms)?;
                out.push(AlarmOutcome::Transition(t));
                self.note_annunciation(now_ms, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Return the operator bypass banner derived from current machine state.
    #[must_use]
    pub fn banner(&self) -> BypassBanner {
        BypassBanner::from_machines(self.machines.values())
    }

    /// Return flood KPIs.
    #[must_use]
    pub fn flood_report(&self) -> FloodReport {
        self.flood.report()
    }

    /// Return every alarm whose annunciation is currently suppressed.
    #[must_use]
    pub fn suppressed(&self) -> BTreeMap<TagId, SuppressionReason> {
        self.suppressed.clone()
    }
}
