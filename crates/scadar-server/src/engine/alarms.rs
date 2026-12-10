use std::collections::BTreeSet;

use scadar_core::{
    AlarmEvent, AlarmMachine, AlarmOutcome, AlarmPriority, AuthSession, Permission, TagId,
    VtqSample,
};
use serde::Serialize;

use super::error::EngineError;
use super::io::{Annunciation, OperatorAction, Outputs};
use super::state::Engine;

#[derive(Serialize)]
struct AlarmPayload<'a> {
    tag: Option<String>,
    priority: Option<AlarmPriority>,
    flood_group: Option<&'a str>,
    actor: Option<&'a str>,
    outcome: &'a AlarmOutcome,
}

const fn event_label(event: AlarmEvent) -> &'static str {
    match event {
        AlarmEvent::Activate => "alarm.activate",
        AlarmEvent::Clear => "alarm.clear",
        AlarmEvent::Acknowledge => "alarm.acknowledge",
        AlarmEvent::Shelve => "alarm.shelve",
        AlarmEvent::Unshelve => "alarm.unshelve",
        AlarmEvent::ShelveExpired => "alarm.shelve_expired",
        AlarmEvent::RemoveFromService => "alarm.remove_from_service",
        AlarmEvent::ReturnToService => "alarm.return_to_service",
        AlarmEvent::BypassExpired => "alarm.bypass_expired",
    }
}

const fn outcome_info(outcome: &AlarmOutcome) -> (&'static str, Option<TagId>) {
    match outcome {
        AlarmOutcome::Transition(t) => (event_label(t.event), Some(t.tag_id)),
        AlarmOutcome::Suppressed { tag_id, .. } => ("alarm.suppressed", Some(*tag_id)),
        AlarmOutcome::Unsuppressed { tag_id, .. } => ("alarm.unsuppressed", Some(*tag_id)),
        AlarmOutcome::QualityAlarm { tag_id, .. } => ("alarm.quality", Some(*tag_id)),
        AlarmOutcome::QualityRestored { tag_id, .. } => ("alarm.quality_restored", Some(*tag_id)),
        AlarmOutcome::FloodEntered { .. } => ("alarm.flood_entered", None),
        AlarmOutcome::FloodExited { .. } => ("alarm.flood_exited", None),
    }
}

impl Engine {
    /// Evaluate the configured limits of the sample's tag, if any.
    pub(super) fn evaluate_alarm(
        &mut self,
        now: i64,
        sample: &VtqSample,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let tag = sample.tag_id;
        let Some(binding) = self.bindings.get(&tag) else {
            return Ok(());
        };
        let active = self
            .alarms
            .machine(tag)
            .is_some_and(AlarmMachine::is_condition_active);
        let in_region = binding
            .limits
            .in_alarm_region(sample.value.as_f64(), active);
        let outcomes = self.alarms.evaluate(tag, in_region, sample.quality, now)?;
        self.emit_alarms(now, outcomes, None, out)
    }

    /// Expire shelves, end floods, and release suppressions.
    pub(super) fn alarm_tick(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        let outcomes = self.alarms.tick(now)?;
        self.emit_alarms(now, outcomes, None, out)
    }

    /// Apply an alarm operator action after the RBAC check.
    pub(super) fn on_alarm_command(
        &mut self,
        now: i64,
        session: &mut AuthSession,
        action: &OperatorAction,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let tag = TagId(action.tag_id());
        let outcomes = match action {
            OperatorAction::Ack { .. } => {
                session.authorize(Permission::AckAlarm, now)?;
                let outcomes = self.alarms.acknowledge(tag, now)?;
                self.replica
                    .acks
                    .insert(tag, (session.username().to_owned(), now));
                outcomes
            }
            OperatorAction::Shelve {
                duration_ms,
                reason,
                ..
            } => {
                session.authorize(Permission::ManageBypass, now)?;
                self.alarms
                    .shelve(tag, now, *duration_ms, reason, session.username())?
            }
            OperatorAction::Unshelve { .. } => {
                session.authorize(Permission::ManageBypass, now)?;
                self.alarms.unshelve(tag, now)?
            }
            OperatorAction::Select { .. }
            | OperatorAction::Approve { .. }
            | OperatorAction::Operate { .. }
            | OperatorAction::Cancel { .. } => Vec::new(),
        };
        self.emit_alarms(now, outcomes, Some(session.username()), out)
    }

    /// Seal every outcome as a critical record, then annunciate it.
    fn emit_alarms(
        &mut self,
        now: i64,
        outcomes: Vec<AlarmOutcome>,
        actor: Option<&str>,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let tags: BTreeSet<TagId> = outcomes.iter().filter_map(|o| outcome_info(o).1).collect();
        for outcome in outcomes {
            let (event_type, tag) = outcome_info(&outcome);
            let binding = tag.and_then(|t| self.bindings.get(&t));
            let priority = binding.map(|b| b.priority);
            let flood_group = binding.and_then(|b| b.flood_group.clone());
            let payload = AlarmPayload {
                tag: tag.map(|t| self.tag_name(t)),
                priority,
                flood_group: flood_group.as_deref(),
                actor,
                outcome: &outcome,
            };
            self.audit.seal(out, now, event_type, &payload)?;
            out.annunciations.push(Annunciation {
                outcome,
                priority,
                flood_group,
            });
        }
        self.replicate_tags(now, &tags, out);
        Ok(())
    }
}
