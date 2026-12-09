use scadar_core::{
    AlarmPriority, AuthSession, ControlMode, HaView, Permission, Quality, ReadbackOutcome,
    SboAuditPayload, SecurityEvent, SecurityEventKind, TagId, TagValue, VtqSample, WriteAuthorizer,
    WriteContext, WritePolicy,
};
use serde::Serialize;

use super::error::EngineError;
use super::io::{ConditionChange, DriverWrite, OperatorAction, Outputs, SCADA_READBACK_MISMATCH};
use super::state::{Comm, Engine, PendingWrite, WriteTarget};

/// Fixed part of a write context for one control action.
struct Env {
    tag: TagId,
    policy: WritePolicy,
    now: i64,
    control_mode: ControlMode,
    plc_quality: Quality,
}

impl Env {
    fn ctx<'a>(
        &self,
        command_id: &'a str,
        target_value: TagValue,
        reason_code: &'a str,
    ) -> WriteContext<'a> {
        WriteContext {
            tag_id: self.tag,
            policy: self.policy,
            command_id,
            target_value,
            reason_code,
            now_ms: self.now,
            control_mode: self.control_mode,
            plc_quality: self.plc_quality,
        }
    }
}

#[derive(Serialize)]
struct GrantPayload<'a> {
    request_id: u64,
    driver_id: &'a str,
    fencing_term: u64,
    grant: &'a SboAuditPayload,
}

#[derive(Serialize)]
struct ResultPayload<'a> {
    request_id: u64,
    tag_id: TagId,
    command_id: &'a str,
    driver_id: &'a str,
    ok: bool,
    detail: &'a str,
}

#[derive(Serialize)]
struct RefusalPayload<'a> {
    actor: &'a str,
    action: &'static str,
    tag_id: u32,
    reason: String,
}

impl Engine {
    fn target(&self, tag: TagId) -> Result<WriteTarget, EngineError> {
        self.write_targets
            .get(&tag)
            .cloned()
            .ok_or(EngineError::NotWritable { tag_id: tag.0 })
    }

    fn plc_state(&self, driver_id: &str) -> (ControlMode, Quality) {
        match self.drivers.get(driver_id).map(|d| d.comm) {
            Some(Comm::Up) => (ControlMode::Remote, Quality::Good),
            Some(Comm::Down) => (ControlMode::LocalAuto, Quality::BadCommFailure),
            Some(Comm::Unknown) | None => (ControlMode::LocalAuto, Quality::Uncertain),
        }
    }

    /// Run a control action through SBO and the write authorizer.
    pub(super) fn on_control(
        &mut self,
        now: i64,
        session: &mut AuthSession,
        action: &OperatorAction,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if self.shadow {
            return Err(EngineError::ShadowMode);
        }
        if self.stopping {
            return Err(EngineError::Stopping);
        }
        let tag = TagId(action.tag_id());
        let target = self.target(tag)?;
        let (control_mode, plc_quality) = self.plc_state(&target.driver_id);
        let ha = HaView::from_controller(&self.ha, now);
        let env = Env {
            tag,
            policy: target.policy,
            now,
            control_mode,
            plc_quality,
        };
        match action {
            OperatorAction::Select {
                command_id,
                value,
                reason,
                ..
            } => {
                let c = env.ctx(command_id, value.clone(), reason);
                let p = WriteAuthorizer::select(&c, session, &mut self.sbo, &ha, &self.fence)?;
                self.seal_sbo(now, &p, out)
            }
            OperatorAction::Approve { command_id, .. } => {
                let p = WriteAuthorizer::approve(tag, command_id, now, session, &mut self.sbo)?;
                self.seal_sbo(now, &p, out)
            }
            OperatorAction::Cancel {
                command_id, reason, ..
            } => {
                session.authorize(Permission::OperateControl, now)?;
                let p =
                    self.sbo
                        .cancel(tag, command_id, session.username(), reason.as_str(), now)?;
                self.seal_sbo(now, &p, out)
            }
            OperatorAction::Operate {
                command_id,
                value,
                reason,
                ..
            } => {
                let request_id = self.next_request_id;
                let following = request_id
                    .checked_add(1)
                    .ok_or(EngineError::RequestIdsExhausted)?;
                let c = env.ctx(command_id, value.clone(), reason);
                let grant =
                    WriteAuthorizer::authorize(&c, session, &mut self.sbo, &ha, &mut self.fence)?;
                self.next_request_id = following;
                let payload = GrantPayload {
                    request_id,
                    driver_id: &target.driver_id,
                    fencing_term: grant.fencing_term,
                    grant: &grant.audit,
                };
                let grant_sequence =
                    self.audit
                        .seal(out, now, grant.audit.event_type(), &payload)?;
                self.pending.insert(
                    request_id,
                    PendingWrite {
                        tag_id: tag,
                        command_id: command_id.clone(),
                        value: value.clone(),
                        driver_id: target.driver_id.clone(),
                        deadline_ms: now.saturating_add(self.options.write_timeout_ms),
                    },
                );
                out.driver_writes.push(DriverWrite {
                    request_id,
                    driver_id: target.driver_id,
                    tag_id: tag.0,
                    value: value.clone(),
                    fencing_term: grant.fencing_term,
                    grant_sequence,
                });
                Ok(())
            }
            OperatorAction::Ack { .. }
            | OperatorAction::Shelve { .. }
            | OperatorAction::Unshelve { .. } => Ok(()),
        }
    }

    pub(super) fn seal_sbo(
        &mut self,
        now: i64,
        payload: &SboAuditPayload,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let json = payload.to_canonical_json()?;
        self.audit
            .seal_json(out, now, payload.event_type(), json)
            .map(|_| ())
    }

    /// Audit a refused control action and report it to the SIEM.
    pub(super) fn refuse_control(
        &mut self,
        now: i64,
        actor: &str,
        action: &OperatorAction,
        reason: &EngineError,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let payload = RefusalPayload {
            actor,
            action: action.label(),
            tag_id: action.tag_id(),
            reason: reason.to_string(),
        };
        self.audit.seal(out, now, "control.refused", &payload)?;
        let event = SecurityEvent::new(
            SecurityEventKind::WriteDenied,
            SecurityEventKind::WriteDenied.default_severity(),
            now,
            self.node_id.clone(),
            self.options.app_name.clone(),
            actor,
            format!(
                "{} on tag {} refused: {reason}",
                action.label(),
                action.tag_id()
            ),
        )
        .with_detail("tag_id", action.tag_id().to_string())
        .with_detail("action", action.label());
        self.emit_security(now, event, out)
    }

    /// Seal a driver write result and arm the readback check on success.
    pub(super) fn on_write_result(
        &mut self,
        now: i64,
        request_id: u64,
        ok: bool,
        detail: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let pending = self
            .pending
            .remove(&request_id)
            .ok_or(EngineError::UnknownWriteRequest { request_id })?;
        self.seal_result(now, request_id, &pending, ok, detail, out)?;
        if ok {
            self.readback.arm(
                pending.tag_id,
                pending.command_id,
                pending.value,
                now,
                self.options.readback_timeout_ms,
            )?;
        }
        Ok(())
    }

    fn seal_result(
        &mut self,
        now: i64,
        request_id: u64,
        pending: &PendingWrite,
        ok: bool,
        detail: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let payload = ResultPayload {
            request_id,
            tag_id: pending.tag_id,
            command_id: &pending.command_id,
            driver_id: &pending.driver_id,
            ok,
            detail,
        };
        self.audit
            .seal(out, now, "control.result", &payload)
            .map(|_| ())
    }

    /// Compare a fresh reading with an armed readback expectation.
    pub(super) fn check_readback(
        &mut self,
        now: i64,
        sample: &VtqSample,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if let Some(outcome) = self.readback.observe(sample, now) {
            self.readback_outcome(now, &outcome, out)?;
        }
        Ok(())
    }

    fn readback_outcome(
        &mut self,
        now: i64,
        outcome: &ReadbackOutcome,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.audit.seal(out, now, "control.readback", outcome)?;
        let (tag, active) = match outcome {
            ReadbackOutcome::Confirmed { tag_id, .. } => (*tag_id, false),
            ReadbackOutcome::Mismatch { tag_id, .. } => (*tag_id, true),
        };
        let changed = if active {
            self.mismatched.insert(tag)
        } else {
            self.mismatched.remove(&tag)
        };
        if changed {
            out.conditions.push(ConditionChange {
                code: SCADA_READBACK_MISMATCH,
                subject: self.tag_name(tag),
                priority: AlarmPriority::High,
                active,
            });
        }
        Ok(())
    }

    /// Expire SBO reservations, unanswered writes, and overdue readbacks.
    pub(super) fn control_tick(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        for payload in self.sbo.purge_expired(now) {
            self.seal_sbo(now, &payload, out)?;
        }
        let overdue: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(id, p)| (now > p.deadline_ms).then_some(*id))
            .collect();
        for request_id in overdue {
            if let Some(pending) = self.pending.remove(&request_id) {
                self.seal_result(now, request_id, &pending, false, "timeout", out)?;
            }
        }
        for outcome in self.readback.tick(now) {
            self.readback_outcome(now, &outcome, out)?;
        }
        Ok(())
    }
}
