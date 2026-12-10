use scadar_core::{
    AggregateOutcome, CertEntry, LDAP_USER_PREFIX, SecurityEvent, SecurityEventKind,
    SecuritySeverity, SystemCondition, TimeSample, TimeSyncUpdate,
};
use serde::Serialize;

use super::error::EngineError;
use super::io::{ConditionChange, Outputs};
use super::state::Engine;

#[derive(Serialize)]
struct ConditionPayload<'a> {
    code: &'a str,
    active: bool,
}

/// Audit event type sealed by [`super::EngineInput::Logout`].
pub const AUTH_LOGOUT: &str = "auth.logout";

#[derive(Serialize)]
struct LogoutPayload<'a> {
    actor: &'a str,
    peer: Option<&'a str>,
}

const CLOCK_SUBJECT: &str = "clock";
const STORAGE_SUBJECT: &str = "storage";

impl Engine {
    fn security_event(
        &self,
        kind: SecurityEventKind,
        severity: SecuritySeverity,
        now: i64,
        actor: &str,
        message: String,
    ) -> SecurityEvent {
        SecurityEvent::new(
            kind,
            severity,
            now,
            self.node_id.clone(),
            self.options.app_name.clone(),
            actor,
            message,
        )
    }

    /// Rate-limit an event; a forwarded event is sealed and sent to the SIEM.
    pub(super) fn emit_security(
        &mut self,
        now: i64,
        event: SecurityEvent,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        match self.aggregator.offer(event) {
            AggregateOutcome::Emit(event) | AggregateOutcome::EmitSummary { event, .. } => {
                self.forward(now, event, out)
            }
            AggregateOutcome::Suppressed => Ok(()),
        }
    }

    fn forward(
        &mut self,
        now: i64,
        event: SecurityEvent,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.audit.seal(out, now, event.kind.event_type(), &event)?;
        out.siem.push(event);
        Ok(())
    }

    pub(super) fn on_auth_failure(
        &mut self,
        now: i64,
        actor: &str,
        peer: Option<&str>,
        reason: Option<&str>,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let mut event = self.security_event(
            SecurityEventKind::Auth,
            SecuritySeverity::Warning,
            now,
            actor,
            format!("authentication failed for {actor}"),
        );
        if let Some(peer) = peer {
            event = event.with_detail("peer", peer);
        }
        if let Some(reason) = reason {
            event = event.with_detail("reason", reason);
        }
        self.emit_security(now, event.with_detail("outcome", "failure"), out)?;
        if let Some(burst) = self.burst.record_failure(actor, now) {
            self.emit_security(now, burst, out)?;
        }
        Ok(())
    }

    pub(super) fn on_peer_auth_failure(
        &mut self,
        now: i64,
        peer: &str,
        reason: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let event = self
            .security_event(
                SecurityEventKind::Auth,
                SecuritySeverity::Warning,
                now,
                "ha-peer",
                format!("HA pair link refused peer {peer}"),
            )
            .with_detail("peer", peer)
            .with_detail("reason", reason)
            .with_detail("outcome", "failure");
        self.emit_security(now, event, out)
    }

    pub(super) fn on_auth_success(
        &mut self,
        now: i64,
        actor: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.burst.record_success(actor);
        let event = self.security_event(
            SecurityEventKind::Auth,
            SecurityEventKind::Auth.default_severity(),
            now,
            actor,
            format!("authentication succeeded for {actor}"),
        );
        self.emit_security(now, event.with_detail("outcome", "success"), out)
    }

    /// Seal one `auth.logout` record naming the user whose session ended.
    pub(super) fn on_logout(
        &mut self,
        now: i64,
        actor: &str,
        peer: Option<&str>,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.audit
            .seal(out, now, AUTH_LOGOUT, &LogoutPayload { actor, peer })
            .map(|_| ())
    }

    pub(super) fn on_directory_login(
        &mut self,
        now: i64,
        actor: &str,
        issuer: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.burst.record_success(actor);
        let event = self
            .security_event(
                SecurityEventKind::Auth,
                SecurityEventKind::Auth.default_severity(),
                now,
                actor,
                format!("authentication succeeded for {actor}"),
            )
            .with_detail("outcome", "success")
            .with_detail("method", directory_method(actor))
            .with_detail("issuer", issuer);
        self.emit_security(now, event, out)
    }

    /// Every fallback use is forwarded, past the rate limiter: a local login while the
    /// directory is down must always reach the SIEM.
    pub(super) fn on_login_fallback(
        &mut self,
        now: i64,
        actor: &str,
        peer: Option<&str>,
        issuer: &str,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let mut event = self
            .security_event(
                SecurityEventKind::Auth,
                SecuritySeverity::Warning,
                now,
                actor,
                format!("local sign-in fallback used by {actor}: directory unreachable"),
            )
            .with_detail("outcome", "fallback")
            .with_detail("issuer", issuer);
        if let Some(peer) = peer {
            event = event.with_detail("peer", peer);
        }
        self.forward(now, event, out)
    }

    pub(super) fn on_time_sample(
        &mut self,
        now: i64,
        sample: TimeSample,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let update = self.timesync.observe(sample);
        self.apply_time_update(now, update, out)
    }

    fn apply_time_update(
        &mut self,
        now: i64,
        update: TimeSyncUpdate,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if let Some(t) = update.transition {
            let event = t.to_security_event(self.node_id.clone(), self.options.app_name.clone());
            self.emit_security(now, event, out)?;
        }
        out.conditions
            .extend(update.conditions.iter().map(|c| ConditionChange {
                code: c.code,
                subject: CLOCK_SUBJECT.to_owned(),
                priority: c.priority,
                active: c.active,
            }));
        if let Some(step) = update.step {
            let event =
                step.to_security_event(self.node_id.clone(), self.options.app_name.clone(), now);
            self.emit_security(now, event, out)?;
        }
        Ok(())
    }

    pub(super) fn on_certificates(
        &mut self,
        now: i64,
        certs: &[CertEntry],
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        for change in self.certs.evaluate(certs, now) {
            let event =
                change.to_security_event(self.node_id.clone(), self.options.app_name.clone(), now);
            self.emit_security(now, event, out)?;
        }
        Ok(())
    }

    /// Seal and annunciate a storage condition reported by the host's ingest queue.
    pub(super) fn on_storage(
        &mut self,
        now: i64,
        condition: SystemCondition,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let payload = ConditionPayload {
            code: condition.code,
            active: condition.active,
        };
        self.audit.seal(out, now, "system.condition", &payload)?;
        out.conditions.push(ConditionChange {
            code: condition.code,
            subject: STORAGE_SUBJECT.to_owned(),
            priority: condition.priority,
            active: condition.active,
        });
        Ok(())
    }

    /// Detect stale clock samples and flush rate-limit summaries once per window.
    pub(super) fn security_tick(&mut self, now: i64, out: &mut Outputs) -> Result<(), EngineError> {
        let update = self.timesync.tick(now);
        self.apply_time_update(now, update, out)?;
        if now.saturating_sub(self.last_flush_ms) >= self.aggregator_window_ms {
            self.last_flush_ms = now;
            for event in self.aggregator.flush(now) {
                self.forward(now, event, out)?;
            }
        }
        Ok(())
    }
}

/// Sign-in method of a directory actor, from its reserved prefix.
fn directory_method(actor: &str) -> &'static str {
    if actor.starts_with(LDAP_USER_PREFIX) {
        "ldap"
    } else {
        "oidc"
    }
}
