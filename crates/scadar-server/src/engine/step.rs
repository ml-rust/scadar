use super::error::EngineError;
use super::io::{EngineInput, OperatorCommand, OperatorReply, Outputs};
use super::state::Engine;

impl Engine {
    /// Apply `inputs` in order at `now_ms` and return everything produced.
    ///
    /// Time never runs backwards inside the engine: an earlier `now_ms` is treated as the
    /// latest time seen. The same inputs on the same state always give the same outputs.
    pub fn step(&mut self, now_ms: u64, inputs: Vec<EngineInput>) -> Outputs {
        let now = i64::try_from(now_ms).unwrap_or(i64::MAX).max(self.last_now);
        self.last_now = now;
        let mut out = Outputs::default();
        if inputs.iter().any(|i| matches!(i, EngineInput::Startup))
            && let Err(e) = self.on_startup(now, &mut out)
        {
            out.faults.push(e);
        }
        self.ha_step(now, &mut out);
        for input in inputs {
            if let Err(e) = self.dispatch(now, input, &mut out) {
                out.faults.push(e);
            }
        }
        out
    }

    fn dispatch(
        &mut self,
        now: i64,
        input: EngineInput,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        match input {
            EngineInput::Readings {
                driver_id,
                readings,
            } => self.on_readings(now, &driver_id, readings, out),
            EngineInput::CommLost { driver_id } => self.on_comm_lost(now, &driver_id, out),
            EngineInput::CommRestored { driver_id } => self.comm_up(now, &driver_id, out),
            EngineInput::WriteResult {
                request_id,
                ok,
                detail,
            } => self.on_write_result(now, request_id, ok, &detail, out),
            EngineInput::Operator(cmd) => {
                self.on_operator(now, cmd, out);
                Ok(())
            }
            EngineInput::PeerLease {
                peer_id,
                term,
                lease_expires_at_ms,
            } => self.on_peer_lease(now, &peer_id, term, lease_expires_at_ms, out),
            EngineInput::HaPeer { view } => self.on_ha_peer(now, view, out),
            EngineInput::AlarmState(sync) => self.on_alarm_state(now, sync, out),
            EngineInput::Witness { reachable } => {
                self.witness = reachable;
                Ok(())
            }
            EngineInput::AuthFailure {
                actor,
                peer,
                reason,
            } => self.on_auth_failure(now, &actor, peer.as_deref(), reason.as_deref(), out),
            EngineInput::PeerAuthFailure { peer, reason } => {
                self.on_peer_auth_failure(now, &peer, &reason, out)
            }
            EngineInput::AuthSuccess { actor } => self.on_auth_success(now, &actor, out),
            EngineInput::Logout { actor, peer } => {
                self.on_logout(now, &actor, peer.as_deref(), out)
            }
            EngineInput::DirectoryLogin { actor, issuer } => {
                self.on_directory_login(now, &actor, &issuer, out)
            }
            EngineInput::LoginFallback {
                actor,
                peer,
                issuer,
            } => self.on_login_fallback(now, &actor, peer.as_deref(), &issuer, out),
            EngineInput::AuditExport {
                actor,
                from_sequence,
                records,
            } => self.on_audit_export(now, &actor, from_sequence, records, out),
            EngineInput::IncidentExport(record) => self.on_incident_export(now, &record, out),
            EngineInput::Config(event) => self.on_config_event(now, &event, out),
            EngineInput::ConfigSwap(swap) => {
                self.on_config_swap(now, *swap, out);
                Ok(())
            }
            EngineInput::TimeSample(sample) => self.on_time_sample(now, sample, out),
            EngineInput::Certificates(certs) => self.on_certificates(now, &certs, out),
            EngineInput::Storage(condition) => self.on_storage(now, condition, out),
            EngineInput::Tick => {
                self.on_tick(now, out);
                Ok(())
            }
            // Sealed at the start of the step, before HA and every other input.
            EngineInput::Startup => Ok(()),
            EngineInput::Shutdown { reason } => self.on_shutdown(now, &reason, out),
        }
    }

    fn on_operator(&mut self, now: i64, cmd: OperatorCommand, out: &mut Outputs) {
        let OperatorCommand {
            correlation_id,
            mut session,
            action,
        } = cmd;
        let result = if action.is_control() {
            let result = self.on_control(now, &mut session, &action, out);
            if let Err(e) = &result {
                let actor = session.username().to_owned();
                if let Err(fault) = self.refuse_control(now, &actor, &action, e, out) {
                    out.faults.push(fault);
                }
            }
            result
        } else {
            self.on_alarm_command(now, &mut session, &action, out)
        };
        out.replies.push(OperatorReply {
            correlation_id,
            session,
            result,
        });
    }

    fn on_tick(&mut self, now: i64, out: &mut Outputs) {
        let results = [
            self.mark_stale(now, out),
            self.alarm_tick(now, out),
            self.control_tick(now, out),
            self.security_tick(now, out),
        ];
        out.faults
            .extend(results.into_iter().filter_map(Result::err));
    }
}
