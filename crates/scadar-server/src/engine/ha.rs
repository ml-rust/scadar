use scadar_core::{CoreError, HaRole, HaTransition, HaTransitionKind};

use super::error::EngineError;
use super::io::Outputs;
use super::state::{Comm, Engine};

fn absorb(
    result: Result<Option<HaTransition>, CoreError>,
    transitions: &mut Vec<HaTransition>,
    out: &mut Outputs,
) {
    match result {
        Ok(t) => transitions.extend(t),
        Err(e) => out.faults.push(e.into()),
    }
}

impl Engine {
    /// Refresh HA connectivity, expire or renew the lease, and promote when allowed.
    ///
    /// Standalone nodes treat the witness as reachable. Shadow mode never leads.
    pub(super) fn ha_step(&mut self, now: i64, out: &mut Outputs) {
        if self.shadow {
            return;
        }
        let total = self.drivers.len();
        let reachable = self.drivers.values().filter(|d| d.comm == Comm::Up).count();
        let witness = self.standalone || self.witness;
        let mut transitions = Vec::new();
        absorb(
            self.ha.update_connectivity(reachable, total, witness, now),
            &mut transitions,
            out,
        );
        absorb(self.ha.tick(now), &mut transitions, out);
        match self.ha.role() {
            HaRole::Standby => {
                if let Ok(t) = self.ha.promote(now) {
                    transitions.push(t);
                }
            }
            HaRole::Active => {
                let lease = self.ha.config().lease_duration_ms;
                let remaining = self
                    .ha
                    .lease_expires_at_ms()
                    .map_or(0, |exp| exp.saturating_sub(now));
                if remaining.saturating_mul(2) <= lease
                    && let Err(e) = self.ha.renew_lease(now)
                {
                    out.faults.push(e.into());
                }
            }
            HaRole::Fenced => {}
        }
        for t in transitions {
            if let Err(e) = self.seal_ha(now, &t, out) {
                out.faults.push(e);
            }
        }
    }

    fn seal_ha(
        &mut self,
        now: i64,
        t: &HaTransition,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        if t.kind == HaTransitionKind::RenewLease {
            return Ok(());
        }
        let json = t.audit.to_canonical_json()?;
        self.audit
            .seal_json(out, now, t.audit.event_type(), json)
            .map(|_| ())
    }

    /// Record a peer lease heartbeat; a conflicting term fences this node.
    pub(super) fn on_peer_lease(
        &mut self,
        now: i64,
        peer_id: &str,
        term: u64,
        lease_expires_at_ms: i64,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.fence.observe_term(term);
        if let Some(t) = self
            .ha
            .observe_peer_lease(peer_id, term, lease_expires_at_ms, now)?
        {
            self.seal_ha(now, &t, out)?;
        }
        Ok(())
    }
}
