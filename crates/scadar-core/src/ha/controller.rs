use super::config::{HaConfig, HaRole};
use super::term::TermSlot;
use super::transition::{FencingToken, HaAuditPayload, HaTransition, HaTransitionKind};
use crate::error::{CoreError, CoreResult, require_non_empty};

/// Deterministic lease-fenced Active-Standby HA state machine enforcing split-brain fencing,
/// clock-skew-safe promotion, witness quorum checks, deaf-leader step-down, and write-socket gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaController {
    pub(super) config: HaConfig,
    pub(super) role: HaRole,
    pub(super) term: u64,
    pub(super) fenced: bool,
    pub(super) lease_expires_at_ms: Option<i64>,
    pub(super) last_known_lease_exp_ms: Option<i64>,
    pub(super) last_observed_ms: Option<i64>,
    pub(super) reachable_plcs: usize,
    pub(super) total_plcs: usize,
    pub(super) witness_reachable: bool,
    pub(super) term_slot: Option<TermSlot>,
}

impl HaController {
    /// Create a new [`HaController`] initialized in [`HaRole::Standby`] at term `0`.
    pub fn new(config: HaConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            role: HaRole::Standby,
            term: 0,
            fenced: false,
            lease_expires_at_ms: None,
            last_known_lease_exp_ms: None,
            last_observed_ms: None,
            reachable_plcs: 0,
            total_plcs: 0,
            witness_reachable: false,
            term_slot: None,
        })
    }

    /// Return the active HA configuration.
    #[must_use]
    pub const fn config(&self) -> &HaConfig {
        &self.config
    }

    /// Return the current [`HaRole`].
    #[must_use]
    pub const fn role(&self) -> HaRole {
        self.role
    }

    /// Return the current monotonic leadership term.
    #[must_use]
    pub const fn term(&self) -> u64 {
        self.term
    }

    /// Return `true` when this node is fenced and barred from opening PLC write sockets.
    #[must_use]
    pub const fn is_fenced(&self) -> bool {
        self.fenced
    }

    /// Return the current active lease expiration timestamp in Unix milliseconds, if Active.
    #[must_use]
    pub const fn lease_expires_at_ms(&self) -> Option<i64> {
        self.lease_expires_at_ms
    }

    /// Return the latest observed active or peer lease expiration timestamp in Unix milliseconds.
    #[must_use]
    pub const fn last_known_lease_exp_ms(&self) -> Option<i64> {
        self.last_known_lease_exp_ms
    }

    /// Return the latest observed `(reachable_plcs, total_plcs)` connectivity counts.
    #[must_use]
    pub const fn plc_connectivity(&self) -> (usize, usize) {
        (self.reachable_plcs, self.total_plcs)
    }

    /// Return `true` if the witness quorum was reachable in the latest connectivity report.
    #[must_use]
    pub const fn is_witness_reachable(&self) -> bool {
        self.witness_reachable
    }

    /// Return `true` ONLY when `Active`, not fenced, and `now_ms < lease_expires_at_ms`.
    #[must_use]
    pub const fn can_open_plc_write_socket(&self, now_ms: i64) -> bool {
        matches!(self.role, HaRole::Active)
            && !self.fenced
            && match self.lease_expires_at_ms {
                Some(exp) => now_ms < exp,
                None => false,
            }
    }

    /// Return the active [`FencingToken`] when this node holds unfenced Active leadership.
    #[must_use]
    pub fn fencing_token(&self) -> Option<FencingToken> {
        if self.role == HaRole::Active && !self.fenced {
            Some(FencingToken {
                term: self.term,
                leader_id: self.config.node_id.clone(),
            })
        } else {
            None
        }
    }

    /// Record observed PLC and witness connectivity at `now_ms`.
    ///
    /// If the node is currently [`HaRole::Active`] and its PLC reachability falls below
    /// `min_plc_reachability_pct` (checked with exact integer arithmetic), it transfers
    /// leadership back to [`HaRole::Standby`] (`HaTransitionKind::TransferLeadership`).
    pub fn update_connectivity(
        &mut self,
        reachable_plcs: usize,
        total_plcs: usize,
        witness_reachable: bool,
        now_ms: i64,
    ) -> CoreResult<Option<HaTransition>> {
        self.check_monotonic(now_ms)?;
        if reachable_plcs > total_plcs {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "reachable_plcs ({reachable_plcs}) exceeds total_plcs ({total_plcs})"
                ),
            });
        }

        self.last_observed_ms = Some(now_ms);
        self.reachable_plcs = reachable_plcs;
        self.total_plcs = total_plcs;
        self.witness_reachable = witness_reachable;

        if self.role == HaRole::Active {
            if let Some(exp) = self.lease_expires_at_ms
                && now_ms >= exp
            {
                return Ok(Some(self.demote_expired_lease(exp, now_ms)));
            }

            if !self.has_sufficient_plc_reachability() {
                let prev_exp = self.lease_expires_at_ms;
                if let Some(exp) = prev_exp {
                    self.record_known_lease_exp(exp);
                }
                self.role = HaRole::Standby;
                self.lease_expires_at_ms = None;
                let reason = format!(
                    "deaf leader: reachable PLCs {reachable_plcs}/{total_plcs} below minimum {}%",
                    self.config.min_plc_reachability_pct
                );
                return Ok(Some(self.build_transition(
                    HaTransitionKind::TransferLeadership,
                    HaRole::Active,
                    HaRole::Standby,
                    now_ms,
                    None,
                    reason,
                )));
            }
        }

        Ok(None)
    }

    /// Evaluate lease expiration at `now_ms`, demoting an expired Active leader to [`HaRole::Standby`].
    pub fn tick(&mut self, now_ms: i64) -> CoreResult<Option<HaTransition>> {
        self.check_monotonic(now_ms)?;
        self.last_observed_ms = Some(now_ms);

        if self.role == HaRole::Active
            && let Some(exp) = self.lease_expires_at_ms
            && now_ms >= exp
        {
            return Ok(Some(self.demote_expired_lease(exp, now_ms)));
        }

        Ok(None)
    }

    /// Renew the Active leader's lease for another `lease_duration_ms` window starting at `now_ms`.
    pub fn renew_lease(&mut self, now_ms: i64) -> CoreResult<HaTransition> {
        self.check_monotonic(now_ms)?;

        if self.fenced || self.role == HaRole::Fenced {
            return Err(CoreError::HaNodeFenced {
                node_id: self.config.node_id.clone(),
                term: self.term,
                reason: "cannot renew lease while fenced".to_owned(),
            });
        }
        if self.role != HaRole::Active {
            return Err(CoreError::InvalidHaTransition {
                role: self.role.as_str(),
                action: "renew_lease",
            });
        }

        if let Some(exp) = self.lease_expires_at_ms
            && now_ms >= exp
        {
            self.record_known_lease_exp(exp);
            self.role = HaRole::Standby;
            self.lease_expires_at_ms = None;
            self.last_observed_ms = Some(now_ms);
            return Err(CoreError::InvalidHaTransition {
                role: HaRole::Active.as_str(),
                action: "renew_lease",
            });
        }

        self.last_observed_ms = Some(now_ms);
        let new_exp = now_ms.saturating_add(self.config.lease_duration_ms);
        self.lease_expires_at_ms = Some(new_exp);

        Ok(self.build_transition(
            HaTransitionKind::RenewLease,
            HaRole::Active,
            HaRole::Active,
            now_ms,
            None,
            format!("lease renewed until {new_exp} ms"),
        ))
    }

    /// Record a peer leader lease heartbeat observed at `now_ms`.
    ///
    /// While [`HaRole::Standby`], tracks the peer's monotonic term and lease expiration deadline
    /// for clock-skew-safe failover gating. While [`HaRole::Active`], observing a higher term
    /// (or a distinct peer holding the same term) immediately fences this node
    /// (`HaTransitionKind::Fence`).
    pub fn observe_peer_lease(
        &mut self,
        peer_id: &str,
        peer_term: u64,
        peer_lease_expires_at_ms: i64,
        now_ms: i64,
    ) -> CoreResult<Option<HaTransition>> {
        require_non_empty(peer_id, "peer_id")?;
        self.check_monotonic(now_ms)?;
        self.last_observed_ms = Some(now_ms);

        if peer_id == self.config.node_id {
            return Ok(None);
        }

        if peer_term >= self.term {
            self.record_known_lease_exp(peer_lease_expires_at_ms);
        }

        match self.role {
            HaRole::Active => {
                if peer_term >= self.term {
                    self.term = self.term.max(peer_term);
                    self.role = HaRole::Fenced;
                    self.fenced = true;
                    self.lease_expires_at_ms = None;
                    let reason = format!(
                        "observed peer '{peer_id}' lease at term {peer_term} (exp {peer_lease_expires_at_ms} ms)"
                    );
                    return Ok(Some(self.build_transition(
                        HaTransitionKind::Fence,
                        HaRole::Active,
                        HaRole::Fenced,
                        now_ms,
                        None,
                        reason,
                    )));
                }
                Ok(None)
            }
            HaRole::Standby | HaRole::Fenced => {
                self.term = self.term.max(peer_term);
                Ok(None)
            }
        }
    }

    pub(super) fn has_sufficient_plc_reachability(&self) -> bool {
        if self.total_plcs == 0 {
            return false;
        }
        let lhs = (self.reachable_plcs as u128).saturating_mul(100);
        let rhs = (self.total_plcs as u128)
            .saturating_mul(u128::from(self.config.min_plc_reachability_pct));
        lhs >= rhs
    }

    pub(super) fn record_known_lease_exp(&mut self, exp_ms: i64) {
        self.last_known_lease_exp_ms = Some(
            self.last_known_lease_exp_ms
                .map_or(exp_ms, |prev| prev.max(exp_ms)),
        );
    }

    pub(super) fn check_monotonic(&self, now_ms: i64) -> CoreResult<()> {
        if let Some(prev_ms) = self.last_observed_ms
            && now_ms < prev_ms
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev_ms,
                found_ms: now_ms,
            });
        }
        Ok(())
    }

    pub(super) fn demote_expired_lease(&mut self, exp_ms: i64, now_ms: i64) -> HaTransition {
        self.record_known_lease_exp(exp_ms);
        self.role = HaRole::Standby;
        self.lease_expires_at_ms = None;
        self.build_transition(
            HaTransitionKind::Demote,
            HaRole::Active,
            HaRole::Standby,
            now_ms,
            None,
            format!("active lease expired at {exp_ms} ms (now {now_ms} ms)"),
        )
    }

    pub(super) fn build_transition(
        &self,
        kind: HaTransitionKind,
        from_role: HaRole,
        to_role: HaRole,
        timestamp_ms: i64,
        actor: Option<String>,
        reason: String,
    ) -> HaTransition {
        let audit = HaAuditPayload {
            kind,
            node_id: self.config.node_id.clone(),
            from_role,
            to_role,
            term: self.term,
            timestamp_ms,
            lease_expires_at_ms: self.lease_expires_at_ms,
            actor,
            reason,
        };
        HaTransition {
            kind,
            node_id: self.config.node_id.clone(),
            from_role,
            to_role,
            term: self.term,
            timestamp_ms,
            lease_expires_at_ms: self.lease_expires_at_ms,
            fencing_token: self.fencing_token(),
            audit,
        }
    }
}
