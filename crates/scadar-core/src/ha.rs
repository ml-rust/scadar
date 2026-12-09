use serde::{Deserialize, Serialize};

use crate::auth::{AuthSession, Permission};
use crate::error::{CoreError, CoreResult, require_non_empty};

/// Default Active leader lease duration in milliseconds (`10_000` ms).
pub const DEFAULT_LEASE_DURATION_MS: i64 = 10_000;

/// Default clock-skew safety margin added after peer lease expiration before promotion (`1_500` ms).
pub const DEFAULT_CLOCK_SKEW_MARGIN_MS: i64 = 1_500;

/// Default minimum percentage of supervised PLCs required to hold or assume leadership (`50`%).
pub const DEFAULT_MIN_PLC_REACHABILITY_PCT: u8 = 50;

/// Active-Standby High-Availability node role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRole {
    /// Passive standby node; PLC write sockets remain closed.
    Standby,
    /// Active leader holding a valid lease and monotonic fencing term.
    Active,
    /// Fenced node isolated after split-brain or higher-term detection until explicitly cleared.
    Fenced,
}

impl HaRole {
    /// Return the static canonical label for this HA role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::Active => "active",
            Self::Fenced => "fenced",
        }
    }
}

/// Configuration governing lease duration, clock-skew fencing, witness quorum, and deaf-leader checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaConfig {
    /// Unique identifier for this HA runtime node (for example, `"scada-node-a"`).
    pub node_id: String,
    /// Leader lease duration in milliseconds; must be greater than zero.
    pub lease_duration_ms: i64,
    /// Clock-skew safety margin in milliseconds waited after known lease expiry; must be `>= 0`.
    pub clock_skew_margin_ms: i64,
    /// Minimum reachable PLC percentage (`1..=100`) required to hold or acquire Active leadership.
    pub min_plc_reachability_pct: u8,
    /// When `true`, automatic promotion requires an affirmative witness quorum signal.
    pub require_witness: bool,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            node_id: "ha-node-01".to_owned(),
            lease_duration_ms: DEFAULT_LEASE_DURATION_MS,
            clock_skew_margin_ms: DEFAULT_CLOCK_SKEW_MARGIN_MS,
            min_plc_reachability_pct: DEFAULT_MIN_PLC_REACHABILITY_PCT,
            require_witness: true,
        }
    }
}

impl HaConfig {
    /// Validate HA configuration bounds for node identity, lease timing, and PLC reachability.
    pub fn validate(&self) -> CoreResult<()> {
        if self.node_id.trim().is_empty() {
            return Err(CoreError::InvalidHaConfig {
                reason: "node_id must not be empty".to_owned(),
            });
        }
        if self.lease_duration_ms <= 0 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "lease_duration_ms ({}) must be greater than zero",
                    self.lease_duration_ms
                ),
            });
        }
        if self.clock_skew_margin_ms < 0 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "clock_skew_margin_ms ({}) must be >= 0",
                    self.clock_skew_margin_ms
                ),
            });
        }
        if self.min_plc_reachability_pct == 0 || self.min_plc_reachability_pct > 100 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "min_plc_reachability_pct ({}) must be within 1..=100",
                    self.min_plc_reachability_pct
                ),
            });
        }
        Ok(())
    }
}

/// Monotonic fencing token identifying the Active leader term for southbound PLC writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FencingToken {
    /// Strictly monotonic leadership epoch term (`>= 1` when Active).
    pub term: u64,
    /// Identifier of the HA node holding leadership for `term`.
    pub leader_id: String,
}

/// Lifecycle transition kind emitted by [`HaController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaTransitionKind {
    /// Standby promoted to Active after lease+skew, witness, and PLC reachability checks passed.
    Promote,
    /// Engineer forced promotion via RBAC [`Permission::EditConfig`] override.
    ForcePromote,
    /// Deaf Active leader voluntarily transferred leadership back to Standby.
    TransferLeadership,
    /// Active leader demoted to Standby upon lease expiration.
    Demote,
    /// Active node fenced itself after observing a higher or conflicting peer leadership term.
    Fence,
    /// Active leader renewed its lease before expiration.
    RenewLease,
}

impl HaTransitionKind {
    /// Return the static canonical action label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::ForcePromote => "force_promote",
            Self::TransferLeadership => "transfer_leadership",
            Self::Demote => "demote",
            Self::Fence => "fence",
            Self::RenewLease => "renew_lease",
        }
    }

    /// Return the canonical WORM audit event type string for this transition.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Promote => "ha.promote",
            Self::ForcePromote => "ha.force_promote",
            Self::TransferLeadership => "ha.transfer_leadership",
            Self::Demote => "ha.demote",
            Self::Fence => "ha.fence",
            Self::RenewLease => "ha.renew_lease",
        }
    }
}

/// Canonical WORM audit payload emitted by [`HaController`] state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaAuditPayload {
    /// Canonical HA transition kind.
    pub kind: HaTransitionKind,
    /// Local HA node identifier.
    pub node_id: String,
    /// Role before the transition.
    pub from_role: HaRole,
    /// Resulting role after the transition.
    pub to_role: HaRole,
    /// Monotonic leadership term associated with the transition.
    pub term: u64,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Active lease expiration deadline in Unix milliseconds, if holding a lease.
    pub lease_expires_at_ms: Option<i64>,
    /// Authenticated actor username for operator-initiated transitions (such as `force_promote`).
    pub actor: Option<String>,
    /// Operational reason or fault summary recorded with the transition.
    pub reason: String,
}

impl HaAuditPayload {
    /// Return the canonical WORM audit event type string for this HA transition.
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        self.kind.event_type()
    }

    /// Serialize this HA audit payload to deterministic compact JSON.
    pub fn to_canonical_json(&self) -> CoreResult<String> {
        serde_json::to_string(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}

/// Recorded HA state transition returned by [`HaController`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaTransition {
    /// Transition classification.
    pub kind: HaTransitionKind,
    /// Local HA node identifier.
    pub node_id: String,
    /// Role prior to the transition.
    pub from_role: HaRole,
    /// Resulting role after the transition.
    pub to_role: HaRole,
    /// Monotonic leadership term after the transition.
    pub term: u64,
    /// Transition timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Lease expiration deadline after the transition, if active.
    pub lease_expires_at_ms: Option<i64>,
    /// Active fencing token if this node holds leadership after the transition.
    pub fencing_token: Option<FencingToken>,
    /// Canonical WORM audit payload describing this transition.
    pub audit: HaAuditPayload,
}

/// Deterministic lease-fenced Active-Standby HA state machine enforcing split-brain fencing,
/// clock-skew-safe promotion, witness quorum checks, deaf-leader step-down, and write-socket gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaController {
    config: HaConfig,
    role: HaRole,
    term: u64,
    fenced: bool,
    lease_expires_at_ms: Option<i64>,
    last_known_lease_exp_ms: Option<i64>,
    last_observed_ms: Option<i64>,
    reachable_plcs: usize,
    total_plcs: usize,
    witness_reachable: bool,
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

    /// Promote a [`HaRole::Standby`] node to [`HaRole::Active`].
    ///
    /// Enforces: node is unfenced and currently Standby, `now_ms >= last_known_lease_exp + clock_skew_margin_ms`,
    /// witness quorum availability (when `require_witness` is enabled), and PLC reachability.
    /// Increments `term` and acquires a lease for `lease_duration_ms`.
    pub fn promote(&mut self, now_ms: i64) -> CoreResult<HaTransition> {
        self.check_monotonic(now_ms)?;

        if self.fenced || self.role == HaRole::Fenced {
            return Err(CoreError::HaNodeFenced {
                node_id: self.config.node_id.clone(),
                term: self.term,
                reason: "fenced node cannot promote".to_owned(),
            });
        }
        if self.role != HaRole::Standby {
            return Err(CoreError::InvalidHaTransition {
                role: self.role.as_str(),
                action: "promote",
            });
        }

        if let Some(last_exp) = self.last_known_lease_exp_ms {
            let safe_promote_at_ms = last_exp.saturating_add(self.config.clock_skew_margin_ms);
            if now_ms < safe_promote_at_ms {
                return Err(CoreError::LeaseNotExpired {
                    safe_promote_at_ms,
                    now_ms,
                });
            }
        }

        if self.config.require_witness && !self.witness_reachable {
            return Err(CoreError::WitnessQuorumUnavailable {
                node_id: self.config.node_id.clone(),
            });
        }

        if !self.has_sufficient_plc_reachability() {
            return Err(CoreError::InsufficientPlcReachability {
                reachable_plcs: self.reachable_plcs,
                total_plcs: self.total_plcs,
                min_pct: self.config.min_plc_reachability_pct,
            });
        }

        self.last_observed_ms = Some(now_ms);
        self.term = self.term.saturating_add(1);
        self.role = HaRole::Active;
        let exp = now_ms.saturating_add(self.config.lease_duration_ms);
        self.lease_expires_at_ms = Some(exp);

        Ok(self.build_transition(
            HaTransitionKind::Promote,
            HaRole::Standby,
            HaRole::Active,
            now_ms,
            None,
            format!(
                "promoted to active term {} with {}/{} PLCs reachable (lease until {exp} ms)",
                self.term, self.reachable_plcs, self.total_plcs
            ),
        ))
    }

    /// Force-promote a [`HaRole::Standby`] node under authenticated RBAC override.
    ///
    /// Authorizes [`Permission::EditConfig`] against `session`, bypasses lease+skew/witness/PLC
    /// gates, increments `term`, and records `session.username()` plus `reason` in the WORM payload.
    pub fn force_promote(
        &mut self,
        session: &mut AuthSession,
        reason: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<HaTransition> {
        let reason = reason.into();
        require_non_empty(&reason, "reason")?;
        session.authorize(Permission::EditConfig, now_ms)?;
        self.check_monotonic(now_ms)?;

        if self.fenced || self.role == HaRole::Fenced {
            return Err(CoreError::HaNodeFenced {
                node_id: self.config.node_id.clone(),
                term: self.term,
                reason: "fenced node must clear_fence before force_promote".to_owned(),
            });
        }
        if self.role != HaRole::Standby {
            return Err(CoreError::InvalidHaTransition {
                role: self.role.as_str(),
                action: "force_promote",
            });
        }

        self.last_observed_ms = Some(now_ms);
        self.term = self.term.saturating_add(1);
        self.role = HaRole::Active;
        let exp = now_ms.saturating_add(self.config.lease_duration_ms);
        self.lease_expires_at_ms = Some(exp);

        Ok(self.build_transition(
            HaTransitionKind::ForcePromote,
            HaRole::Standby,
            HaRole::Active,
            now_ms,
            Some(session.username().to_owned()),
            reason,
        ))
    }

    /// Clear a fenced state so the node returns to [`HaRole::Standby`].
    pub fn clear_fence(&mut self, now_ms: i64) -> CoreResult<()> {
        self.check_monotonic(now_ms)?;
        if !self.fenced && self.role != HaRole::Fenced {
            return Err(CoreError::InvalidHaTransition {
                role: self.role.as_str(),
                action: "clear_fence",
            });
        }
        self.last_observed_ms = Some(now_ms);
        self.role = HaRole::Standby;
        self.fenced = false;
        self.lease_expires_at_ms = None;
        Ok(())
    }

    fn has_sufficient_plc_reachability(&self) -> bool {
        if self.total_plcs == 0 {
            return false;
        }
        let lhs = (self.reachable_plcs as u128).saturating_mul(100);
        let rhs = (self.total_plcs as u128)
            .saturating_mul(u128::from(self.config.min_plc_reachability_pct));
        lhs >= rhs
    }

    fn record_known_lease_exp(&mut self, exp_ms: i64) {
        self.last_known_lease_exp_ms = Some(
            self.last_known_lease_exp_ms
                .map_or(exp_ms, |prev| prev.max(exp_ms)),
        );
    }

    fn check_monotonic(&self, now_ms: i64) -> CoreResult<()> {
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

    fn demote_expired_lease(&mut self, exp_ms: i64, now_ms: i64) -> HaTransition {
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

    fn build_transition(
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

/// Monotonic fencing-term guard protecting southbound PLC write paths against stale leaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FencingGuard {
    highest_seen_term: u64,
}

impl FencingGuard {
    /// Create a new [`FencingGuard`] initialized with `highest_seen_term = 0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seen_term: 0,
        }
    }

    /// Return the highest monotonic leadership term observed so far.
    #[must_use]
    pub const fn highest_seen_term(&self) -> u64 {
        self.highest_seen_term
    }

    /// Record an observed leadership term, advancing `highest_seen_term` monotonically.
    pub fn observe_term(&mut self, term: u64) {
        self.highest_seen_term = self.highest_seen_term.max(term);
    }

    /// Validate a write tagged with `token_term`, rejecting terms `< highest_seen_term`
    /// with [`CoreError::StaleFencingToken`] and advancing `highest_seen_term` on valid writes.
    pub fn validate_write(&mut self, token_term: u64) -> CoreResult<()> {
        self.check_write(token_term)?;
        self.highest_seen_term = token_term;
        Ok(())
    }

    /// Check a write tagged with `token_term` without advancing `highest_seen_term`.
    ///
    /// Same rule as [`FencingGuard::validate_write`].
    pub fn check_write(&self, token_term: u64) -> CoreResult<()> {
        if token_term < self.highest_seen_term {
            return Err(CoreError::StaleFencingToken {
                token_term,
                highest_seen_term: self.highest_seen_term,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthConfig, CredentialStore, LoginChannel, MIN_PBKDF2_ITERATIONS, Role};

    fn node_config(node_id: &str) -> HaConfig {
        HaConfig {
            node_id: node_id.to_owned(),
            ..HaConfig::default()
        }
    }

    fn test_auth_store() -> CoreResult<CredentialStore> {
        let mut store = CredentialStore::new(AuthConfig {
            pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
            ..AuthConfig::default()
        })?;
        store.upsert_user(
            "op.amina",
            Role::Operator,
            "op-pass-123",
            b"salt-op-00000001",
        )?;
        store.upsert_user(
            "eng.tariq",
            Role::Engineer,
            "eng-pass-456",
            b"salt-eng-0000001",
        )?;
        Ok(store)
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert!(matches!(
            HaConfig {
                node_id: "   ".to_owned(),
                ..HaConfig::default()
            }
            .validate(),
            Err(CoreError::InvalidHaConfig { .. })
        ));
        assert!(matches!(
            HaConfig {
                lease_duration_ms: 0,
                ..HaConfig::default()
            }
            .validate(),
            Err(CoreError::InvalidHaConfig { .. })
        ));
        assert!(matches!(
            HaConfig {
                clock_skew_margin_ms: -1,
                ..HaConfig::default()
            }
            .validate(),
            Err(CoreError::InvalidHaConfig { .. })
        ));
        assert!(matches!(
            HaConfig {
                min_plc_reachability_pct: 0,
                ..HaConfig::default()
            }
            .validate(),
            Err(CoreError::InvalidHaConfig { .. })
        ));
        assert!(matches!(
            HaConfig {
                min_plc_reachability_pct: 101,
                ..HaConfig::default()
            }
            .validate(),
            Err(CoreError::InvalidHaConfig { .. })
        ));
    }

    #[test]
    fn standby_promotes_after_lease_plus_skew_and_rejects_during_skew_window() -> CoreResult<()> {
        let mut node_b = HaController::new(node_config("node-b"))?;
        assert_eq!(node_b.role(), HaRole::Standby);
        assert_eq!(node_b.term(), 0);
        assert!(!node_b.can_open_plc_write_socket(10_000));
        assert!(node_b.fencing_token().is_none());

        node_b.update_connectivity(4, 4, true, 10_000)?;
        node_b.observe_peer_lease("node-a", 1, 20_000, 10_500)?;
        assert_eq!(node_b.term(), 1);

        // Even after peer lease expires at 20_000, clock-skew margin (1_500) keeps promotion blocked.
        let during_skew = node_b.promote(21_499);
        assert!(matches!(
            during_skew,
            Err(CoreError::LeaseNotExpired {
                safe_promote_at_ms: 21_500,
                now_ms: 21_499,
            })
        ));
        assert_eq!(node_b.role(), HaRole::Standby);
        assert!(!node_b.can_open_plc_write_socket(21_499));

        // Exactly at lease + skew (21_500), promotion succeeds and bumps term to 2.
        let promoted = node_b.promote(21_500)?;
        assert_eq!(promoted.kind, HaTransitionKind::Promote);
        assert_eq!(promoted.audit.event_type(), "ha.promote");
        assert_eq!(promoted.from_role, HaRole::Standby);
        assert_eq!(promoted.to_role, HaRole::Active);
        assert_eq!(promoted.term, 2);
        assert_eq!(node_b.role(), HaRole::Active);
        assert_eq!(node_b.term(), 2);
        assert!(node_b.can_open_plc_write_socket(21_500));
        assert!(node_b.can_open_plc_write_socket(31_499));
        // Lease expires at 21_500 + 10_000 = 31_500; write socket closes strictly at expiry.
        assert!(!node_b.can_open_plc_write_socket(31_500));

        // Tick at expiry demotes Active -> Standby.
        let demoted = node_b.tick(31_500)?.ok_or(CoreError::InvalidHaTransition {
            role: "active",
            action: "expected_demote",
        })?;
        assert_eq!(demoted.kind, HaTransitionKind::Demote);
        assert_eq!(demoted.audit.event_type(), "ha.demote");
        assert_eq!(node_b.role(), HaRole::Standby);
        assert!(!node_b.can_open_plc_write_socket(31_500));
        Ok(())
    }

    #[test]
    fn witness_quorum_gates_promotion_when_required() -> CoreResult<()> {
        let mut node = HaController::new(node_config("node-w"))?;
        node.update_connectivity(4, 4, false, 1_000)?;

        let blocked = node.promote(1_000);
        assert!(matches!(
            blocked,
            Err(CoreError::WitnessQuorumUnavailable { .. })
        ));
        assert_eq!(node.role(), HaRole::Standby);

        node.update_connectivity(4, 4, true, 2_000)?;
        let promoted = node.promote(2_000)?;
        assert_eq!(promoted.kind, HaTransitionKind::Promote);
        assert_eq!(node.role(), HaRole::Active);

        // With require_witness = false, promotion succeeds even when witness_reachable = false.
        let mut no_witness_node = HaController::new(HaConfig {
            node_id: "node-no-witness".to_owned(),
            require_witness: false,
            ..HaConfig::default()
        })?;
        no_witness_node.update_connectivity(2, 4, false, 1_000)?;
        let ok = no_witness_node.promote(1_000)?;
        assert_eq!(ok.term, 1);
        Ok(())
    }

    #[test]
    fn deaf_leader_integer_math_triggers_transfer_leadership() -> CoreResult<()> {
        let mut node = HaController::new(node_config("node-a"))?;
        node.update_connectivity(3, 3, true, 1_000)?;
        node.promote(1_000)?;
        assert_eq!(node.role(), HaRole::Active);

        // Renew succeeds while Active and healthy.
        let renewed = node.renew_lease(2_000)?;
        assert_eq!(renewed.kind, HaTransitionKind::RenewLease);
        assert_eq!(renewed.audit.event_type(), "ha.renew_lease");

        // 2 of 3 PLCs (66%) stays >= 50%: remain Active.
        assert!(node.update_connectivity(2, 3, true, 3_000)?.is_none());
        assert_eq!(node.role(), HaRole::Active);

        // 1 of 3 PLCs (33%) < 50% (1*100 < 3*50): deaf leader yields leadership to Standby.
        let transfer =
            node.update_connectivity(1, 3, true, 4_000)?
                .ok_or(CoreError::InvalidHaTransition {
                    role: "active",
                    action: "expected_transfer_leadership",
                })?;
        assert_eq!(transfer.kind, HaTransitionKind::TransferLeadership);
        assert_eq!(transfer.audit.event_type(), "ha.transfer_leadership");
        assert_eq!(transfer.from_role, HaRole::Active);
        assert_eq!(transfer.to_role, HaRole::Standby);
        assert_eq!(node.role(), HaRole::Standby);
        assert!(!node.can_open_plc_write_socket(4_000));

        // Attempting to promote while reachability stays 1/3 fails after lease+skew.
        let insufficient = node.promote(14_000);
        assert!(matches!(
            insufficient,
            Err(CoreError::InsufficientPlcReachability {
                reachable_plcs: 1,
                total_plcs: 3,
                min_pct: 50,
            })
        ));
        Ok(())
    }

    #[test]
    fn higher_term_peer_lease_fences_active_node_until_cleared() -> CoreResult<()> {
        let mut node_a = HaController::new(node_config("node-a"))?;
        node_a.update_connectivity(4, 4, true, 1_000)?;
        node_a.promote(1_000)?;
        assert_eq!(node_a.term(), 1);
        assert!(node_a.can_open_plc_write_socket(1_500));

        let fence_tx = node_a
            .observe_peer_lease("node-b", 2, 25_000, 2_000)?
            .ok_or(CoreError::InvalidHaTransition {
                role: "active",
                action: "expected_fence",
            })?;
        assert_eq!(fence_tx.kind, HaTransitionKind::Fence);
        assert_eq!(fence_tx.audit.event_type(), "ha.fence");
        assert_eq!(fence_tx.from_role, HaRole::Active);
        assert_eq!(fence_tx.to_role, HaRole::Fenced);
        assert!(node_a.is_fenced());
        assert_eq!(node_a.role(), HaRole::Fenced);
        assert_eq!(node_a.term(), 2);
        assert!(!node_a.can_open_plc_write_socket(2_000));
        assert!(node_a.fencing_token().is_none());

        // Fenced node cannot promote or renew until fence is explicitly cleared.
        assert!(matches!(
            node_a.promote(30_000),
            Err(CoreError::HaNodeFenced { .. })
        ));
        assert!(matches!(
            node_a.renew_lease(30_000),
            Err(CoreError::HaNodeFenced { .. })
        ));

        node_a.clear_fence(30_000)?;
        assert!(!node_a.is_fenced());
        assert_eq!(node_a.role(), HaRole::Standby);

        let re_promoted = node_a.promote(30_000)?;
        assert_eq!(re_promoted.term, 3);
        assert_eq!(node_a.role(), HaRole::Active);
        Ok(())
    }

    #[test]
    fn force_promote_enforces_rbac_edit_config_and_records_actor_reason() -> CoreResult<()> {
        let mut store = test_auth_store()?;
        let mut op_session =
            store.authenticate("op.amina", "op-pass-123", LoginChannel::LocalConsole, 1_000)?;
        let mut eng_session = store.authenticate(
            "eng.tariq",
            "eng-pass-456",
            LoginChannel::LocalConsole,
            1_000,
        )?;

        let mut node = HaController::new(node_config("node-b"))?;
        node.observe_peer_lease("node-a", 1, 50_000, 1_500)?;

        // Operator lacks Permission::EditConfig and must be denied.
        let denied = node.force_promote(&mut op_session, "Emergency failover", 2_000);
        assert!(matches!(
            denied,
            Err(CoreError::PermissionDenied {
                role: "operator",
                permission: "edit_config",
                ..
            })
        ));
        assert_eq!(node.role(), HaRole::Standby);

        // Engineer holds Permission::EditConfig and overrides lease+skew + witness gates.
        let forced = node.force_promote(
            &mut eng_session,
            "Primary fiber severed; manual operator verification complete",
            2_000,
        )?;
        assert_eq!(forced.kind, HaTransitionKind::ForcePromote);
        assert_eq!(forced.audit.event_type(), "ha.force_promote");
        assert_eq!(forced.term, 2);
        assert_eq!(forced.audit.actor.as_deref(), Some("eng.tariq"));
        assert_eq!(
            forced.audit.reason,
            "Primary fiber severed; manual operator verification complete"
        );
        assert!(node.can_open_plc_write_socket(2_000));
        Ok(())
    }

    #[test]
    fn fencing_guard_rejects_stale_tokens_and_advances_monotonically() -> CoreResult<()> {
        let mut guard = FencingGuard::new();
        assert_eq!(guard.highest_seen_term(), 0);
        guard.observe_term(3);
        assert!(matches!(
            guard.check_write(2),
            Err(CoreError::StaleFencingToken {
                token_term: 2,
                highest_seen_term: 3
            })
        ));
        guard.check_write(4)?;
        assert_eq!(guard.highest_seen_term(), 3);
        let mut guard = FencingGuard::new();

        guard.validate_write(1)?;
        assert_eq!(guard.highest_seen_term(), 1);
        guard.validate_write(1)?;

        guard.validate_write(2)?;
        assert_eq!(guard.highest_seen_term(), 2);

        let stale = guard.validate_write(1);
        assert!(matches!(
            stale,
            Err(CoreError::StaleFencingToken {
                token_term: 1,
                highest_seen_term: 2,
            })
        ));

        guard.observe_term(5);
        assert_eq!(guard.highest_seen_term(), 5);
        assert!(matches!(
            guard.validate_write(4),
            Err(CoreError::StaleFencingToken {
                token_term: 4,
                highest_seen_term: 5,
            })
        ));
        guard.validate_write(5)?;
        Ok(())
    }

    #[test]
    fn ha_audit_payload_canonical_json_is_deterministic() -> CoreResult<()> {
        let mut store_a = test_auth_store()?;
        let mut store_b = test_auth_store()?;
        let mut eng_a = store_a.authenticate(
            "eng.tariq",
            "eng-pass-456",
            LoginChannel::LocalConsole,
            1_000,
        )?;
        let mut eng_b = store_b.authenticate(
            "eng.tariq",
            "eng-pass-456",
            LoginChannel::LocalConsole,
            1_000,
        )?;

        let mut node_a = HaController::new(node_config("node-det"))?;
        let mut node_b = HaController::new(node_config("node-det"))?;
        let tx_a = node_a.force_promote(&mut eng_a, "Planned cutover", 5_000)?;
        let tx_b = node_b.force_promote(&mut eng_b, "Planned cutover", 5_000)?;

        let json_a = tx_a.audit.to_canonical_json()?;
        let json_b = tx_b.audit.to_canonical_json()?;
        assert_eq!(json_a, json_b);
        assert!(json_a.contains("\"actor\":\"eng.tariq\""));
        assert!(json_a.contains("\"reason\":\"Planned cutover\""));
        Ok(())
    }
}
