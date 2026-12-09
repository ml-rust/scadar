use super::config::HaRole;
use super::controller::HaController;
use super::transition::{HaTransition, HaTransitionKind};
use crate::auth::{AuthSession, Permission};
use crate::error::{CoreError, CoreResult, require_non_empty};

impl HaController {
    /// Promote a [`HaRole::Standby`] node to [`HaRole::Active`].
    ///
    /// Enforces: node is unfenced and currently Standby, `now_ms >= last_known_lease_exp + clock_skew_margin_ms`,
    /// witness quorum availability (when `require_witness` is enabled), and PLC reachability.
    /// Advances `term` with [`HaController::next_term`] and acquires a lease for
    /// `lease_duration_ms`.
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

        let term = self.next_term()?;
        self.last_observed_ms = Some(now_ms);
        self.term = term;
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
    /// gates, advances `term` with [`HaController::next_term`], and records `session.username()` plus `reason` in the WORM payload.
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

        let term = self.next_term()?;
        self.last_observed_ms = Some(now_ms);
        self.term = term;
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
    ///
    /// The returned transition (`HaTransitionKind::ClearFence`) records `reason`.
    pub fn clear_fence(
        &mut self,
        now_ms: i64,
        reason: impl Into<String>,
    ) -> CoreResult<HaTransition> {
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
        Ok(self.build_transition(
            HaTransitionKind::ClearFence,
            HaRole::Fenced,
            HaRole::Standby,
            now_ms,
            None,
            reason.into(),
        ))
    }
}
