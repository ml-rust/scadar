//! Active-standby pair election over authenticated peer lease views.
//!
//! The [`scadar_core::HaController`] stays the only source of role and term. This module
//! only decides when a standby pair node may ask it to promote, feeds it the peer's lease,
//! and clears a fence once any lease the node held has run out:
//!
//! - Startup hold: until a first peer view arrives, a node waits one full lease plus the
//!   clock-skew margin before it may promote, so a running leader is heard first.
//! - Lease: a fresh view of an active peer whose lease (plus skew) has not run out blocks
//!   promotion; the controller enforces the same bound from the last lease it saw.
//! - Tie-break: when both nodes are standby, a peer that outranks this node (higher
//!   `priority`, then lower node id) blocks promotion unless it has reported itself
//!   ineligible (fenced or too few PLCs reachable) for one whole lease.
//! - Higher term: a view at a higher term, from any role, is fed to the controller, so an
//!   active node at a lower term fences itself and a standby adopts the term.
//! - Fence: a fenced node returns to standby after one lease plus skew, then follows the
//!   rules above.
//!
//! - Terms: each node mints terms in its own slot of two (the lower node id even, the
//!   higher odd; see [`scadar_core::TermSlot`]), so two nodes never hold the same term.
//!
//! Without a witness a partition, or two promotions within one poll, can let both nodes
//! believe they lead. Their terms always differ, and the PLC fence register, which keeps
//! the highest term written, refuses every write of the lower term once the higher one has
//! written.

use scadar_core::{HaRole, HaTransition};
use serde::{Deserialize, Serialize};

use super::error::EngineError;
use super::io::Outputs;
use super::state::Engine;

/// Lease view of one HA node, as served to its pair peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerView {
    /// HA node id.
    pub node_id: String,
    /// Current role.
    pub role: HaRole,
    /// Leadership term.
    pub term: u64,
    /// Lease expiry in Unix milliseconds of the node's clock, while active.
    pub lease_expires_at_ms: Option<i64>,
    /// True when the node could lead now: not fenced and enough PLCs reachable.
    pub eligible: bool,
    /// Configured election priority.
    pub priority: u32,
}

/// Pair election state; absent on a standalone node.
#[derive(Debug, Clone, Default)]
pub(super) struct Pair {
    /// Expected peer node id.
    pub(super) peer_id: String,
    /// This node's election priority.
    pub(super) priority: u32,
    /// Time of the first HA step.
    pub(super) started_ms: Option<i64>,
    /// Latest authenticated peer view.
    pub(super) last_view: Option<PeerView>,
    /// Time `last_view` arrived.
    pub(super) last_view_ms: Option<i64>,
    /// False after the peer was reported unreachable, until its next view.
    pub(super) peer_up: bool,
    /// Time this node was first seen fenced in the current fence.
    pub(super) fenced_since_ms: Option<i64>,
    /// Time since which the peer has reported itself ineligible without a break.
    pub(super) peer_ineligible_since_ms: Option<i64>,
}

/// True when `view` wins the standby tie-break against `(priority, node_id)`.
fn outranks(view: &PeerView, priority: u32, node_id: &str) -> bool {
    view.priority > priority || (view.priority == priority && view.node_id.as_str() < node_id)
}

impl Engine {
    /// This node's lease view, as served to its peer.
    #[must_use]
    pub fn ha_view(&self) -> PeerView {
        let config = self.ha.config();
        let (reachable, total) = self.ha.plc_connectivity();
        let enough = total > 0
            && (reachable as u128).saturating_mul(100)
                >= (total as u128).saturating_mul(u128::from(config.min_plc_reachability_pct));
        PeerView {
            node_id: config.node_id.clone(),
            role: self.ha.role(),
            term: self.ha.term(),
            lease_expires_at_ms: self.ha.lease_expires_at_ms(),
            eligible: enough && !self.ha.is_fenced() && !self.shadow,
            priority: self.pair.as_ref().map_or(0, |p| p.priority),
        }
    }

    /// Latest peer view received, if this is a pair node that heard its peer.
    #[must_use]
    pub fn ha_peer(&self) -> Option<&PeerView> {
        self.pair.as_ref().and_then(|p| p.last_view.as_ref())
    }

    /// Apply a peer poll result: `None` when the peer could not be reached or verified.
    pub(super) fn on_ha_peer(
        &mut self,
        now: i64,
        view: Option<PeerView>,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        let pair = self.pair.as_mut().ok_or(EngineError::NotPaired)?;
        let Some(view) = view else {
            pair.peer_up = false;
            return Ok(());
        };
        if view.node_id != pair.peer_id {
            pair.peer_up = false;
            return Err(EngineError::WrongPeer {
                expected: pair.peer_id.clone(),
                found: view.node_id,
            });
        }
        pair.peer_up = true;
        pair.last_view_ms = Some(now);
        if view.eligible {
            pair.peer_ineligible_since_ms = None;
        } else if pair.peer_ineligible_since_ms.is_none() {
            pair.peer_ineligible_since_ms = Some(now);
        }
        pair.last_view = Some(view.clone());
        let ahead = view.term > self.ha.term();
        match (view.role, view.lease_expires_at_ms) {
            (HaRole::Active, Some(exp)) => {
                self.on_peer_lease(now, &view.node_id, view.term, exp, out)
            }
            // A peer holding no lease at a higher term: adopt the term (fencing an active
            // node at a lower one) without delaying promotion, since no lease is held.
            _ if ahead => self.on_peer_lease(now, &view.node_id, view.term, i64::MIN, out),
            _ => Ok(()),
        }
    }

    /// Whether a standby node may ask the controller to promote at `now`.
    pub(super) fn pair_may_promote(&mut self, now: i64) -> bool {
        let config = self.ha.config();
        let lease = config.lease_duration_ms;
        let skew = config.clock_skew_margin_ms;
        let node_id = config.node_id.clone();
        let Some(pair) = self.pair.as_mut() else {
            return true;
        };
        let started = *pair.started_ms.get_or_insert(now);
        let fresh = pair.peer_up
            && pair
                .last_view_ms
                .is_some_and(|t| now.saturating_sub(t) <= lease);
        match (&pair.last_view, fresh) {
            (Some(view), true) => {
                let leased = view.role == HaRole::Active
                    && view
                        .lease_expires_at_ms
                        .is_some_and(|exp| now < exp.saturating_add(skew));
                // An outranking standby is yielded to until it has been ineligible for a
                // whole lease, which covers its start-up before its PLCs answer.
                let settled_ineligible = pair
                    .peer_ineligible_since_ms
                    .is_some_and(|t| now.saturating_sub(t) >= lease);
                let yields = view.role == HaRole::Standby
                    && !settled_ineligible
                    && outranks(view, pair.priority, &node_id);
                !leased && !yields
            }
            (Some(_), false) => true,
            (None, _) => now >= started.saturating_add(lease).saturating_add(skew),
        }
    }

    /// Clear a fence once one lease plus skew has passed since it was first seen.
    pub(super) fn pair_fence_step(&mut self, now: i64, transitions: &mut Vec<HaTransition>) {
        let config = self.ha.config();
        let hold = config
            .lease_duration_ms
            .saturating_add(config.clock_skew_margin_ms);
        let fenced = self.ha.role() == HaRole::Fenced;
        let Some(pair) = self.pair.as_mut() else {
            return;
        };
        if !fenced {
            pair.fenced_since_ms = None;
            return;
        }
        let since = *pair.fenced_since_ms.get_or_insert(now);
        if now < since.saturating_add(hold) {
            return;
        }
        let reason = format!("fence held {hold} ms; any lease of this node has expired");
        if let Ok(t) = self.ha.clear_fence(now, reason) {
            pair.fenced_since_ms = None;
            transitions.push(t);
        }
    }
}
