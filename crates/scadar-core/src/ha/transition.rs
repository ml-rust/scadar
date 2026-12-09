use serde::{Deserialize, Serialize};

use super::config::HaRole;
use crate::error::{CoreError, CoreResult};

/// Monotonic fencing token identifying the Active leader term for southbound PLC writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FencingToken {
    /// Strictly monotonic leadership epoch term (`>= 1` when Active).
    pub term: u64,
    /// Identifier of the HA node holding leadership for `term`.
    pub leader_id: String,
}

/// Lifecycle transition kind emitted by [`HaController`](super::HaController).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaTransitionKind {
    /// Standby promoted to Active after lease+skew, witness, and PLC reachability checks passed.
    Promote,
    /// Engineer forced promotion via RBAC [`Permission::EditConfig`](crate::Permission::EditConfig) override.
    ForcePromote,
    /// Deaf Active leader voluntarily transferred leadership back to Standby.
    TransferLeadership,
    /// Active leader demoted to Standby upon lease expiration.
    Demote,
    /// Active node fenced itself after observing a higher or conflicting peer leadership term.
    Fence,
    /// Active leader renewed its lease before expiration.
    RenewLease,
    /// Fenced node cleared its fence and returned to Standby.
    ClearFence,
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
            Self::ClearFence => "clear_fence",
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
            Self::ClearFence => "ha.clear_fence",
        }
    }
}

/// Canonical WORM audit payload emitted by [`HaController`](super::HaController) state transitions.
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

/// Recorded HA state transition returned by [`HaController`](super::HaController) operations.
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
