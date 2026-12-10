//! HA role and peer link state shared by the engine thread, the peer poller, the lease
//! endpoint, and the health report.

use std::sync::{Mutex, PoisonError};

use scadar_core::HaRole;
use serde::Serialize;

use super::ha_replica::ReplicationHealth;
use super::ha_wire::PeerFault;
use crate::engine::PeerView;

/// Peer link state of a pair node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerState {
    /// No poll finished yet.
    Unknown,
    /// The last poll returned a verified lease.
    Up,
    /// The last poll failed or was rejected.
    Down,
}

/// Pair link state in the health report: `up`, `down`, or `auth_failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// The last poll returned a verified lease.
    Up,
    /// No poll finished yet, or the last one could not reach the peer or was refused for
    /// another reason than authentication.
    Down,
    /// The peer failed authentication: a certificate from another CA, a wrong peer name,
    /// a refused client certificate, or a bad lease MAC.
    AuthFailed,
}

/// Peer side of [`HaHealth`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerHealth {
    /// Configured peer node id.
    pub id: String,
    /// Link state.
    pub state: PeerState,
    /// Pair link state, telling authentication failures apart from an unreachable peer.
    pub link: LinkState,
    /// Peer role in its last verified lease.
    pub role: Option<HaRole>,
    /// Peer term in its last verified lease.
    pub term: Option<u64>,
    /// Polls finished.
    pub polls: u64,
    /// Replies refused for a bad MAC, nonce, node id, clock skew, or format.
    pub rejected: u64,
    /// Last poll failure, if the last poll failed.
    pub last_error: Option<String>,
}

/// HA state in the health report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HaHealth {
    /// Role of this node.
    pub role: HaRole,
    /// Leadership term of this node.
    pub term: u64,
    /// Lease expiry in Unix milliseconds while active.
    pub lease_expires_at_ms: Option<i64>,
    /// Peer link; `None` on a standalone node.
    pub peer: Option<PeerHealth>,
    /// Alarm state replication; `None` on a standalone node.
    pub replication: Option<ReplicationHealth>,
}

#[derive(Debug)]
struct Shared {
    view: PeerView,
    peer: Option<PeerHealth>,
}

/// Latest view published by the engine and latest peer poll outcome, under one lock so a
/// reader never sees a role from one step with a term from another.
#[derive(Debug)]
pub(super) struct HaCell(Mutex<Shared>);

impl Default for HaCell {
    fn default() -> Self {
        Self::new("", 0, None)
    }
}

impl HaCell {
    /// Standby at term 0 until the engine publishes; `peer_id` set on a pair node.
    pub(super) fn new(node_id: &str, priority: u32, peer_id: Option<&str>) -> Self {
        Self(Mutex::new(Shared {
            view: PeerView {
                node_id: node_id.to_owned(),
                role: HaRole::Standby,
                term: 0,
                lease_expires_at_ms: None,
                eligible: false,
                priority,
            },
            peer: peer_id.map(|id| PeerHealth {
                id: id.to_owned(),
                state: PeerState::Unknown,
                link: LinkState::Down,
                role: None,
                term: None,
                polls: 0,
                rejected: 0,
                last_error: None,
            }),
        }))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Shared) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Store the engine's view after a step.
    pub(super) fn publish(&self, view: PeerView) {
        self.with(|s| s.view = view);
    }

    /// The latest published view.
    pub(super) fn view(&self) -> PeerView {
        self.with(|s| s.view.clone())
    }

    /// Record one poll outcome.
    pub(super) fn record_poll(&self, outcome: Result<&PeerView, &PeerFault>) {
        self.with(|s| {
            let Some(peer) = s.peer.as_mut() else {
                return;
            };
            peer.polls = peer.polls.saturating_add(1);
            match outcome {
                Ok(view) => {
                    peer.state = PeerState::Up;
                    peer.link = LinkState::Up;
                    peer.role = Some(view.role);
                    peer.term = Some(view.term);
                    peer.last_error = None;
                }
                Err(fault) => {
                    peer.state = PeerState::Down;
                    peer.link = if fault.is_auth_failure() {
                        LinkState::AuthFailed
                    } else {
                        LinkState::Down
                    };
                    if fault.is_rejection() {
                        peer.rejected = peer.rejected.saturating_add(1);
                    }
                    peer.last_error = Some(fault.to_string());
                }
            }
        });
    }

    /// HA section of the health report; `replication` is shown on a pair node only.
    pub(super) fn health(&self, replication: ReplicationHealth) -> HaHealth {
        self.with(|s| HaHealth {
            role: s.view.role,
            term: s.view.term,
            lease_expires_at_ms: s.view.lease_expires_at_ms,
            peer: s.peer.clone(),
            replication: s.peer.is_some().then_some(replication),
        })
    }
}
