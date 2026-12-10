use std::fmt;
use std::sync::mpsc::Receiver;

use scadar_core::{Role, TagDataType, TagValue, VtqSample};
use scadar_store::{AggregateSpec, HistorianSample, IntervalAggregate};
use serde::{Deserialize, Serialize};

use super::error::ApiError;
use crate::config::LoadedMimic;
use crate::engine::{AlarmView, OperatorAction};

/// Longest accepted session token.
pub const MAX_TOKEN_LEN: usize = 128;

/// Path of the HA pair lease endpoint.
pub const HA_LEASE_PATH: &str = "/api/ha/lease";
/// Response header carrying the lease body's lowercase hex HMAC-SHA256.
pub const HA_MAC_HEADER: &str = "X-Scadar-Ha-Mac";

/// Signed reply of `GET /api/ha/lease`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLease {
    /// JSON body.
    pub body: Vec<u8>,
    /// Lowercase hex HMAC-SHA256 of the body, sent in [`HA_MAC_HEADER`].
    pub mac: String,
}

/// Runtime services the HTTP API reads and drives; implemented by the host.
pub trait ApiBackend: Send + Sync {
    /// Current value table.
    fn snapshot(&self) -> Vec<VtqSample>;
    /// Bounded per-client delta feed; `None` when the subscriber limit is reached.
    ///
    /// Drop the sender to disconnect a slow client.
    fn subscribe(&self) -> Option<Receiver<Vec<VtqSample>>>;
    /// Liveness and readiness.
    fn health(&self) -> HealthView;
    /// Prometheus text exposition.
    fn metrics(&self) -> String;
    /// Forward an operator request to the engine; blocks at most the engine timeout.
    fn operator(&self, request: OperatorRequest) -> Result<OperatorResponse, ApiError>;
    /// Authenticate a remote user with an optional one-time `code` and open a session.
    ///
    /// An account needing a second factor answers [`ApiError::MfaRequired`] when `code` is
    /// `None`, and [`ApiError::Unauthorized`] for a wrong code.
    fn login(
        &self,
        user: &str,
        password: &str,
        code: Option<&str>,
        peer: &str,
    ) -> Result<SessionToken, ApiError>;
    /// Look up a live session.
    fn session(&self, token: &SessionToken) -> Option<SessionInfo>;
    /// Export sealed audit records as JSON lines from `from_seq`, at most `limit` records.
    fn audit_export(
        &self,
        token: &SessionToken,
        from_seq: u64,
        limit: u32,
    ) -> Result<Vec<u8>, ApiError>;
    /// Stored samples of `tag` in `[start_ms, end_ms)`, at most `limit`, read off the
    /// engine thread within the backend's query deadline.
    ///
    /// The default, for a backend without a historian, is [`ApiError::NotFound`].
    fn history_raw(
        &self,
        tag: &str,
        start_ms: i64,
        end_ms: i64,
        limit: usize,
    ) -> Result<Vec<HistorianSample>, ApiError> {
        let _ = (tag, start_ms, end_ms, limit);
        Err(ApiError::NotFound)
    }
    /// Fixed-interval aggregates of `tag`; the backend sets `spec.interpolation` from the
    /// tag's data type.
    ///
    /// The default, for a backend without a historian, is [`ApiError::NotFound`].
    fn history_aggregates(
        &self,
        tag: &str,
        spec: AggregateSpec,
    ) -> Result<Vec<IntervalAggregate>, ApiError> {
        let _ = (tag, spec);
        Err(ApiError::NotFound)
    }
    /// Export a signed incident bundle over `from_ms..=to_ms` as JSON.
    ///
    /// The default, for a backend without incident export, is [`ApiError::NotFound`].
    fn incident_export(
        &self,
        token: &SessionToken,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<u8>, ApiError> {
        let _ = (token, from_ms, to_ms);
        Err(ApiError::NotFound)
    }
    /// Validate and stage a new configuration (YAML bytes); replies with its diff, id,
    /// and SHA-256. The default refuses with [`ApiError::NotFound`].
    fn config_stage(
        &self,
        token: &SessionToken,
        yaml: &[u8],
    ) -> Result<serde_json::Value, ApiError> {
        let _ = (token, yaml);
        Err(ApiError::NotFound)
    }
    /// Approve staged configuration `id` as a second engineer.
    fn config_approve(&self, token: &SessionToken, id: u64) -> Result<serde_json::Value, ApiError> {
        let _ = (token, id);
        Err(ApiError::NotFound)
    }
    /// Make staged configuration `id` live.
    fn config_apply(&self, token: &SessionToken, id: u64) -> Result<serde_json::Value, ApiError> {
        let _ = (token, id);
        Err(ApiError::NotFound)
    }
    /// Record that the session behind `token` was refused `route` for lacking
    /// `edit_config`. The default records nothing.
    fn config_forbidden(&self, token: &SessionToken, route: &str) {
        let _ = (token, route);
    }
    /// Make the previous configuration live again.
    fn config_rollback(&self, token: &SessionToken) -> Result<serde_json::Value, ApiError> {
        let _ = token;
        Err(ApiError::NotFound)
    }
    /// Start a directory sign-in for the browser at `peer`: where to redirect it.
    ///
    /// The default, for a backend without `auth.oidc`, is [`ApiError::NotFound`].
    fn oidc_begin(&self, peer: &str) -> Result<OidcRedirect, ApiError> {
        let _ = peer;
        Err(ApiError::NotFound)
    }
    /// Finish a directory sign-in from the provider's callback and open a session.
    ///
    /// Every refusal is [`ApiError::Unauthorized`] without detail; the detail goes to the
    /// security event. The default is [`ApiError::NotFound`].
    fn oidc_finish(
        &self,
        callback: &OidcCallback<'_>,
        peer: &str,
    ) -> Result<SessionToken, ApiError> {
        let _ = (callback, peer);
        Err(ApiError::NotFound)
    }
    /// Revoke the session behind `token`; signing out of an unknown session is not an
    /// error. The default, for a backend without sessions, is [`ApiError::NotFound`].
    fn logout(&self, token: &SessionToken) -> Result<(), ApiError> {
        let _ = token;
        Err(ApiError::NotFound)
    }
    /// Alarms needing attention, for the operator screens. The default lists none.
    fn alarms(&self) -> Vec<AlarmView> {
        Vec::new()
    }
    /// Revision of [`ApiBackend::alarms`], bumped whenever the list changes; WebSocket
    /// clients that ask for alarm notices get it on each change. The default is 0.
    fn alarm_rev(&self) -> u64 {
        0
    }
    /// Catalog metadata of every tag, for the operator screens. The default lists none.
    fn tags(&self) -> Vec<TagMeta> {
        Vec::new()
    }
    /// Sanitised process graphics of `hmi.mimics`, for the operator screens. The default
    /// has none.
    fn mimics(&self) -> &[LoadedMimic] {
        &[]
    }
    /// True when directory sign-in (`auth.oidc`) is configured. The default is false.
    fn oidc_enabled(&self) -> bool {
        false
    }
    /// This node's id, shown on the operator screens. The default is empty.
    fn node_id(&self) -> String {
        String::new()
    }
    /// This node's HA lease view echoing `nonce`, signed with the pair secret.
    ///
    /// The default, for a node outside an HA pair, is [`ApiError::NotFound`].
    fn ha_lease(&self, nonce: &str) -> Result<SignedLease, ApiError> {
        let _ = nonce;
        Err(ApiError::NotFound)
    }
}

/// Catalog metadata of one tag, as listed by `GET /api/tags`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TagMeta {
    /// Numeric tag id, as carried by the WebSocket deltas and `GET /api/cvt`.
    pub id: u32,
    /// Catalog tag name.
    pub name: String,
    /// Engineering units, when the catalog declares them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Engineering data type.
    pub data_type: TagDataType,
}

/// Authorization redirect of a directory sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcRedirect {
    /// Provider authorization URL.
    pub location: String,
    /// `state` of the request, bound to the browser with a cookie.
    pub state: String,
}

/// Query of `GET /auth/oidc/callback`, decoded, with the browser's state cookie.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OidcCallback<'a> {
    /// Authorization code.
    pub code: Option<&'a str>,
    /// `state` echoed by the provider.
    pub state: Option<&'a str>,
    /// `error` returned by the provider instead of a code.
    pub error: Option<&'a str>,
    /// `state` from this browser's sign-in cookie.
    pub browser_state: Option<&'a str>,
}

impl fmt::Debug for OidcCallback<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcCallback(<redacted>)")
    }
}

/// Liveness and readiness reported by the backend.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HealthView {
    /// Process is alive.
    pub live: bool,
    /// Ready to serve traffic.
    pub ready: bool,
    /// Component detail.
    pub detail: serde_json::Value,
}

/// Opaque session token: 1 to [`MAX_TOKEN_LEN`] URL-safe characters.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionToken(String);

impl SessionToken {
    /// Validate and wrap a token.
    pub fn new(token: impl Into<String>) -> Result<Self, ApiError> {
        let token = token.into();
        let valid = !token.is_empty()
            && token.len() <= MAX_TOKEN_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if valid {
            Ok(Self(token))
        } else {
            Err(ApiError::Unauthorized)
        }
    }

    /// Token text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

/// Live session details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionInfo {
    /// Username.
    pub username: String,
    /// Effective role.
    pub role: Role,
}

/// Operator verb accepted by `POST /api/control`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlVerb {
    /// Reserve an SBO tag.
    Select,
    /// Second-operator approval.
    Approve,
    /// Execute a command.
    Operate,
    /// Cancel a reservation.
    Cancel,
    /// Acknowledge an alarm.
    Ack,
    /// Shelve an alarm.
    Shelve,
    /// Unshelve an alarm.
    Unshelve,
}

/// Operator request parsed from `POST /api/control`.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorRequest {
    /// Session the request runs under.
    pub token: SessionToken,
    /// Remote peer address.
    pub peer: String,
    /// Requested verb.
    pub verb: ControlVerb,
    /// Target tag name.
    pub tag: String,
    /// Command correlation id (select, approve, operate, cancel).
    pub command_id: Option<String>,
    /// Commanded value (select, operate).
    pub value: Option<TagValue>,
    /// Reason (select, operate, cancel, shelve).
    pub reason: Option<String>,
    /// Shelve duration in milliseconds.
    pub duration_ms: Option<i64>,
}

fn need<T: Clone>(field: Option<&T>, name: &str) -> Result<T, ApiError> {
    field
        .cloned()
        .ok_or_else(|| ApiError::BadRequest(format!("missing field '{name}'")))
}

impl OperatorRequest {
    /// Build the engine action for the resolved `tag_id`; refuses missing fields.
    pub fn to_action(&self, tag_id: u32) -> Result<OperatorAction, ApiError> {
        let command_id = || need(self.command_id.as_ref(), "command_id");
        let value = || need(self.value.as_ref(), "value");
        let reason = || need(self.reason.as_ref(), "reason");
        Ok(match self.verb {
            ControlVerb::Select => OperatorAction::Select {
                tag_id,
                command_id: command_id()?,
                value: value()?,
                reason: reason()?,
            },
            ControlVerb::Approve => OperatorAction::Approve {
                tag_id,
                command_id: command_id()?,
            },
            ControlVerb::Operate => OperatorAction::Operate {
                tag_id,
                command_id: command_id()?,
                value: value()?,
                reason: reason()?,
            },
            ControlVerb::Cancel => OperatorAction::Cancel {
                tag_id,
                command_id: command_id()?,
                reason: reason()?,
            },
            ControlVerb::Ack => OperatorAction::Ack { tag_id },
            ControlVerb::Shelve => {
                let duration_ms = need(self.duration_ms.as_ref(), "duration_ms")?;
                if duration_ms <= 0 {
                    return Err(ApiError::BadRequest("duration_ms must be positive".into()));
                }
                OperatorAction::Shelve {
                    tag_id,
                    duration_ms,
                    reason: reason()?,
                }
            }
            ControlVerb::Unshelve => OperatorAction::Unshelve { tag_id },
        })
    }
}

/// Engine reply to an accepted operator request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperatorResponse {
    /// Correlation id of the engine command.
    pub correlation_id: u64,
    /// Verb executed.
    pub verb: ControlVerb,
    /// Target tag name.
    pub tag: String,
}
