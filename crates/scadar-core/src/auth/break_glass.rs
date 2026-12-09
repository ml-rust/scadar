use std::collections::BTreeMap;
use std::hint::black_box;

use serde::{Deserialize, Deserializer, Serialize};

use super::config::BREAK_GLASS_EVENT_TYPE;
use super::credential::{CredentialRecord, require_salt_len, resolve_wire_credential};
use super::rbac::{LoginChannel, Role};
use super::session::AuthSession;
use super::store::{CredentialStore, upgrade_credential};
use crate::error::{CoreError, CoreResult, require_non_empty};
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

/// Registered offline break-glass emergency token stored in [`CredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakGlassToken {
    /// Unique identifier for the break-glass token or physical sealed envelope.
    pub token_id: String,
    /// RBAC role granted during the bounded break-glass session.
    pub granted_role: Role,
    /// Stored token-secret credential (PHC string or read-only legacy PBKDF2 record).
    pub credential: CredentialRecord,
    /// Whether this break-glass token is enabled.
    pub enabled: bool,
}

#[derive(Deserialize)]
struct BreakGlassTokenWire {
    token_id: String,
    granted_role: Role,
    #[serde(default)]
    credential: Option<CredentialRecord>,
    #[serde(default)]
    salt: Option<Vec<u8>>,
    #[serde(default)]
    secret_hash: Option<[u8; 32]>,
    #[serde(default)]
    iterations: Option<u32>,
    enabled: bool,
}

impl<'de> Deserialize<'de> for BreakGlassToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = BreakGlassTokenWire::deserialize(deserializer)?;
        let credential = resolve_wire_credential(
            wire.credential,
            wire.salt,
            wire.secret_hash,
            wire.iterations,
        )
        .map_err(serde::de::Error::custom)?;
        Ok(Self {
            token_id: wire.token_id,
            granted_role: wire.granted_role,
            credential,
            enabled: wire.enabled,
        })
    }
}

/// Parameters required to activate an emergency break-glass override via [`CredentialStore::activate_break_glass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakGlassRequest<'a> {
    /// Registered emergency token identifier.
    pub token_id: &'a str,
    /// Emergency token secret presented by the responder.
    pub token_secret: &'a str,
    /// Operator or responder identifier invoking the override.
    pub actor: &'a str,
    /// Emergency operational justification recorded in SIEM and WORM logs.
    pub reason: &'a str,
    /// Originating host or edge node name for SIEM event emission.
    pub hostname: &'a str,
    /// Emitting application or daemon name for SIEM event emission.
    pub app_name: &'a str,
    /// Activation timestamp in Unix milliseconds.
    pub now_ms: i64,
}

/// Canonical WORM audit payload emitted when a break-glass emergency override activates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassAuditPayload {
    /// Canonical event type (`"auth.break_glass_activate"`).
    pub action: String,
    /// Registered break-glass token identifier.
    pub token_id: String,
    /// Responder identifier who invoked break-glass.
    pub actor: String,
    /// Operational emergency justification.
    pub reason: String,
    /// Elevated role granted for the bounded TTL window.
    pub granted_role: Role,
    /// Origin login channel (`local_console`).
    pub channel: LoginChannel,
    /// Activation timestamp in Unix milliseconds.
    pub activated_at_ms: i64,
    /// Expiration timestamp in Unix milliseconds when effective role reverts to `Viewer`.
    pub expires_at_ms: i64,
}

impl BreakGlassAuditPayload {
    /// Return the canonical WORM audit event type (`"auth.break_glass_activate"`).
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        BREAK_GLASS_EVENT_TYPE
    }

    /// Serialize this break-glass audit payload to deterministic compact JSON.
    pub fn to_canonical_json(&self) -> CoreResult<String> {
        serde_json::to_string(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}

/// Composite result emitted by [`CredentialStore::activate_break_glass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassOutcome {
    /// Active time-bounded break-glass session.
    pub session: AuthSession,
    /// Critical SIEM event ready for RFC 5424 or CEF forwarding.
    pub security_event: SecurityEvent,
    /// Canonical WORM audit payload ready for append-only sealing.
    pub audit_payload: BreakGlassAuditPayload,
}

impl CredentialStore {
    /// Register or replace a salted emergency break-glass token bound to `role`.
    pub fn register_break_glass_token(
        &mut self,
        token_id: impl Into<String>,
        role: Role,
        token_secret: &str,
        salt: &[u8],
    ) -> CoreResult<()> {
        let token_id = token_id.into();
        require_non_empty(&token_id, "token_id")?;
        if token_secret.is_empty() {
            return Err(CoreError::EmptyField {
                field: "token_secret",
            });
        }
        require_salt_len(salt)?;

        let credential = self.config.hasher.hash(token_secret.as_bytes(), salt)?;
        self.break_glass_tokens.insert(
            token_id.clone(),
            BreakGlassToken {
                token_id,
                granted_role: role,
                credential,
                enabled: true,
            },
        );
        Ok(())
    }

    /// Enable or disable a registered break-glass token.
    pub fn set_break_glass_token_enabled(
        &mut self,
        token_id: &str,
        enabled: bool,
    ) -> CoreResult<()> {
        let token = self
            .break_glass_tokens
            .get_mut(token_id)
            .ok_or(CoreError::UnknownBreakGlassToken)?;
        token.enabled = enabled;
        Ok(())
    }

    /// Look up a registered break-glass token by identifier.
    #[must_use]
    pub fn break_glass_token(&self, token_id: &str) -> Option<&BreakGlassToken> {
        self.break_glass_tokens.get(token_id)
    }

    /// Return all registered break-glass tokens ordered deterministically by token identifier.
    #[must_use]
    pub const fn break_glass_tokens(&self) -> &BTreeMap<String, BreakGlassToken> {
        &self.break_glass_tokens
    }

    /// Return the expiration timestamp of any currently recorded break-glass override.
    #[must_use]
    pub const fn active_break_glass_expires_at_ms(&self) -> Option<i64> {
        self.active_break_glass_expires_at_ms
    }

    /// Clear the active break-glass lock marker so another override can be activated later.
    pub fn clear_active_break_glass(&mut self) {
        self.active_break_glass_expires_at_ms = None;
    }

    /// Activate an offline emergency break-glass override using a registered token.
    ///
    /// Produces a bounded [`AuthSession`], a [`SecuritySeverity::Critical`] SIEM [`SecurityEvent`]
    /// with kind [`SecurityEventKind::Auth`], and a deterministic [`BreakGlassAuditPayload`]
    /// (`"auth.break_glass_activate"`). A legacy, other-algorithm, or below-policy token
    /// credential is rewritten under the current policy on successful activation.
    pub fn activate_break_glass(
        &mut self,
        request: BreakGlassRequest<'_>,
    ) -> CoreResult<BreakGlassOutcome> {
        require_non_empty(request.actor, "actor")?;
        require_non_empty(request.reason, "reason")?;
        require_non_empty(request.hostname, "hostname")?;
        require_non_empty(request.app_name, "app_name")?;

        let policy = self.config.hasher;
        let secret = request.token_secret.as_bytes();
        let Some(token) = self.break_glass_tokens.get(request.token_id) else {
            self.dummy.burn(&policy, secret)?;
            return Err(CoreError::UnknownBreakGlassToken);
        };

        if !token.enabled {
            let _ = black_box(token.credential.verify(secret, &policy)?);
            return Err(CoreError::UnknownBreakGlassToken);
        }

        let verified = token.credential.verify(secret, &policy)?;
        if !verified.matched {
            return Err(CoreError::UnknownBreakGlassToken);
        }

        if let Some(prev_ms) = self.last_break_glass_ms
            && request.now_ms < prev_ms
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev_ms,
                found_ms: request.now_ms,
            });
        }

        if let Some(active_until) = self.active_break_glass_expires_at_ms
            && request.now_ms < active_until
        {
            return Err(CoreError::BreakGlassAlreadyActive);
        }

        let granted_role = token.granted_role;
        let expires_at_ms = request
            .now_ms
            .saturating_add(self.config.break_glass_ttl_ms);
        self.last_break_glass_ms = Some(request.now_ms);
        self.active_break_glass_expires_at_ms = Some(expires_at_ms);
        if verified.needs_rehash
            && let Some(token) = self.break_glass_tokens.get_mut(request.token_id)
        {
            let _ = upgrade_credential(&mut token.credential, &policy, request.token_id, secret);
        }

        let session = AuthSession {
            username: request.actor.to_owned(),
            channel: LoginChannel::LocalConsole,
            base_role: granted_role,
            effective_role: granted_role,
            is_break_glass: true,
            break_glass_expires_at_ms: Some(expires_at_ms),
            idle_downgraded: false,
            created_at_ms: request.now_ms,
            last_activity_ms: request.now_ms,
            last_tick_ms: request.now_ms,
            idle_timeout_ms: self.config.idle_timeout_ms,
        };

        let message = format!(
            "Break-glass override activated by {} via token '{}' (role {}, expires at {} ms): {}",
            request.actor,
            request.token_id,
            granted_role.as_str(),
            expires_at_ms,
            request.reason
        );
        let security_event = SecurityEvent::new(
            SecurityEventKind::Auth,
            SecuritySeverity::Critical,
            request.now_ms,
            request.hostname,
            request.app_name,
            request.actor,
            message,
        )
        .with_detail("event_type", BREAK_GLASS_EVENT_TYPE)
        .with_detail("token_id", request.token_id)
        .with_detail("granted_role", granted_role.as_str())
        .with_detail("channel", LoginChannel::LocalConsole.as_str())
        .with_detail("reason", request.reason)
        .with_detail("expires_at_ms", expires_at_ms.to_string());

        let audit_payload = BreakGlassAuditPayload {
            action: BREAK_GLASS_EVENT_TYPE.to_owned(),
            token_id: request.token_id.to_owned(),
            actor: request.actor.to_owned(),
            reason: request.reason.to_owned(),
            granted_role,
            channel: LoginChannel::LocalConsole,
            activated_at_ms: request.now_ms,
            expires_at_ms,
        };

        Ok(BreakGlassOutcome {
            session,
            security_event,
            audit_payload,
        })
    }
}
