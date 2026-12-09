use std::collections::BTreeMap;
use std::hint::black_box;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, CoreResult};
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

/// Default PBKDF2-HMAC-SHA256 iteration count (`100_000` rounds).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;

/// Minimum permitted PBKDF2-HMAC-SHA256 iteration count (`1_000` rounds).
pub const MIN_PBKDF2_ITERATIONS: u32 = 1_000;

/// Minimum permitted per-user or per-token cryptographic salt length (`16` bytes).
pub const MIN_PASSWORD_SALT_BYTES: usize = 16;

/// Default session inactivity timeout before read-only downgrade (`900_000` ms / 15 min).
pub const DEFAULT_IDLE_TIMEOUT_MS: i64 = 900_000;

/// Default emergency break-glass override lifetime (`1_800_000` ms / 30 min).
pub const DEFAULT_BREAK_GLASS_TTL_MS: i64 = 1_800_000;

/// Default consecutive failed `Remote` attempts allowed before backoff lockout (`3`).
pub const DEFAULT_REMOTE_GRACE_ATTEMPTS: u32 = 3;

/// Default initial exponential backoff duration on `Remote` lockout (`2_000` ms).
pub const DEFAULT_REMOTE_BASE_BACKOFF_MS: i64 = 2_000;

/// Default maximum exponential backoff cap on `Remote` lockout (`300_000` ms / 5 min).
pub const DEFAULT_REMOTE_MAX_BACKOFF_MS: i64 = 300_000;

/// Canonical WORM event category emitted when break-glass override activates.
pub const BREAK_GLASS_EVENT_TYPE: &str = "auth.break_glass_activate";

const DUMMY_AUTH_SALT: &[u8] = b"scadar-dummy-salt-00000000000001";
const DUMMY_AUTH_DIGEST: [u8; 32] = [0_u8; 32];
const MAX_BACKOFF_SHIFT: u32 = 30;

/// IEC 62443-4-2 RBAC role enforcing separation of duties across runtime operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read-only HMI telemetry observer (also used as idle-downgrade fallback).
    Viewer,
    /// Plant control operator authorized for alarms and supervisory control actions.
    Operator,
    /// Controls and automation engineer authorized for config and operational bypasses.
    Engineer,
    /// Security and account administrator separated from live process control.
    Admin,
    /// Compliance auditor restricted to telemetry viewing and audit archive export.
    Auditor,
}

impl Role {
    /// Return the static canonical label for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Engineer => "engineer",
            Self::Admin => "admin",
            Self::Auditor => "auditor",
        }
    }

    /// Return the static ordered slice of permissions granted to this role.
    #[must_use]
    pub const fn permissions(self) -> &'static [Permission] {
        match self {
            Self::Viewer => &[Permission::ViewTelemetry],
            Self::Operator => &[
                Permission::ViewTelemetry,
                Permission::AckAlarm,
                Permission::OperateControl,
                Permission::ApproveSecondControl,
            ],
            Self::Engineer => &[
                Permission::ViewTelemetry,
                Permission::AckAlarm,
                Permission::ManageBypass,
                Permission::EditConfig,
            ],
            Self::Admin => &[Permission::ViewTelemetry, Permission::ManageUsers],
            Self::Auditor => &[Permission::ViewTelemetry, Permission::ExportAudit],
        }
    }

    /// Return `true` when this role grants `permission`.
    #[must_use]
    pub fn has_permission(self, permission: Permission) -> bool {
        self.permissions().contains(&permission)
    }
}

/// Fine-grained operational and administrative permissions governed by RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read live or historical process telemetry without changing state.
    ViewTelemetry,
    /// Acknowledge active ISA-18.2 alarms.
    AckAlarm,
    /// Select, operate, or cancel supervisory control outputs.
    OperateControl,
    /// Issue second-person approval on a four-eyes SBO control reservation.
    ApproveSecondControl,
    /// Apply or clear operational alarm, interlock, or maintenance bypasses.
    ManageBypass,
    /// Modify tag catalog, alarm limits, or PLC runtime configuration.
    EditConfig,
    /// Provision, enable, disable, or change roles on local user accounts.
    ManageUsers,
    /// Export sealed WORM audit records and compliance archives.
    ExportAudit,
}

impl Permission {
    /// Return the static canonical label for this permission.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewTelemetry => "view_telemetry",
            Self::AckAlarm => "ack_alarm",
            Self::OperateControl => "operate_control",
            Self::ApproveSecondControl => "approve_second_control",
            Self::ManageBypass => "manage_bypass",
            Self::EditConfig => "edit_config",
            Self::ManageUsers => "manage_users",
            Self::ExportAudit => "export_audit",
        }
    }
}

/// Network origin channel used during authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginChannel {
    /// Physical local operator console; exempt from remote brute-force lockouts.
    LocalConsole,
    /// Networked remote session subject to exponential backoff lockouts.
    Remote,
}

impl LoginChannel {
    /// Return the static canonical label for this login channel.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalConsole => "local_console",
            Self::Remote => "remote",
        }
    }
}

/// Configuration governing password KDF strength, session timeouts, and remote backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    /// PBKDF2-HMAC-SHA256 iteration count; must be at least [`MIN_PBKDF2_ITERATIONS`].
    pub pbkdf2_iterations: u32,
    /// Inactivity window in milliseconds before non-read-only sessions downgrade to `Viewer`.
    pub idle_timeout_ms: i64,
    /// Bounded lifetime in milliseconds for emergency break-glass sessions.
    pub break_glass_ttl_ms: i64,
    /// Number of consecutive failed `Remote` attempts tolerated before backoff engages.
    pub remote_grace_attempts: u32,
    /// Initial `Remote` lockout backoff in milliseconds after exceeding grace attempts.
    pub remote_base_backoff_ms: i64,
    /// Maximum `Remote` lockout backoff cap in milliseconds.
    pub remote_max_backoff_ms: i64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            pbkdf2_iterations: DEFAULT_PBKDF2_ITERATIONS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            break_glass_ttl_ms: DEFAULT_BREAK_GLASS_TTL_MS,
            remote_grace_attempts: DEFAULT_REMOTE_GRACE_ATTEMPTS,
            remote_base_backoff_ms: DEFAULT_REMOTE_BASE_BACKOFF_MS,
            remote_max_backoff_ms: DEFAULT_REMOTE_MAX_BACKOFF_MS,
        }
    }
}

impl AuthConfig {
    /// Validate configuration bounds for KDF iterations, timeouts, and backoff limits.
    pub fn validate(&self) -> CoreResult<()> {
        if self.pbkdf2_iterations < MIN_PBKDF2_ITERATIONS {
            return Err(CoreError::InvalidAuthConfig {
                reason: format!(
                    "pbkdf2_iterations ({}) must be at least {MIN_PBKDF2_ITERATIONS}",
                    self.pbkdf2_iterations
                ),
            });
        }
        if self.idle_timeout_ms <= 0 {
            return Err(CoreError::InvalidAuthConfig {
                reason: format!(
                    "idle_timeout_ms ({}) must be greater than zero",
                    self.idle_timeout_ms
                ),
            });
        }
        if self.break_glass_ttl_ms <= 0 {
            return Err(CoreError::InvalidAuthConfig {
                reason: format!(
                    "break_glass_ttl_ms ({}) must be greater than zero",
                    self.break_glass_ttl_ms
                ),
            });
        }
        if self.remote_base_backoff_ms <= 0 {
            return Err(CoreError::InvalidAuthConfig {
                reason: format!(
                    "remote_base_backoff_ms ({}) must be greater than zero",
                    self.remote_base_backoff_ms
                ),
            });
        }
        if self.remote_max_backoff_ms < self.remote_base_backoff_ms {
            return Err(CoreError::InvalidAuthConfig {
                reason: format!(
                    "remote_max_backoff_ms ({}) must be >= remote_base_backoff_ms ({})",
                    self.remote_max_backoff_ms, self.remote_base_backoff_ms
                ),
            });
        }
        Ok(())
    }
}

/// Compute a 32-byte RFC 2104 HMAC-SHA256 authentication tag.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let (mut ipad_state, mut opad_state) = hmac_sha256_key_states(key);
    ipad_state.update(message);
    let inner_digest: [u8; 32] = ipad_state.finalize().into();
    opad_state.update(inner_digest);
    opad_state.finalize().into()
}

/// Derive a 32-byte key via RFC 8018 PBKDF2-HMAC-SHA256 (`dkLen = 32`).
pub fn derive_pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> CoreResult<[u8; 32]> {
    if iterations == 0 {
        return Err(CoreError::InvalidAuthConfig {
            reason: "pbkdf2_iterations must be at least 1".to_owned(),
        });
    }

    let (ipad_base, opad_base) = hmac_sha256_key_states(password);

    let mut inner = ipad_base.clone();
    inner.update(salt);
    inner.update(1_u32.to_be_bytes());
    let inner_digest: [u8; 32] = inner.finalize().into();

    let mut outer = opad_base.clone();
    outer.update(inner_digest);
    let mut u: [u8; 32] = outer.finalize().into();
    let mut derived = u;

    for _ in 1..iterations {
        let mut inner_next = ipad_base.clone();
        inner_next.update(u);
        let inner_next_digest: [u8; 32] = inner_next.finalize().into();

        let mut outer_next = opad_base.clone();
        outer_next.update(inner_next_digest);
        u = outer_next.finalize().into();

        for (acc, byte) in derived.iter_mut().zip(u.iter()) {
            *acc ^= *byte;
        }
    }

    Ok(derived)
}

/// Compare two 32-byte digests in constant time without early exit.
#[must_use]
pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Offline salted user credential and remote lockout record stored in [`CredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// Unique operator or service username.
    pub username: String,
    /// Assigned baseline RBAC role.
    pub role: Role,
    /// Cryptographic salt bytes (at least [`MIN_PASSWORD_SALT_BYTES`] bytes).
    pub salt: Vec<u8>,
    /// Derived PBKDF2-HMAC-SHA256 32-byte digest.
    pub password_hash: [u8; 32],
    /// PBKDF2 iteration count bound to `password_hash`.
    pub iterations: u32,
    /// Whether this account is enabled for authentication.
    pub enabled: bool,
    /// Consecutive failed `Remote` login count since the last successful `Remote` login.
    pub consecutive_remote_failures: u32,
    /// Timestamp until which `Remote` authentication is locked out (Unix milliseconds).
    pub remote_locked_until_ms: Option<i64>,
    /// Most recent authentication timestamp observed for this user (Unix milliseconds).
    pub last_attempt_ms: Option<i64>,
}

/// Registered offline break-glass emergency token stored in [`CredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassToken {
    /// Unique identifier for the break-glass token or physical sealed envelope.
    pub token_id: String,
    /// RBAC role granted during the bounded break-glass session.
    pub granted_role: Role,
    /// Cryptographic salt bytes (at least [`MIN_PASSWORD_SALT_BYTES`] bytes).
    pub salt: Vec<u8>,
    /// Derived PBKDF2-HMAC-SHA256 digest of the break-glass token secret.
    pub secret_hash: [u8; 32],
    /// PBKDF2 iteration count bound to `secret_hash`.
    pub iterations: u32,
    /// Whether this break-glass token is enabled.
    pub enabled: bool,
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

/// Deterministic offline credential store supporting salted PBKDF2 auth, remote backoff,
/// local console availability, and emergency break-glass token activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStore {
    config: AuthConfig,
    users: BTreeMap<String, UserRecord>,
    break_glass_tokens: BTreeMap<String, BreakGlassToken>,
    active_break_glass_expires_at_ms: Option<i64>,
    last_break_glass_ms: Option<i64>,
}

impl CredentialStore {
    /// Create an empty [`CredentialStore`] after validating `config`.
    pub fn new(config: AuthConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            users: BTreeMap::new(),
            break_glass_tokens: BTreeMap::new(),
            active_break_glass_expires_at_ms: None,
            last_break_glass_ms: None,
        })
    }

    /// Return the active authentication configuration.
    #[must_use]
    pub const fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Insert or replace a user account with a salted PBKDF2-HMAC-SHA256 credential digest.
    pub fn upsert_user(
        &mut self,
        username: impl Into<String>,
        role: Role,
        password: &str,
        salt: &[u8],
    ) -> CoreResult<()> {
        let username = username.into();
        require_non_empty(&username, "username")?;
        if password.is_empty() {
            return Err(CoreError::EmptyField { field: "password" });
        }
        require_min_salt(salt)?;

        let password_hash =
            derive_pbkdf2_hmac_sha256(password.as_bytes(), salt, self.config.pbkdf2_iterations)?;
        self.users.insert(
            username.clone(),
            UserRecord {
                username,
                role,
                salt: salt.to_vec(),
                password_hash,
                iterations: self.config.pbkdf2_iterations,
                enabled: true,
                consecutive_remote_failures: 0,
                remote_locked_until_ms: None,
                last_attempt_ms: None,
            },
        );
        Ok(())
    }

    /// Enable or disable an existing user account.
    pub fn set_user_enabled(&mut self, username: &str, enabled: bool) -> CoreResult<()> {
        let user = self
            .users
            .get_mut(username)
            .ok_or(CoreError::InvalidCredentials)?;
        user.enabled = enabled;
        Ok(())
    }

    /// Look up a stored user record by username.
    #[must_use]
    pub fn user(&self, username: &str) -> Option<&UserRecord> {
        self.users.get(username)
    }

    /// Return all user records ordered deterministically by username.
    #[must_use]
    pub const fn users(&self) -> &BTreeMap<String, UserRecord> {
        &self.users
    }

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
        require_min_salt(salt)?;

        let secret_hash = derive_pbkdf2_hmac_sha256(
            token_secret.as_bytes(),
            salt,
            self.config.pbkdf2_iterations,
        )?;
        self.break_glass_tokens.insert(
            token_id.clone(),
            BreakGlassToken {
                token_id,
                granted_role: role,
                salt: salt.to_vec(),
                secret_hash,
                iterations: self.config.pbkdf2_iterations,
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

    /// Authenticate a user across [`LoginChannel::LocalConsole`] or [`LoginChannel::Remote`].
    ///
    /// Unknown or disabled users perform a constant-time dummy PBKDF2 derivation before returning
    /// [`CoreError::InvalidCredentials`]. Failed [`LoginChannel::Remote`] attempts trigger
    /// progressive exponential backoff once `remote_grace_attempts` is exceeded;
    /// [`LoginChannel::LocalConsole`] is never locked out.
    pub fn authenticate(
        &mut self,
        username: &str,
        password: &str,
        channel: LoginChannel,
        now_ms: i64,
    ) -> CoreResult<AuthSession> {
        require_non_empty(username, "username")?;

        let Some(user) = self.users.get_mut(username) else {
            dummy_pbkdf2_check(
                password.as_bytes(),
                DUMMY_AUTH_SALT,
                self.config.pbkdf2_iterations,
            )?;
            return Err(CoreError::InvalidCredentials);
        };

        if let Some(prev_ms) = user.last_attempt_ms
            && now_ms < prev_ms
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev_ms,
                found_ms: now_ms,
            });
        }
        user.last_attempt_ms = Some(now_ms);

        if !user.enabled {
            dummy_pbkdf2_check(password.as_bytes(), &user.salt, user.iterations)?;
            return Err(CoreError::InvalidCredentials);
        }

        if channel == LoginChannel::Remote
            && let Some(locked_until_ms) = user.remote_locked_until_ms
            && now_ms < locked_until_ms
        {
            return Err(CoreError::RemoteAccountLocked {
                username: user.username.clone(),
                locked_until_ms,
                retry_after_ms: locked_until_ms.saturating_sub(now_ms),
            });
        }

        let candidate =
            derive_pbkdf2_hmac_sha256(password.as_bytes(), &user.salt, user.iterations)?;
        if !constant_time_eq(&candidate, &user.password_hash) {
            if channel == LoginChannel::Remote {
                user.consecutive_remote_failures =
                    user.consecutive_remote_failures.saturating_add(1);
                if user.consecutive_remote_failures > self.config.remote_grace_attempts {
                    let shift = user
                        .consecutive_remote_failures
                        .saturating_sub(self.config.remote_grace_attempts)
                        .saturating_sub(1)
                        .min(MAX_BACKOFF_SHIFT);
                    let factor = 1_i64 << shift;
                    let backoff_ms = self
                        .config
                        .remote_base_backoff_ms
                        .saturating_mul(factor)
                        .min(self.config.remote_max_backoff_ms);
                    user.remote_locked_until_ms = Some(now_ms.saturating_add(backoff_ms));
                }
            }
            return Err(CoreError::InvalidCredentials);
        }

        if channel == LoginChannel::Remote {
            user.consecutive_remote_failures = 0;
            user.remote_locked_until_ms = None;
        }

        Ok(AuthSession {
            username: user.username.clone(),
            channel,
            base_role: user.role,
            effective_role: user.role,
            is_break_glass: false,
            break_glass_expires_at_ms: None,
            idle_downgraded: false,
            created_at_ms: now_ms,
            last_activity_ms: now_ms,
            last_tick_ms: now_ms,
            idle_timeout_ms: self.config.idle_timeout_ms,
        })
    }

    /// Activate an offline emergency break-glass override using a registered token.
    ///
    /// Produces a bounded [`AuthSession`], a [`SecuritySeverity::Critical`] SIEM [`SecurityEvent`]
    /// with kind [`SecurityEventKind::Auth`], and a deterministic [`BreakGlassAuditPayload`]
    /// (`"auth.break_glass_activate"`).
    pub fn activate_break_glass(
        &mut self,
        request: BreakGlassRequest<'_>,
    ) -> CoreResult<BreakGlassOutcome> {
        require_non_empty(request.actor, "actor")?;
        require_non_empty(request.reason, "reason")?;
        require_non_empty(request.hostname, "hostname")?;
        require_non_empty(request.app_name, "app_name")?;

        let Some(token) = self.break_glass_tokens.get(request.token_id) else {
            dummy_pbkdf2_check(
                request.token_secret.as_bytes(),
                DUMMY_AUTH_SALT,
                self.config.pbkdf2_iterations,
            )?;
            return Err(CoreError::UnknownBreakGlassToken);
        };

        if !token.enabled {
            dummy_pbkdf2_check(
                request.token_secret.as_bytes(),
                &token.salt,
                token.iterations,
            )?;
            return Err(CoreError::UnknownBreakGlassToken);
        }

        let candidate = derive_pbkdf2_hmac_sha256(
            request.token_secret.as_bytes(),
            &token.salt,
            token.iterations,
        )?;
        if !constant_time_eq(&candidate, &token.secret_hash) {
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

/// Authenticated operator or emergency break-glass session with monotonic idle downgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSession {
    username: String,
    channel: LoginChannel,
    base_role: Role,
    effective_role: Role,
    is_break_glass: bool,
    break_glass_expires_at_ms: Option<i64>,
    idle_downgraded: bool,
    created_at_ms: i64,
    last_activity_ms: i64,
    last_tick_ms: i64,
    idle_timeout_ms: i64,
}

impl AuthSession {
    /// Return the authenticated username or emergency responder identifier.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Return the origin login channel for this session.
    #[must_use]
    pub const fn channel(&self) -> LoginChannel {
        self.channel
    }

    /// Return the baseline role granted at session creation.
    #[must_use]
    pub const fn base_role(&self) -> Role {
        self.base_role
    }

    /// Return the current effective role after any idle or break-glass downgrade.
    #[must_use]
    pub const fn effective_role(&self) -> Role {
        self.effective_role
    }

    /// Return `true` when this session was created via emergency break-glass activation.
    #[must_use]
    pub const fn is_break_glass(&self) -> bool {
        self.is_break_glass
    }

    /// Return the break-glass expiration deadline in Unix milliseconds, if applicable.
    #[must_use]
    pub const fn break_glass_expires_at_ms(&self) -> Option<i64> {
        self.break_glass_expires_at_ms
    }

    /// Return `true` when this break-glass session has reached or passed its TTL deadline.
    #[must_use]
    pub fn is_break_glass_expired(&self) -> bool {
        self.is_break_glass
            && self
                .break_glass_expires_at_ms
                .is_some_and(|exp| self.last_tick_ms >= exp)
    }

    /// Return `true` when inactivity downgraded this session to read-only [`Role::Viewer`].
    #[must_use]
    pub const fn is_idle_downgraded(&self) -> bool {
        self.idle_downgraded
    }

    /// Return the session creation timestamp in Unix milliseconds.
    #[must_use]
    pub const fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// Return the most recent non-passive activity timestamp in Unix milliseconds.
    #[must_use]
    pub const fn last_activity_ms(&self) -> i64 {
        self.last_activity_ms
    }

    /// Return the most recent monotonic clock value observed by this session.
    #[must_use]
    pub const fn last_tick_ms(&self) -> i64 {
        self.last_tick_ms
    }

    /// Return the configured session inactivity timeout in milliseconds.
    #[must_use]
    pub const fn idle_timeout_ms(&self) -> i64 {
        self.idle_timeout_ms
    }

    /// Advance the session clock monotonically, applying break-glass expiry and idle downgrade.
    ///
    /// Both break-glass expiry and idle timeout downgrade `effective_role` to [`Role::Viewer`]
    /// so [`Permission::ViewTelemetry`] stays available for safety-critical plant visibility.
    pub fn tick(&mut self, now_ms: i64) -> CoreResult<()> {
        if now_ms < self.last_tick_ms {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: self.last_tick_ms,
                found_ms: now_ms,
            });
        }
        self.last_tick_ms = now_ms;

        if self.is_break_glass_expired() {
            self.effective_role = Role::Viewer;
        }

        if now_ms.saturating_sub(self.last_activity_ms) >= self.idle_timeout_ms {
            self.idle_downgraded = true;
            self.effective_role = Role::Viewer;
        }

        Ok(())
    }

    /// Record active non-passive operator engagement at `now_ms`.
    ///
    /// Advances the session clock first; becomes a no-op if `idle_downgraded` is already set.
    pub fn record_activity(&mut self, now_ms: i64) -> CoreResult<()> {
        self.tick(now_ms)?;
        if !self.idle_downgraded && !self.is_break_glass_expired() {
            self.last_activity_ms = now_ms;
        }
        Ok(())
    }

    /// Evaluate RBAC authorization for `permission` at `now_ms`.
    ///
    /// Evaluates idle and break-glass timers first. Passive [`Permission::ViewTelemetry`] checks
    /// never extend `last_activity_ms`; all other authorized actions refresh `last_activity_ms`.
    pub fn authorize(&mut self, permission: Permission, now_ms: i64) -> CoreResult<()> {
        self.tick(now_ms)?;

        if !self.effective_role.has_permission(permission) {
            return Err(CoreError::PermissionDenied {
                actor: self.username.clone(),
                role: self.effective_role.as_str(),
                permission: permission.as_str(),
            });
        }

        if permission != Permission::ViewTelemetry
            && !self.idle_downgraded
            && !self.is_break_glass_expired()
        {
            self.last_activity_ms = now_ms;
        }

        Ok(())
    }

    /// Reauthenticate an idle-downgraded standard session against `store` to restore `base_role`.
    ///
    /// Rejects break-glass sessions with [`CoreError::BreakGlassCannotReauthenticate`].
    pub fn reauthenticate(
        &mut self,
        store: &mut CredentialStore,
        password: &str,
        now_ms: i64,
    ) -> CoreResult<()> {
        if self.is_break_glass {
            return Err(CoreError::BreakGlassCannotReauthenticate);
        }

        self.tick(now_ms)?;
        let refreshed = store.authenticate(&self.username, password, self.channel, now_ms)?;
        self.base_role = refreshed.base_role;
        self.effective_role = refreshed.base_role;
        self.idle_downgraded = false;
        self.last_activity_ms = now_ms;
        self.last_tick_ms = now_ms;
        Ok(())
    }
}

fn hmac_sha256_key_states(key: &[u8]) -> (Sha256, Sha256) {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0_u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_LEN];
    let mut opad = [0x5c_u8; BLOCK_LEN];
    for ((in_byte, out_byte), &key_byte) in
        ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter())
    {
        *in_byte ^= key_byte;
        *out_byte ^= key_byte;
    }

    let mut ipad_state = Sha256::new();
    ipad_state.update(ipad);

    let mut opad_state = Sha256::new();
    opad_state.update(opad);

    (ipad_state, opad_state)
}

fn dummy_pbkdf2_check(secret: &[u8], salt: &[u8], iterations: u32) -> CoreResult<()> {
    let dummy = derive_pbkdf2_hmac_sha256(secret, salt, iterations)?;
    let _ = black_box(constant_time_eq(&dummy, &DUMMY_AUTH_DIGEST));
    Ok(())
}

fn require_non_empty(value: &str, field: &'static str) -> CoreResult<()> {
    if value.trim().is_empty() {
        return Err(CoreError::EmptyField { field });
    }
    Ok(())
}

fn require_min_salt(salt: &[u8]) -> CoreResult<()> {
    if salt.len() < MIN_PASSWORD_SALT_BYTES {
        return Err(CoreError::InvalidPasswordSalt {
            min_len: MIN_PASSWORD_SALT_BYTES,
            found_len: salt.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{format_cef, format_rfc5424};

    fn test_auth_config() -> AuthConfig {
        AuthConfig {
            pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
            ..AuthConfig::default()
        }
    }

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
        out
    }

    #[test]
    fn hmac_sha256_and_pbkdf2_match_known_answer_vectors() -> CoreResult<()> {
        // RFC 4231 / standard HMAC-SHA256 vectors (short key and >64-byte key).
        let mac_short = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            encode_hex(&mac_short),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );

        let long_key = [0xaa_u8; 131];
        let mac_long = hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            encode_hex(&mac_long),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 6070-adapted PBKDF2-HMAC-SHA256 known-answer vectors.
        let v1 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 1)?;
        assert_eq!(
            encode_hex(&v1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        let v2 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 2)?;
        assert_eq!(
            encode_hex(&v2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        let v3 = derive_pbkdf2_hmac_sha256(b"password", b"salt", 4_096)?;
        assert_eq!(
            encode_hex(&v3),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );

        let v4 = derive_pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4_096,
        )?;
        assert_eq!(
            encode_hex(&v4),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
        );

        assert!(constant_time_eq(&v3, &v3));
        assert!(!constant_time_eq(&v3, &v4));
        assert!(matches!(
            derive_pbkdf2_hmac_sha256(b"password", b"salt", 0),
            Err(CoreError::InvalidAuthConfig { .. })
        ));
        Ok(())
    }

    #[test]
    fn rbac_enforces_separation_of_duties() {
        let all_permissions = [
            Permission::ViewTelemetry,
            Permission::AckAlarm,
            Permission::OperateControl,
            Permission::ApproveSecondControl,
            Permission::ManageBypass,
            Permission::EditConfig,
            Permission::ManageUsers,
            Permission::ExportAudit,
        ];

        // Viewer: read-only telemetry.
        assert_eq!(Role::Viewer.permissions(), &[Permission::ViewTelemetry]);

        // Operator: live process operation without config, bypass, user admin, or audit export.
        assert!(Role::Operator.has_permission(Permission::OperateControl));
        assert!(Role::Operator.has_permission(Permission::ApproveSecondControl));
        assert!(Role::Operator.has_permission(Permission::AckAlarm));
        assert!(!Role::Operator.has_permission(Permission::ManageBypass));
        assert!(!Role::Operator.has_permission(Permission::EditConfig));
        assert!(!Role::Operator.has_permission(Permission::ManageUsers));
        assert!(!Role::Operator.has_permission(Permission::ExportAudit));

        // Engineer: configuration and bypasses without live actuation, user admin, or audit export.
        assert!(Role::Engineer.has_permission(Permission::EditConfig));
        assert!(Role::Engineer.has_permission(Permission::ManageBypass));
        assert!(!Role::Engineer.has_permission(Permission::OperateControl));
        assert!(!Role::Engineer.has_permission(Permission::ApproveSecondControl));
        assert!(!Role::Engineer.has_permission(Permission::ManageUsers));

        // Admin: separation of duties blocks control actuation, bypasses, config, and audit export.
        assert!(Role::Admin.has_permission(Permission::ManageUsers));
        assert!(Role::Admin.has_permission(Permission::ViewTelemetry));
        assert!(!Role::Admin.has_permission(Permission::OperateControl));
        assert!(!Role::Admin.has_permission(Permission::ApproveSecondControl));
        assert!(!Role::Admin.has_permission(Permission::ManageBypass));
        assert!(!Role::Admin.has_permission(Permission::EditConfig));
        assert!(!Role::Admin.has_permission(Permission::ExportAudit));

        // Auditor: telemetry and audit export only.
        assert!(Role::Auditor.has_permission(Permission::ExportAudit));
        assert!(Role::Auditor.has_permission(Permission::ViewTelemetry));
        assert!(!Role::Auditor.has_permission(Permission::OperateControl));
        assert!(!Role::Auditor.has_permission(Permission::ManageUsers));

        // Every role's `has_permission` matches its `permissions()` slice.
        for role in [
            Role::Viewer,
            Role::Operator,
            Role::Engineer,
            Role::Admin,
            Role::Auditor,
        ] {
            for perm in all_permissions {
                assert_eq!(
                    role.has_permission(perm),
                    role.permissions().contains(&perm)
                );
            }
            assert!(role.has_permission(Permission::ViewTelemetry));
        }
    }

    #[test]
    fn config_and_store_validation_reject_weak_or_empty_inputs() -> CoreResult<()> {
        assert!(matches!(
            CredentialStore::new(AuthConfig {
                pbkdf2_iterations: 999,
                ..AuthConfig::default()
            }),
            Err(CoreError::InvalidAuthConfig { .. })
        ));
        assert!(matches!(
            CredentialStore::new(AuthConfig {
                idle_timeout_ms: 0,
                ..AuthConfig::default()
            }),
            Err(CoreError::InvalidAuthConfig { .. })
        ));
        assert!(matches!(
            CredentialStore::new(AuthConfig {
                break_glass_ttl_ms: -1,
                ..AuthConfig::default()
            }),
            Err(CoreError::InvalidAuthConfig { .. })
        ));
        assert!(matches!(
            CredentialStore::new(AuthConfig {
                remote_base_backoff_ms: 5_000,
                remote_max_backoff_ms: 4_000,
                ..AuthConfig::default()
            }),
            Err(CoreError::InvalidAuthConfig { .. })
        ));

        let mut store = CredentialStore::new(test_auth_config())?;
        assert!(matches!(
            store.upsert_user("op.amina", Role::Operator, "strong-pass", b"short-salt"),
            Err(CoreError::InvalidPasswordSalt {
                min_len: 16,
                found_len: 10,
            })
        ));
        assert!(matches!(
            store.upsert_user("   ", Role::Operator, "strong-pass", b"0123456789abcdef"),
            Err(CoreError::EmptyField { field: "username" })
        ));
        assert!(matches!(
            store.upsert_user("op.amina", Role::Operator, "", b"0123456789abcdef"),
            Err(CoreError::EmptyField { field: "password" })
        ));

        store.upsert_user(
            "op.amina",
            Role::Operator,
            "correct-horse-battery",
            b"salt-op-amina-001",
        )?;

        // Unknown user fails with InvalidCredentials after dummy PBKDF2.
        assert!(matches!(
            store.authenticate("ghost.user", "anything", LoginChannel::Remote, 1_000),
            Err(CoreError::InvalidCredentials)
        ));

        // Disabled user cannot log in on any channel.
        store.set_user_enabled("op.amina", false)?;
        assert!(matches!(
            store.authenticate(
                "op.amina",
                "correct-horse-battery",
                LoginChannel::LocalConsole,
                2_000
            ),
            Err(CoreError::InvalidCredentials)
        ));

        store.set_user_enabled("op.amina", true)?;
        let session = store.authenticate(
            "op.amina",
            "correct-horse-battery",
            LoginChannel::LocalConsole,
            3_000,
        )?;
        assert_eq!(session.effective_role(), Role::Operator);
        Ok(())
    }

    #[test]
    fn remote_backoff_lockout_and_local_console_resilience() -> CoreResult<()> {
        let mut store = CredentialStore::new(test_auth_config())?;
        store.upsert_user(
            "op.amina",
            Role::Operator,
            "plant-secret-42",
            b"salt-op-amina-002",
        )?;

        // 3 grace attempts fail with InvalidCredentials without locking out.
        for t in [1_000_i64, 2_000, 3_000] {
            let err = store.authenticate("op.amina", "wrong", LoginChannel::Remote, t);
            assert!(matches!(err, Err(CoreError::InvalidCredentials)));
            assert_eq!(
                store
                    .user("op.amina")
                    .and_then(|u| u.remote_locked_until_ms),
                None
            );
        }

        // 4th remote failure triggers initial 2_000 ms backoff until 6_000 ms.
        assert!(matches!(
            store.authenticate("op.amina", "wrong", LoginChannel::Remote, 4_000),
            Err(CoreError::InvalidCredentials)
        ));
        let locked = store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 4_500);
        let Err(CoreError::RemoteAccountLocked {
            locked_until_ms,
            retry_after_ms,
            ..
        }) = locked
        else {
            return Err(CoreError::InvalidCredentials);
        };
        assert_eq!(locked_until_ms, 6_000);
        assert_eq!(retry_after_ms, 1_500);

        // LocalConsole MUST succeed even while Remote is locked out.
        let local = store.authenticate(
            "op.amina",
            "plant-secret-42",
            LoginChannel::LocalConsole,
            5_000,
        )?;
        assert_eq!(local.channel(), LoginChannel::LocalConsole);
        assert_eq!(local.effective_role(), Role::Operator);

        // Failed LocalConsole attempt also never adds remote backoff.
        assert!(matches!(
            store.authenticate("op.amina", "wrong", LoginChannel::LocalConsole, 5_100),
            Err(CoreError::InvalidCredentials)
        ));

        // Once 6_000 ms arrives, a 5th remote failure doubles backoff to 4_000 ms (until 10_000).
        assert!(matches!(
            store.authenticate("op.amina", "wrong", LoginChannel::Remote, 6_000),
            Err(CoreError::InvalidCredentials)
        ));
        let locked_2 =
            store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 7_000);
        assert!(matches!(
            locked_2,
            Err(CoreError::RemoteAccountLocked {
                locked_until_ms: 10_000,
                retry_after_ms: 3_000,
                ..
            })
        ));

        // Monotonic clock regression is rejected.
        assert!(matches!(
            store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 6_999),
            Err(CoreError::NonMonotonicTimestamp {
                previous_ms: 7_000,
                found_ms: 6_999,
            })
        ));

        // After 10_000 ms, valid Remote login succeeds and resets failure counter.
        let remote =
            store.authenticate("op.amina", "plant-secret-42", LoginChannel::Remote, 10_000)?;
        assert_eq!(remote.channel(), LoginChannel::Remote);
        assert_eq!(
            store
                .user("op.amina")
                .map(|u| u.consecutive_remote_failures),
            Some(0)
        );
        assert_eq!(
            store
                .user("op.amina")
                .and_then(|u| u.remote_locked_until_ms),
            None
        );
        Ok(())
    }

    #[test]
    fn break_glass_activation_siem_worm_duplicate_and_auto_expiry() -> CoreResult<()> {
        let mut store = CredentialStore::new(test_auth_config())?;
        store.register_break_glass_token(
            "bg-envelope-01",
            Role::Operator,
            "break-glass-9911",
            b"bg-salt-000000001",
        )?;

        // Unknown or wrong break-glass secret is rejected.
        assert!(matches!(
            store.activate_break_glass(BreakGlassRequest {
                token_id: "bg-envelope-01",
                token_secret: "wrong-secret",
                actor: "op.tariq",
                reason: "PLC cabinet outage",
                hostname: "edge-wwtp-01",
                app_name: "scadar-shadow",
                now_ms: 10_000,
            }),
            Err(CoreError::UnknownBreakGlassToken)
        ));

        let mut outcome = store.activate_break_glass(BreakGlassRequest {
            token_id: "bg-envelope-01",
            token_secret: "break-glass-9911",
            actor: "op.tariq",
            reason: "Emergency clarifier valve manual trip",
            hostname: "edge-wwtp-01",
            app_name: "scadar-shadow",
            now_ms: 10_000,
        })?;

        // SIEM event is Critical Auth with valid RFC 5424 & CEF formatting.
        assert_eq!(outcome.security_event.kind, SecurityEventKind::Auth);
        assert_eq!(outcome.security_event.severity, SecuritySeverity::Critical);
        let syslog = format_rfc5424(&outcome.security_event);
        assert!(syslog.starts_with("<82>1 "));
        let cef = format_cef(&outcome.security_event);
        assert!(cef.contains("|AUTH|Authentication Event|8|"));

        // WORM audit payload exposes canonical JSON `"auth.break_glass_activate"`.
        assert_eq!(
            outcome.audit_payload.event_type(),
            "auth.break_glass_activate"
        );
        let audit_json = outcome.audit_payload.to_canonical_json()?;
        assert!(audit_json.contains("\"auth.break_glass_activate\""));

        // Duplicate break-glass activation while active fails with BreakGlassAlreadyActive.
        assert!(matches!(
            store.activate_break_glass(BreakGlassRequest {
                token_id: "bg-envelope-01",
                token_secret: "break-glass-9911",
                actor: "op.amina",
                reason: "Second override",
                hostname: "edge-wwtp-01",
                app_name: "scadar-shadow",
                now_ms: 20_000,
            }),
            Err(CoreError::BreakGlassAlreadyActive)
        ));

        // Break-glass session grants Operator before TTL, cannot reauthenticate, and auto-expires.
        assert!(outcome.session.is_break_glass());
        outcome
            .session
            .authorize(Permission::OperateControl, 500_000)?;
        assert!(matches!(
            outcome
                .session
                .reauthenticate(&mut store, "break-glass-9911", 500_100),
            Err(CoreError::BreakGlassCannotReauthenticate)
        ));

        let expires_at = 10_000 + DEFAULT_BREAK_GLASS_TTL_MS;
        outcome.session.tick(expires_at)?;
        assert!(outcome.session.is_break_glass_expired());
        assert_eq!(outcome.session.effective_role(), Role::Viewer);
        assert!(matches!(
            outcome
                .session
                .authorize(Permission::OperateControl, expires_at),
            Err(CoreError::PermissionDenied { .. })
        ));
        outcome
            .session
            .authorize(Permission::ViewTelemetry, expires_at)?;

        // Once expired, a new break-glass session may be activated if still needed.
        let renewed = store.activate_break_glass(BreakGlassRequest {
            token_id: "bg-envelope-01",
            token_secret: "break-glass-9911",
            actor: "op.amina",
            reason: "Extended emergency recovery",
            hostname: "edge-wwtp-01",
            app_name: "scadar-shadow",
            now_ms: expires_at,
        })?;
        assert_eq!(renewed.session.effective_role(), Role::Operator);
        Ok(())
    }

    #[test]
    fn idle_downgrade_keeps_view_telemetry_and_reauth_restores_operator() -> CoreResult<()> {
        let mut store = CredentialStore::new(test_auth_config())?;
        store.upsert_user(
            "op.amina",
            Role::Operator,
            "shift-pass-2026",
            b"salt-op-amina-003",
        )?;

        let mut session = store.authenticate(
            "op.amina",
            "shift-pass-2026",
            LoginChannel::LocalConsole,
            1_000,
        )?;

        // Passive ViewTelemetry polling must NOT extend last_activity_ms.
        session.authorize(Permission::ViewTelemetry, 500_000)?;
        assert_eq!(session.last_activity_ms(), 1_000);
        assert!(!session.is_idle_downgraded());

        // Active OperateControl DOES extend last_activity_ms.
        session.authorize(Permission::OperateControl, 600_000)?;
        assert_eq!(session.last_activity_ms(), 600_000);

        // ViewTelemetry polling past idle_timeout_ms (600_000 + 900_000) triggers downgrade,
        // yet ViewTelemetry itself remains permitted.
        session.authorize(Permission::ViewTelemetry, 1_500_000)?;
        assert!(session.is_idle_downgraded());
        assert_eq!(session.effective_role(), Role::Viewer);

        // OperateControl is blocked once idle-downgraded.
        assert!(matches!(
            session.authorize(Permission::OperateControl, 1_500_100),
            Err(CoreError::PermissionDenied {
                role: "viewer",
                permission: "operate_control",
                ..
            })
        ));

        // record_activity is a no-op while idle_downgraded.
        session.record_activity(1_500_200)?;
        assert!(session.is_idle_downgraded());
        assert_eq!(session.effective_role(), Role::Viewer);
        assert_eq!(session.last_activity_ms(), 600_000);

        // Wrong password leaves session downgraded.
        assert!(matches!(
            session.reauthenticate(&mut store, "wrong-pass", 1_500_300),
            Err(CoreError::InvalidCredentials)
        ));
        assert!(session.is_idle_downgraded());
        assert_eq!(session.effective_role(), Role::Viewer);

        // Valid password restores Operator authority and refreshes activity timestamp.
        session.reauthenticate(&mut store, "shift-pass-2026", 1_500_400)?;
        assert!(!session.is_idle_downgraded());
        assert_eq!(session.effective_role(), Role::Operator);
        assert_eq!(session.last_activity_ms(), 1_500_400);
        session.authorize(Permission::OperateControl, 1_500_500)?;
        Ok(())
    }

    #[test]
    fn credential_store_and_break_glass_canonical_json_are_deterministic() -> CoreResult<()> {
        let mut store_a = CredentialStore::new(test_auth_config())?;
        store_a.upsert_user("op.zara", Role::Operator, "pw-z", b"salt-z-0000000001")?;
        store_a.upsert_user("op.amina", Role::Admin, "pw-a", b"salt-a-0000000001")?;
        store_a.register_break_glass_token("bg-2", Role::Operator, "sec-2", b"salt-bg-00000002")?;
        store_a.register_break_glass_token("bg-1", Role::Engineer, "sec-1", b"salt-bg-00000001")?;

        let mut store_b = CredentialStore::new(test_auth_config())?;
        store_b.upsert_user("op.amina", Role::Admin, "pw-a", b"salt-a-0000000001")?;
        store_b.upsert_user("op.zara", Role::Operator, "pw-z", b"salt-z-0000000001")?;
        store_b.register_break_glass_token("bg-1", Role::Engineer, "sec-1", b"salt-bg-00000001")?;
        store_b.register_break_glass_token("bg-2", Role::Operator, "sec-2", b"salt-bg-00000002")?;

        let json_a =
            serde_json::to_string(&store_a).map_err(|e| CoreError::Serialization(e.to_string()))?;
        let json_b =
            serde_json::to_string(&store_b).map_err(|e| CoreError::Serialization(e.to_string()))?;
        assert_eq!(json_a, json_b);

        let bg_a = store_a.activate_break_glass(BreakGlassRequest {
            token_id: "bg-1",
            token_secret: "sec-1",
            actor: "eng.tariq",
            reason: "PLC flash recovery",
            hostname: "edge-01",
            app_name: "scadar",
            now_ms: 42_000,
        })?;
        let bg_b = store_b.activate_break_glass(BreakGlassRequest {
            token_id: "bg-1",
            token_secret: "sec-1",
            actor: "eng.tariq",
            reason: "PLC flash recovery",
            hostname: "edge-01",
            app_name: "scadar",
            now_ms: 42_000,
        })?;
        assert_eq!(
            bg_a.audit_payload.to_canonical_json()?,
            bg_b.audit_payload.to_canonical_json()?
        );
        Ok(())
    }
}
