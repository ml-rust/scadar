use serde::{Deserialize, Serialize};

use super::rbac::{LoginChannel, Permission, Role};
use super::store::CredentialStore;
use crate::error::{CoreError, CoreResult, require_non_empty};

/// Authenticated operator or emergency break-glass session with monotonic idle downgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSession {
    pub(super) username: String,
    pub(super) channel: LoginChannel,
    pub(super) base_role: Role,
    pub(super) effective_role: Role,
    pub(super) is_break_glass: bool,
    pub(super) break_glass_expires_at_ms: Option<i64>,
    pub(super) idle_downgraded: bool,
    pub(super) created_at_ms: i64,
    pub(super) last_activity_ms: i64,
    pub(super) last_tick_ms: i64,
    pub(super) idle_timeout_ms: i64,
}

impl AuthSession {
    /// Open a remote session for a user an external identity provider authenticated,
    /// with `role` mapped from the provider's claims and the store's idle timeout.
    ///
    /// # Errors
    ///
    /// [`CoreError::EmptyField`] for a blank `username`.
    pub fn external(
        username: &str,
        role: Role,
        now_ms: i64,
        idle_timeout_ms: i64,
    ) -> CoreResult<Self> {
        require_non_empty(username, "username")?;
        Ok(Self {
            username: username.to_owned(),
            channel: LoginChannel::Remote,
            base_role: role,
            effective_role: role,
            is_break_glass: false,
            break_glass_expires_at_ms: None,
            idle_downgraded: false,
            created_at_ms: now_ms,
            last_activity_ms: now_ms,
            last_tick_ms: now_ms,
            idle_timeout_ms,
        })
    }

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
