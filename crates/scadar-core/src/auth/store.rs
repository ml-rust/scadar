use std::collections::BTreeMap;
use std::hint::black_box;

use serde::{Deserialize, Deserializer, Serialize};

use super::break_glass::BreakGlassToken;
use super::config::AuthConfig;
use super::credential::{
    CredentialRecord, DummyCredential, PasswordHasherPolicy, rehash_salt, require_salt_len,
    resolve_wire_credential,
};
use super::factor::SecondFactor;
use super::rbac::{LoginChannel, Role};
use super::session::AuthSession;
use crate::error::{CoreError, CoreResult, require_non_empty};

const MAX_BACKOFF_SHIFT: u32 = 30;

/// Prefix of directory sign-in actors (`oidc:<username>`); reserved, so no local account
/// can be mistaken for a directory user in the audit trail.
pub const DIRECTORY_USER_PREFIX: &str = "oidc:";

/// Offline salted user credential and remote lockout record stored in [`CredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserRecord {
    /// Unique operator or service username.
    pub username: String,
    /// Assigned baseline RBAC role.
    pub role: Role,
    /// Stored password credential (PHC string or read-only legacy PBKDF2 record).
    pub credential: CredentialRecord,
    /// Whether this account is enabled for authentication.
    pub enabled: bool,
    /// Consecutive failed `Remote` login count since the last successful `Remote` login.
    pub consecutive_remote_failures: u32,
    /// Timestamp until which `Remote` authentication is locked out (Unix milliseconds).
    pub remote_locked_until_ms: Option<i64>,
    /// Most recent authentication timestamp observed for this user (Unix milliseconds).
    pub last_attempt_ms: Option<i64>,
}

#[derive(Deserialize)]
struct UserRecordWire {
    username: String,
    role: Role,
    #[serde(default)]
    credential: Option<CredentialRecord>,
    #[serde(default)]
    salt: Option<Vec<u8>>,
    #[serde(default)]
    password_hash: Option<[u8; 32]>,
    #[serde(default)]
    iterations: Option<u32>,
    enabled: bool,
    consecutive_remote_failures: u32,
    remote_locked_until_ms: Option<i64>,
    last_attempt_ms: Option<i64>,
}

impl<'de> Deserialize<'de> for UserRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = UserRecordWire::deserialize(deserializer)?;
        let credential = resolve_wire_credential(
            wire.credential,
            wire.salt,
            wire.password_hash,
            wire.iterations,
        )
        .map_err(serde::de::Error::custom)?;
        Ok(Self {
            username: wire.username,
            role: wire.role,
            credential,
            enabled: wire.enabled,
            consecutive_remote_failures: wire.consecutive_remote_failures,
            remote_locked_until_ms: wire.remote_locked_until_ms,
            last_attempt_ms: wire.last_attempt_ms,
        })
    }
}

/// Successful authentication result from [`CredentialStore::authenticate_with_outcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOutcome {
    /// Authenticated session.
    pub session: AuthSession,
    /// `true` when the stored credential was rewritten under the current hasher policy.
    pub rehashed: bool,
}

/// Deterministic offline credential store supporting salted Argon2id or PBKDF2 auth, remote
/// backoff, local console availability, and emergency break-glass token activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialStore {
    pub(super) config: AuthConfig,
    pub(super) users: BTreeMap<String, UserRecord>,
    pub(super) break_glass_tokens: BTreeMap<String, BreakGlassToken>,
    pub(super) active_break_glass_expires_at_ms: Option<i64>,
    pub(super) last_break_glass_ms: Option<i64>,
    #[serde(skip)]
    pub(super) dummy: DummyCredential,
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
            dummy: DummyCredential::default(),
        })
    }

    /// Return the active authentication configuration.
    #[must_use]
    pub const fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Replace the authentication configuration after validating it, keeping every user,
    /// token, and lockout record; use it when a deployment config overrides a loaded store's.
    pub fn with_config(mut self, config: AuthConfig) -> CoreResult<Self> {
        config.validate()?;
        self.config = config;
        Ok(self)
    }

    /// Insert or replace a user account hashed with the configured [`PasswordHasherPolicy`].
    ///
    /// # Errors
    ///
    /// [`CoreError::EmptyField`] for a blank username or empty password,
    /// [`CoreError::ReservedUsername`] for a username starting with
    /// [`DIRECTORY_USER_PREFIX`], or a salt or hashing error.
    pub fn upsert_user(
        &mut self,
        username: impl Into<String>,
        role: Role,
        password: &str,
        salt: &[u8],
    ) -> CoreResult<()> {
        let username = username.into();
        require_non_empty(&username, "username")?;
        if username.starts_with(DIRECTORY_USER_PREFIX) {
            return Err(CoreError::ReservedUsername { username });
        }
        if password.is_empty() {
            return Err(CoreError::EmptyField { field: "password" });
        }
        require_salt_len(salt)?;

        let credential = self.config.hasher.hash(password.as_bytes(), salt)?;
        self.users.insert(
            username.clone(),
            UserRecord {
                username,
                role,
                credential,
                enabled: true,
                consecutive_remote_failures: 0,
                remote_locked_until_ms: None,
                last_attempt_ms: None,
            },
        );
        Ok(())
    }

    /// Re-hash an existing user's password under the current policy with `new_salt`.
    ///
    /// Verifies `password` first; returns [`CoreError::InvalidCredentials`] on mismatch.
    pub fn rehash_user(
        &mut self,
        username: &str,
        password: &str,
        new_salt: &[u8],
    ) -> CoreResult<()> {
        require_salt_len(new_salt)?;
        let policy = self.config.hasher;
        let user = self
            .users
            .get_mut(username)
            .ok_or(CoreError::InvalidCredentials)?;
        if !user
            .credential
            .verify(password.as_bytes(), &policy)?
            .matched
        {
            return Err(CoreError::InvalidCredentials);
        }
        user.credential = policy.hash(password.as_bytes(), new_salt)?;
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

    /// Authenticate a user across [`LoginChannel::LocalConsole`] or [`LoginChannel::Remote`].
    ///
    /// Same as [`CredentialStore::authenticate_with_outcome`] without the rehash flag.
    pub fn authenticate(
        &mut self,
        username: &str,
        password: &str,
        channel: LoginChannel,
        now_ms: i64,
    ) -> CoreResult<AuthSession> {
        self.authenticate_with_outcome(username, password, channel, now_ms)
            .map(|outcome| outcome.session)
    }

    /// Authenticate a user and report whether the stored credential was rehashed.
    ///
    /// Unknown or disabled users spend one KDF evaluation under the current policy before
    /// returning [`CoreError::InvalidCredentials`]. Failed [`LoginChannel::Remote`] attempts
    /// trigger progressive exponential backoff once `remote_grace_attempts` is exceeded;
    /// [`LoginChannel::LocalConsole`] is never locked out. A locked-out attempt spends one
    /// decoy KDF evaluation and returns [`CoreError::RemoteAccountLocked`] for audit; callers
    /// facing the network must answer it exactly like [`CoreError::InvalidCredentials`] so the
    /// response does not confirm that the account exists. A successful login against a legacy,
    /// other-algorithm, or below-policy credential rewrites it as a PHC string under the
    /// current policy; a rehash failure keeps the old credential and still logs in.
    pub fn authenticate_with_outcome(
        &mut self,
        username: &str,
        password: &str,
        channel: LoginChannel,
        now_ms: i64,
    ) -> CoreResult<AuthOutcome> {
        self.authenticate_with_factor(username, password, channel, now_ms, |_| {
            SecondFactor::NotRequired
        })
    }

    /// [`CredentialStore::authenticate_with_outcome`] with a second factor checked by
    /// `factor` once the password matched.
    ///
    /// `factor` runs only for an enabled, unlocked account whose password matched, before
    /// the remote failure count is reset. [`SecondFactor::Rejected`] counts toward remote
    /// lockout like a wrong password and returns [`CoreError::SecondFactorRejected`];
    /// [`SecondFactor::Missing`] leaves the count unchanged and returns
    /// [`CoreError::SecondFactorRequired`]. Callers facing the network must answer a
    /// rejected factor exactly like [`CoreError::InvalidCredentials`].
    pub fn authenticate_with_factor(
        &mut self,
        username: &str,
        password: &str,
        channel: LoginChannel,
        now_ms: i64,
        factor: impl FnOnce(&UserRecord) -> SecondFactor,
    ) -> CoreResult<AuthOutcome> {
        require_non_empty(username, "username")?;
        let policy = self.config.hasher;

        let Some(user) = self.users.get_mut(username) else {
            self.dummy.burn(&policy, password.as_bytes())?;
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
            let _ = black_box(user.credential.verify(password.as_bytes(), &policy)?);
            return Err(CoreError::InvalidCredentials);
        }

        if channel == LoginChannel::Remote
            && let Some(locked_until_ms) = user.remote_locked_until_ms
            && now_ms < locked_until_ms
        {
            // Spend the same KDF work as a wrong password so timing does not reveal the
            // lockout, and with it the account; the caller answers as for bad credentials.
            self.dummy.burn(&policy, password.as_bytes())?;
            return Err(CoreError::RemoteAccountLocked {
                username: user.username.clone(),
                locked_until_ms,
                retry_after_ms: locked_until_ms.saturating_sub(now_ms),
            });
        }

        let verified = user.credential.verify(password.as_bytes(), &policy)?;
        if !verified.matched {
            if channel == LoginChannel::Remote {
                note_remote_failure(user, &self.config, now_ms);
            }
            return Err(CoreError::InvalidCredentials);
        }

        match factor(user) {
            SecondFactor::NotRequired | SecondFactor::Passed => {}
            SecondFactor::Missing => return Err(CoreError::SecondFactorRequired),
            SecondFactor::Rejected => {
                if channel == LoginChannel::Remote {
                    note_remote_failure(user, &self.config, now_ms);
                }
                return Err(CoreError::SecondFactorRejected);
            }
        }

        if channel == LoginChannel::Remote {
            user.consecutive_remote_failures = 0;
            user.remote_locked_until_ms = None;
        }

        let rehashed = verified.needs_rehash
            && upgrade_credential(
                &mut user.credential,
                &policy,
                &user.username,
                password.as_bytes(),
            );

        Ok(AuthOutcome {
            session: AuthSession {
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
            },
            rehashed,
        })
    }
}

/// Count one failed remote login against `user` and lock it out once the grace attempts
/// of `config` are spent, doubling the backoff per further failure up to its maximum.
fn note_remote_failure(user: &mut UserRecord, config: &AuthConfig, now_ms: i64) {
    user.consecutive_remote_failures = user.consecutive_remote_failures.saturating_add(1);
    if user.consecutive_remote_failures > config.remote_grace_attempts {
        let shift = user
            .consecutive_remote_failures
            .saturating_sub(config.remote_grace_attempts)
            .saturating_sub(1)
            .min(MAX_BACKOFF_SHIFT);
        let factor = 1_i64 << shift;
        let backoff_ms = config
            .remote_base_backoff_ms
            .saturating_mul(factor)
            .min(config.remote_max_backoff_ms);
        user.remote_locked_until_ms = Some(now_ms.saturating_add(backoff_ms));
    }
}

/// Rewrite `credential` under `policy`, reusing or deriving the salt; `false` on failure.
pub(super) fn upgrade_credential(
    credential: &mut CredentialRecord,
    policy: &PasswordHasherPolicy,
    identity: &str,
    secret: &[u8],
) -> bool {
    let Ok(old_salt) = credential.salt() else {
        return false;
    };
    let salt = rehash_salt(identity, &old_salt);
    match policy.hash(secret, &salt) {
        Ok(upgraded) => {
            *credential = upgraded;
            true
        }
        Err(_) => false,
    }
}
