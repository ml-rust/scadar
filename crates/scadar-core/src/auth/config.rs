use serde::{Deserialize, Serialize};

use super::credential::PasswordHasherPolicy;
use crate::error::{CoreError, CoreResult};

/// Legacy PBKDF2-HMAC-SHA256 iteration count (`100_000` rounds) of pre-PHC records.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;

/// Legacy minimum for [`AuthConfig::pbkdf2_iterations`] (`1_000` rounds).
pub const MIN_PBKDF2_ITERATIONS: u32 = 1_000;

/// Minimum permitted per-user or per-token cryptographic salt length (`16` bytes).
pub const MIN_PASSWORD_SALT_BYTES: usize = 16;

/// Maximum permitted per-user or per-token cryptographic salt length (`48` bytes).
pub const MAX_PASSWORD_SALT_BYTES: usize = 48;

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

const fn default_pbkdf2_iterations() -> u32 {
    DEFAULT_PBKDF2_ITERATIONS
}

/// Configuration governing password hashing, session timeouts, and remote backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Password hashing policy for new and rehashed credentials.
    #[serde(default = "PasswordHasherPolicy::argon2id_default")]
    pub hasher: PasswordHasherPolicy,
    /// Legacy PBKDF2 iteration setting; at least [`MIN_PBKDF2_ITERATIONS`]. New hashes use
    /// `hasher`; legacy records verify with their own stored iteration count.
    #[serde(default = "default_pbkdf2_iterations")]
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
            hasher: PasswordHasherPolicy::argon2id_default(),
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
    /// Validate the hasher policy, legacy KDF iterations, timeouts, and backoff limits.
    pub fn validate(&self) -> CoreResult<()> {
        self.hasher.validate()?;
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
