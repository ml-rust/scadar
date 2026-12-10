mod break_glass;
mod config;
mod credential;
mod factor;
mod prefix;
mod rbac;
mod session;
mod store;
#[cfg(test)]
mod tests;
mod throttle;

pub use break_glass::{
    BreakGlassAuditPayload, BreakGlassOutcome, BreakGlassRequest, BreakGlassToken,
};
pub use config::{
    AuthConfig, BREAK_GLASS_EVENT_TYPE, DEFAULT_BREAK_GLASS_TTL_MS, DEFAULT_IDLE_TIMEOUT_MS,
    DEFAULT_PBKDF2_ITERATIONS, DEFAULT_REMOTE_BASE_BACKOFF_MS, DEFAULT_REMOTE_GRACE_ATTEMPTS,
    DEFAULT_REMOTE_MAX_BACKOFF_MS, MAX_PASSWORD_SALT_BYTES, MIN_PASSWORD_SALT_BYTES,
    MIN_PBKDF2_ITERATIONS,
};
pub use credential::{
    CredentialRecord, KdfKind, MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST,
    MAX_PBKDF2_ITERATIONS, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST,
    MIN_FIPS_PBKDF2_ITERATIONS, PasswordHasherPolicy, VerifyOutcome, constant_time_eq,
    derive_pbkdf2_hmac_sha256, hmac_sha256,
};
pub use factor::SecondFactor;
pub use prefix::{
    DIRECTORY_USER_PREFIX, LDAP_USER_PREFIX, RESERVED_USER_PREFIXES, is_reserved_username,
};
pub use rbac::{LoginChannel, Permission, Role};
pub use session::AuthSession;
pub use store::{AuthOutcome, CredentialStore, UserRecord};
pub use throttle::{DEFAULT_DIRECTORY_THROTTLE_CAPACITY, DirectoryThrottle};
