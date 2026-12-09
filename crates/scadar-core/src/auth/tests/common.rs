use crate::auth::{AuthConfig, CredentialRecord, PasswordHasherPolicy, derive_pbkdf2_hmac_sha256};
use crate::error::CoreResult;

/// Auth config with the low-cost test hasher.
pub(super) fn test_auth_config() -> AuthConfig {
    AuthConfig {
        hasher: PasswordHasherPolicy::insecure_for_tests(),
        ..AuthConfig::default()
    }
}

/// Build a pre-PHC legacy PBKDF2 record at 1_000 iterations.
pub(super) fn legacy_record(secret: &str, salt: &[u8]) -> CoreResult<CredentialRecord> {
    Ok(CredentialRecord::Legacy {
        salt: salt.to_vec(),
        hash: derive_pbkdf2_hmac_sha256(secret.as_bytes(), salt, 1_000)?,
        iterations: 1_000,
    })
}
