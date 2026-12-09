use sha2::{Digest, Sha256};

use super::record::CredentialRecord;
use crate::auth::config::{MAX_PASSWORD_SALT_BYTES, MIN_PASSWORD_SALT_BYTES};
use crate::error::{CoreError, CoreResult};

const REHASH_SALT_DOMAIN: &[u8] = b"scadar-rehash-v1";

/// Resolve a stored credential from either the `credential` field or the pre-PHC
/// `salt` / hash / `iterations` fields.
pub(crate) fn resolve_wire_credential(
    credential: Option<CredentialRecord>,
    salt: Option<Vec<u8>>,
    hash: Option<[u8; 32]>,
    iterations: Option<u32>,
) -> CoreResult<CredentialRecord> {
    match (credential, salt, hash, iterations) {
        (Some(record), None, None, None) => Ok(record),
        (None, Some(salt), Some(hash), Some(iterations)) => Ok(CredentialRecord::Legacy {
            salt,
            hash,
            iterations,
        }),
        _ => Err(CoreError::CredentialHash {
            reason: "stored record needs either `credential` or all legacy salt, hash, and \
                     iterations fields"
                .to_owned(),
        }),
    }
}

/// Salt for a login-time rehash: `old_salt` when within bounds, else the first 16 bytes of
/// `SHA-256("scadar-rehash-v1" || identity || old_salt)`.
pub(crate) fn rehash_salt(identity: &str, old_salt: &[u8]) -> Vec<u8> {
    if (MIN_PASSWORD_SALT_BYTES..=MAX_PASSWORD_SALT_BYTES).contains(&old_salt.len()) {
        return old_salt.to_vec();
    }
    let mut hasher = Sha256::new();
    hasher.update(REHASH_SALT_DOMAIN);
    hasher.update(identity.as_bytes());
    hasher.update(old_salt);
    hasher
        .finalize()
        .iter()
        .take(MIN_PASSWORD_SALT_BYTES)
        .copied()
        .collect()
}
