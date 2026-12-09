use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::hmac::{constant_time_eq, derive_pbkdf2_zeroizing};
use super::phc;
use super::policy::{KdfParams, PasswordHasherPolicy};
use crate::error::CoreResult;

/// Result of [`CredentialRecord::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyOutcome {
    /// `true` when the secret matches the stored credential.
    pub matched: bool,
    /// `true` only when matched and the record is legacy, uses another algorithm, or has
    /// costs below the policy.
    pub needs_rehash: bool,
}

/// Stored password or token credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CredentialRecord {
    /// PHC string: `$argon2id$v=19$m=..,t=..,p=..$salt$hash` or `$pbkdf2-sha256$i=N$salt$hash`.
    Phc(String),
    /// Read-only pre-PHC PBKDF2-HMAC-SHA256 record; rehashed on the next successful login.
    Legacy {
        /// Salt bytes.
        salt: Vec<u8>,
        /// 32-byte PBKDF2-HMAC-SHA256 digest.
        hash: [u8; 32],
        /// PBKDF2 iteration count.
        iterations: u32,
    },
}

impl fmt::Debug for CredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Phc(text) => {
                let header = phc::parse(text).map_or_else(
                    |_| "<malformed>".to_owned(),
                    |parsed| phc::header(parsed.params),
                );
                f.debug_struct("Phc")
                    .field("header", &header)
                    .finish_non_exhaustive()
            }
            Self::Legacy { iterations, .. } => f
                .debug_struct("Legacy")
                .field("iterations", iterations)
                .finish_non_exhaustive(),
        }
    }
}

impl CredentialRecord {
    /// Return `true` for read-only pre-PHC records.
    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy { .. })
    }

    /// Verify `secret` in constant time and report whether a rehash under `policy` is due.
    ///
    /// Rejects malformed PHC strings and out-of-cap stored costs before hashing.
    pub fn verify(
        &self,
        secret: &[u8],
        policy: &PasswordHasherPolicy,
    ) -> CoreResult<VerifyOutcome> {
        let (matched, weaker) = match self {
            Self::Phc(text) => {
                let parsed = phc::parse(text)?;
                let candidate = phc::derive(parsed.params, secret, &parsed.salt)?;
                (
                    constant_time_eq(&candidate, &parsed.digest),
                    parsed.params.is_weaker_than(policy.params),
                )
            }
            Self::Legacy {
                salt,
                hash,
                iterations,
            } => {
                KdfParams::Pbkdf2Sha256 {
                    iterations: *iterations,
                }
                .check_caps()?;
                let candidate = derive_pbkdf2_zeroizing(secret, salt, *iterations)?;
                (constant_time_eq(&candidate, hash), true)
            }
        };
        Ok(VerifyOutcome {
            matched,
            needs_rehash: matched && weaker,
        })
    }

    /// Return the stored salt bytes, wiped on drop.
    pub(crate) fn salt(&self) -> CoreResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::Phc(text) => Ok(phc::parse(text)?.salt),
            Self::Legacy { salt, .. } => Ok(Zeroizing::new(salt.clone())),
        }
    }
}
