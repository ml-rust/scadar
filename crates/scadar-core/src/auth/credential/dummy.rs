use std::fmt;
use std::hint::black_box;

use super::policy::PasswordHasherPolicy;
use super::record::CredentialRecord;
use crate::error::CoreResult;

const DUMMY_SECRET: &[u8] = b"scadar-dummy-secret";
const DUMMY_SALT: &[u8] = b"scadar-dummy-salt-00000000000001";

/// Lazily cached decoy credential that equalizes work for unknown accounts or tokens.
///
/// Never serialized; always compares equal.
#[derive(Clone, Default)]
pub(crate) struct DummyCredential {
    cached: Option<(PasswordHasherPolicy, CredentialRecord)>,
}

impl PartialEq for DummyCredential {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for DummyCredential {}

impl fmt::Debug for DummyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DummyCredential")
    }
}

impl DummyCredential {
    /// `true` once a decoy evaluation has run.
    #[cfg(test)]
    pub(crate) const fn is_primed(&self) -> bool {
        self.cached.is_some()
    }

    /// Spend one KDF evaluation under `policy` and discard the result.
    pub(crate) fn burn(&mut self, policy: &PasswordHasherPolicy, secret: &[u8]) -> CoreResult<()> {
        match &self.cached {
            Some((cached_policy, record)) if cached_policy == policy => {
                let _ = black_box(record.verify(secret, policy)?);
            }
            _ => {
                let record = policy.hash(DUMMY_SECRET, DUMMY_SALT)?;
                self.cached = Some((*policy, record));
            }
        }
        Ok(())
    }
}
