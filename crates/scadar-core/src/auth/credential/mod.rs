mod dummy;
mod hmac;
mod legacy;
mod phc;
mod policy;
mod record;
#[cfg(test)]
mod tests;

pub(crate) use dummy::DummyCredential;
pub use hmac::{constant_time_eq, derive_pbkdf2_hmac_sha256, hmac_sha256};
pub(crate) use legacy::{rehash_salt, resolve_wire_credential};
pub(crate) use policy::require_salt_len;
pub use policy::{
    KdfKind, MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST, MAX_PBKDF2_ITERATIONS,
    MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST, MIN_ARGON2_T_COST, MIN_FIPS_PBKDF2_ITERATIONS,
    PasswordHasherPolicy,
};
pub use record::{CredentialRecord, VerifyOutcome};
