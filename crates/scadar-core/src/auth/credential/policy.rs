use serde::{Deserialize, Serialize};

use super::phc;
use super::record::CredentialRecord;
use crate::auth::config::{MAX_PASSWORD_SALT_BYTES, MIN_PASSWORD_SALT_BYTES};
use crate::error::{CoreError, CoreResult};

/// Minimum Argon2id memory cost in KiB for new hashes (`19_456` KiB).
pub const MIN_ARGON2_M_COST_KIB: u32 = 19_456;
/// Minimum Argon2id time cost (passes) for new hashes (`2`).
pub const MIN_ARGON2_T_COST: u32 = 2;
/// Minimum Argon2id parallelism (lanes) (`1`).
pub const MIN_ARGON2_P_COST: u32 = 1;
/// Maximum Argon2id memory cost in KiB accepted from policies or stored hashes (`262_144` KiB).
pub const MAX_ARGON2_M_COST_KIB: u32 = 262_144;
/// Maximum Argon2id time cost accepted from policies or stored hashes (`16`).
pub const MAX_ARGON2_T_COST: u32 = 16;
/// Maximum Argon2id parallelism accepted from policies or stored hashes (`8`).
pub const MAX_ARGON2_P_COST: u32 = 8;
/// Minimum PBKDF2-HMAC-SHA256 iteration count in FIPS mode (`600_000`).
pub const MIN_FIPS_PBKDF2_ITERATIONS: u32 = 600_000;
/// Maximum PBKDF2-HMAC-SHA256 iteration count accepted from policies or stored hashes.
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

/// Default Argon2id memory cost in KiB (`65_536` KiB / 64 MiB).
const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
/// Default Argon2id time cost (`3`).
const DEFAULT_ARGON2_T_COST: u32 = 3;
/// Default Argon2id parallelism (`1`).
const DEFAULT_ARGON2_P_COST: u32 = 1;
/// Argon2 requires at least 8 KiB of memory per lane.
const ARGON2_MIN_KIB_PER_LANE: u32 = 8;

/// Password key-derivation algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KdfKind {
    /// Argon2id (RFC 9106), version `0x13`.
    Argon2id,
    /// PBKDF2-HMAC-SHA256 (RFC 8018); FIPS-approved algorithm.
    Pbkdf2Sha256,
}

impl KdfKind {
    /// Return the PHC algorithm identifier.
    #[must_use]
    pub const fn phc_id(self) -> &'static str {
        match self {
            Self::Argon2id => "argon2id",
            Self::Pbkdf2Sha256 => "pbkdf2-sha256",
        }
    }
}

/// Cost parameters of one KDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kdf", rename_all = "snake_case")]
pub(crate) enum KdfParams {
    /// Argon2id memory (KiB), time, and parallelism costs.
    Argon2id {
        /// Memory cost in KiB.
        m_cost_kib: u32,
        /// Time cost (passes).
        t_cost: u32,
        /// Parallelism (lanes).
        p_cost: u32,
    },
    /// PBKDF2-HMAC-SHA256 iteration count.
    Pbkdf2Sha256 {
        /// Iteration count.
        iterations: u32,
    },
}

impl KdfParams {
    /// Return the algorithm of these parameters.
    pub(crate) const fn kind(self) -> KdfKind {
        match self {
            Self::Argon2id { .. } => KdfKind::Argon2id,
            Self::Pbkdf2Sha256 { .. } => KdfKind::Pbkdf2Sha256,
        }
    }

    /// Reject parameters above the stored-hash caps or below the algorithm minimums.
    pub(crate) fn check_caps(self) -> CoreResult<()> {
        match self {
            Self::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                if !(1..=MAX_ARGON2_P_COST).contains(&p_cost) {
                    return Err(hash_error(format!(
                        "argon2 p ({p_cost}) outside 1..={MAX_ARGON2_P_COST}"
                    )));
                }
                if !(1..=MAX_ARGON2_T_COST).contains(&t_cost) {
                    return Err(hash_error(format!(
                        "argon2 t ({t_cost}) outside 1..={MAX_ARGON2_T_COST}"
                    )));
                }
                let min_m = p_cost.saturating_mul(ARGON2_MIN_KIB_PER_LANE);
                if !(min_m..=MAX_ARGON2_M_COST_KIB).contains(&m_cost_kib) {
                    return Err(hash_error(format!(
                        "argon2 m ({m_cost_kib}) outside {min_m}..={MAX_ARGON2_M_COST_KIB}"
                    )));
                }
                Ok(())
            }
            Self::Pbkdf2Sha256 { iterations } => {
                if !(1..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
                    return Err(hash_error(format!(
                        "pbkdf2 iterations ({iterations}) outside 1..={MAX_PBKDF2_ITERATIONS}"
                    )));
                }
                Ok(())
            }
        }
    }

    /// Return `true` when any cost is below `target` or the algorithm differs.
    pub(crate) const fn is_weaker_than(self, target: Self) -> bool {
        match (self, target) {
            (
                Self::Argon2id {
                    m_cost_kib,
                    t_cost,
                    p_cost,
                },
                Self::Argon2id {
                    m_cost_kib: target_m,
                    t_cost: target_t,
                    p_cost: target_p,
                },
            ) => m_cost_kib < target_m || t_cost < target_t || p_cost < target_p,
            (
                Self::Pbkdf2Sha256 { iterations },
                Self::Pbkdf2Sha256 {
                    iterations: target_iterations,
                },
            ) => iterations < target_iterations,
            _ => true,
        }
    }
}

/// Password hashing policy: algorithm, cost floor, and parameters for new hashes.
///
/// PBKDF2 mode selects a FIPS-approved algorithm; this implementation is not a validated
/// cryptographic module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHasherPolicy {
    #[serde(flatten)]
    pub(super) params: KdfParams,
    #[serde(skip)]
    floor_exempt: bool,
}

impl Default for PasswordHasherPolicy {
    fn default() -> Self {
        Self::argon2id_default()
    }
}

impl PasswordHasherPolicy {
    /// Argon2id with `m = 65_536` KiB, `t = 3`, `p = 1`.
    #[must_use]
    pub const fn argon2id_default() -> Self {
        Self {
            params: KdfParams::Argon2id {
                m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
                t_cost: DEFAULT_ARGON2_T_COST,
                p_cost: DEFAULT_ARGON2_P_COST,
            },
            floor_exempt: false,
        }
    }

    /// Argon2id with explicit costs; rejects values below the floor or above the caps.
    pub fn argon2id(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> CoreResult<Self> {
        let policy = Self {
            params: KdfParams::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            floor_exempt: false,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// FIPS-mode PBKDF2-HMAC-SHA256; requires at least [`MIN_FIPS_PBKDF2_ITERATIONS`].
    pub fn fips_pbkdf2(iterations: u32) -> CoreResult<Self> {
        let policy = Self {
            params: KdfParams::Pbkdf2Sha256 { iterations },
            floor_exempt: false,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Low-cost Argon2id policy that skips the floor; tests only.
    #[cfg(test)]
    pub(crate) const fn insecure_for_tests() -> Self {
        Self::insecure_argon2id_for_tests(8, 1, 1)
    }

    /// Argon2id policy with explicit costs that skips the floor; tests only.
    #[cfg(test)]
    pub(crate) const fn insecure_argon2id_for_tests(
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Self {
        Self {
            params: KdfParams::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            floor_exempt: true,
        }
    }

    /// PBKDF2 policy with explicit iterations that skips the floor; tests only.
    #[cfg(test)]
    pub(crate) const fn insecure_pbkdf2_for_tests(iterations: u32) -> Self {
        Self {
            params: KdfParams::Pbkdf2Sha256 { iterations },
            floor_exempt: true,
        }
    }

    /// Return the policy algorithm.
    #[must_use]
    pub const fn kind(&self) -> KdfKind {
        self.params.kind()
    }

    /// Validate the cost floor and caps.
    pub fn validate(&self) -> CoreResult<()> {
        self.params.check_caps().map_err(|err| match err {
            CoreError::CredentialHash { reason } => CoreError::InvalidAuthConfig { reason },
            other => other,
        })?;
        if self.floor_exempt {
            return Ok(());
        }
        match self.params {
            KdfParams::Argon2id {
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                if m_cost_kib < MIN_ARGON2_M_COST_KIB
                    || t_cost < MIN_ARGON2_T_COST
                    || p_cost < MIN_ARGON2_P_COST
                {
                    return Err(CoreError::InvalidAuthConfig {
                        reason: format!(
                            "argon2id m={m_cost_kib},t={t_cost},p={p_cost} below floor \
                             m={MIN_ARGON2_M_COST_KIB},t={MIN_ARGON2_T_COST},p={MIN_ARGON2_P_COST}"
                        ),
                    });
                }
            }
            KdfParams::Pbkdf2Sha256 { iterations } => {
                if iterations < MIN_FIPS_PBKDF2_ITERATIONS {
                    return Err(CoreError::InvalidAuthConfig {
                        reason: format!(
                            "pbkdf2 iterations ({iterations}) below {MIN_FIPS_PBKDF2_ITERATIONS}"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Hash `secret` with `salt` into a PHC-string [`CredentialRecord`].
    pub fn hash(&self, secret: &[u8], salt: &[u8]) -> CoreResult<CredentialRecord> {
        self.validate()?;
        require_salt_len(salt)?;
        let digest = phc::derive(self.params, secret, salt)?;
        Ok(CredentialRecord::Phc(phc::encode(
            self.params,
            salt,
            &digest,
        )))
    }
}

/// Reject salts outside [`MIN_PASSWORD_SALT_BYTES`]..=[`MAX_PASSWORD_SALT_BYTES`].
pub(crate) fn require_salt_len(salt: &[u8]) -> CoreResult<()> {
    if salt.len() < MIN_PASSWORD_SALT_BYTES {
        return Err(CoreError::InvalidPasswordSalt {
            min_len: MIN_PASSWORD_SALT_BYTES,
            found_len: salt.len(),
        });
    }
    if salt.len() > MAX_PASSWORD_SALT_BYTES {
        return Err(CoreError::PasswordSaltTooLong {
            max_len: MAX_PASSWORD_SALT_BYTES,
            found_len: salt.len(),
        });
    }
    Ok(())
}

/// Build a [`CoreError::CredentialHash`] carrying `reason`.
pub(super) fn hash_error(reason: String) -> CoreError {
    CoreError::CredentialHash { reason }
}
