use std::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{WormError, WormResult};
use crate::hex::encode_hex;
use crate::trust::{KeyStatus, TrustedKey, fingerprint_public_key};

/// Ed25519 raw public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Ed25519 signature length in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Signature algorithm identifier carried by records, manifests, and trusted keys.
///
/// The wire name is stable kebab-case (`"ed25519"`). New algorithms are added as new
/// variants without changing the record or manifest layout.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigAlg {
    /// Ed25519 (RFC 8032) with strict verification; 32-byte public keys, 64-byte signatures.
    Ed25519,
}

impl SigAlg {
    /// Stable wire name of the algorithm, also used inside canonical signed bytes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
        }
    }

    /// Expected raw public key length in bytes for this algorithm.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_LEN,
        }
    }

    /// Expected raw signature length in bytes for this algorithm.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_LEN,
        }
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Signing backend for WORM records, manifests, and trust-store admissions.
///
/// Signing is fallible so hardware backends (TPM, HSM) can report device errors.
pub trait WormSigner: Send + Sync {
    /// Key identifier (`signer_kid`) written into records and manifests.
    fn kid(&self) -> &str;
    /// Signature algorithm produced by [`WormSigner::sign`].
    fn alg(&self) -> SigAlg;
    /// Raw public key bytes matching [`WormSigner::alg`].
    fn public_key(&self) -> Vec<u8>;
    /// Sign `msg` and return the raw signature bytes.
    fn sign(&self, msg: &[u8]) -> WormResult<Vec<u8>>;
}

/// Software Ed25519 signer backed by a 32-byte seed held in memory.
///
/// Key material is zeroized on drop and never printed by [`fmt::Debug`].
pub struct Ed25519SoftwareSigner {
    kid: String,
    key: SigningKey,
}

impl Ed25519SoftwareSigner {
    /// Build a signer from a key identifier and a 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed(kid: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            kid: kid.into(),
            key: SigningKey::from_bytes(&seed),
        }
    }

    /// Lowercase hex encoding of the raw 32-byte public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.key.verifying_key().as_bytes())
    }

    /// Build an active, not-yet-admitted [`TrustedKey`] for this signer.
    ///
    /// The returned key has an empty `root_signature`; admit it with
    /// [`crate::KeyTrustStore::admit_key`] or sign it with the root before registering.
    #[must_use]
    pub fn trusted_key(&self, valid_from_ms: i64) -> TrustedKey {
        let public_key = self.key.verifying_key().to_bytes();
        TrustedKey {
            signer_kid: self.kid.clone(),
            sig_alg: SigAlg::Ed25519,
            public_key_hex: encode_hex(&public_key),
            public_key_fingerprint: fingerprint_public_key(&public_key),
            tpm_attestation_digest: None,
            valid_from_ms,
            valid_until_ms: None,
            status: KeyStatus::Active,
            root_signature: String::new(),
        }
    }
}

impl fmt::Debug for Ed25519SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519SoftwareSigner")
            .field("kid", &self.kid)
            .field("public_key", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl WormSigner for Ed25519SoftwareSigner {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn alg(&self) -> SigAlg {
        SigAlg::Ed25519
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.verifying_key().to_bytes().to_vec()
    }

    fn sign(&self, msg: &[u8]) -> WormResult<Vec<u8>> {
        Ok(self.key.sign(msg).to_bytes().to_vec())
    }
}

/// Verify a raw signature over `msg` under `public_key` for algorithm `alg`.
///
/// Ed25519 uses strict verification (rejects small-order keys and non-canonical
/// signatures). Failures return [`WormError::InvalidPublicKey`] or
/// [`WormError::InvalidSignature`] with an empty key id and no sequence; callers add context.
pub fn verify_signature(alg: SigAlg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> WormResult<()> {
    match alg {
        SigAlg::Ed25519 => {
            let key_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = public_key
                .try_into()
                .map_err(|_| WormError::InvalidPublicKey)?;
            let key =
                VerifyingKey::from_bytes(&key_bytes).map_err(|_| WormError::InvalidPublicKey)?;
            let sig_bytes: [u8; ED25519_SIGNATURE_LEN] =
                sig.try_into().map_err(|_| bare_invalid_signature())?;
            let signature = Signature::from_bytes(&sig_bytes);
            key.verify_strict(msg, &signature)
                .map_err(|_| bare_invalid_signature())
        }
    }
}

/// Validate that `public_key` is a well-formed public key for `alg`.
pub fn validate_public_key(alg: SigAlg, public_key: &[u8]) -> WormResult<()> {
    match alg {
        SigAlg::Ed25519 => {
            let key_bytes: [u8; ED25519_PUBLIC_KEY_LEN] = public_key
                .try_into()
                .map_err(|_| WormError::InvalidPublicKey)?;
            VerifyingKey::from_bytes(&key_bytes)
                .map(|_| ())
                .map_err(|_| WormError::InvalidPublicKey)
        }
    }
}

fn bare_invalid_signature() -> WormError {
    WormError::InvalidSignature {
        signer_kid: String::new(),
        sequence: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_wrong_key() -> WormResult<()> {
        let signer = Ed25519SoftwareSigner::from_seed("k1", [7u8; 32]);
        let other = Ed25519SoftwareSigner::from_seed("k2", [8u8; 32]);
        let sig = signer.sign(b"hello")?;
        verify_signature(SigAlg::Ed25519, &signer.public_key(), b"hello", &sig)?;
        assert!(matches!(
            verify_signature(SigAlg::Ed25519, &signer.public_key(), b"hellO", &sig),
            Err(WormError::InvalidSignature { .. })
        ));
        assert!(matches!(
            verify_signature(SigAlg::Ed25519, &other.public_key(), b"hello", &sig),
            Err(WormError::InvalidSignature { .. })
        ));
        let mut flipped = sig.clone();
        if let Some(b) = flipped.first_mut() {
            *b ^= 0x01;
        }
        assert!(matches!(
            verify_signature(SigAlg::Ed25519, &signer.public_key(), b"hello", &flipped),
            Err(WormError::InvalidSignature { .. })
        ));
        assert!(matches!(
            verify_signature(SigAlg::Ed25519, &[0u8; 31], b"hello", &sig),
            Err(WormError::InvalidPublicKey)
        ));
        Ok(())
    }

    #[test]
    fn signatures_are_deterministic_for_fixed_seed() -> WormResult<()> {
        let a = Ed25519SoftwareSigner::from_seed("k1", [7u8; 32]);
        let b = Ed25519SoftwareSigner::from_seed("k1", [7u8; 32]);
        assert_eq!(a.sign(b"msg")?, b.sign(b"msg")?);
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.sign(b"msg")?.len(), ED25519_SIGNATURE_LEN);
        Ok(())
    }

    #[test]
    fn debug_never_prints_seed() {
        let signer = Ed25519SoftwareSigner::from_seed("k1", [7u8; 32]);
        let dbg = format!("{signer:?}");
        assert!(dbg.contains("k1"));
        assert!(!dbg.contains(&encode_hex(&[7u8; 32])));
    }

    #[test]
    fn sig_alg_wire_name_is_kebab_case() -> Result<(), serde_json::Error> {
        assert_eq!(serde_json::to_string(&SigAlg::Ed25519)?, "\"ed25519\"");
        Ok(())
    }
}
