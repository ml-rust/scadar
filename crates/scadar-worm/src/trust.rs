use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canon::CanonicalWriter;
use crate::error::{WormError, WormResult};
use crate::hex::{decode_hex, encode_hex};
use crate::signer::{SigAlg, WormSigner, validate_public_key, verify_signature};

const KEY_ADMIT_DOMAIN: &[u8] = b"scadar-worm:key-admit:v2\0";
const KEY_CONTINUITY_DOMAIN: &[u8] = b"scadar-worm:key-continuity:v2\0";
const KEY_REVOKE_DOMAIN: &[u8] = b"scadar-worm:key-revoke:v2\0";

/// Derive the canonical key fingerprint: `sha256:` followed by hex(SHA-256(raw public key)).
#[must_use]
pub fn fingerprint_public_key(public_key: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(public_key).into();
    format!("sha256:{}", encode_hex(&digest))
}

/// Pinned root of trust that admits, rotates, and revokes signing keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRoot {
    /// Root signature algorithm.
    pub sig_alg: SigAlg,
    /// Lowercase hex raw root public key.
    pub public_key_hex: String,
}

impl TrustRoot {
    /// Build a trust root from a validated public key in lowercase hex.
    pub fn from_public_key_hex(sig_alg: SigAlg, public_key_hex: &str) -> WormResult<Self> {
        let raw = decode_hex(public_key_hex, sig_alg.public_key_len())?;
        validate_public_key(sig_alg, &raw)?;
        Ok(Self {
            sig_alg,
            public_key_hex: public_key_hex.to_owned(),
        })
    }

    /// Build a trust root from a signer's public key.
    #[must_use]
    pub fn from_signer(signer: &dyn WormSigner) -> Self {
        Self {
            sig_alg: signer.alg(),
            public_key_hex: encode_hex(&signer.public_key()),
        }
    }

    /// Verify a hex signature by the root over `msg`.
    pub fn verify(&self, msg: &[u8], signature_hex: &str) -> WormResult<()> {
        verify_hex_signature(self.sig_alg, &self.public_key_hex, msg, signature_hex)
            .map_err(|e| e.with_signature_context("trust-root", None))
    }
}

/// Lifecycle state of a signing key in [`crate::KeyTrustStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyStatus {
    /// Key is currently active for new signatures.
    Active,
    /// Key was superseded by a verified replacement key; still valid for historical archives.
    Retired,
    /// Key was revoked by the root; no signature by it is trusted.
    Revoked,
}

/// Public signing key admitted to [`crate::KeyTrustStore`] by the trust root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// Unique signing key identifier (`signer_kid`).
    pub signer_kid: String,
    /// Signature algorithm of this key.
    pub sig_alg: SigAlg,
    /// Lowercase hex raw public key.
    pub public_key_hex: String,
    /// Derived fingerprint `sha256:<hex>` of the raw public key; checked on registration.
    pub public_key_fingerprint: String,
    /// Optional TPM hardware attestation quote or EK certificate digest.
    pub tpm_attestation_digest: Option<String>,
    /// Inclusive validity start timestamp in Unix milliseconds.
    pub valid_from_ms: i64,
    /// Optional inclusive validity end timestamp in Unix milliseconds (set on rotation).
    pub valid_until_ms: Option<i64>,
    /// Current lifecycle status.
    pub status: KeyStatus,
    /// Lowercase hex root signature over [`TrustedKey::admission_bytes`] for admitted keys,
    /// or the root signature of the activating [`KeyContinuityRecord`] for rotated-in keys.
    pub root_signature: String,
}

impl TrustedKey {
    /// Canonical bytes the root signs to admit this key.
    ///
    /// Covers key id, algorithm, raw public key, attestation digest, and validity start.
    /// Status, validity end, and the signature itself are excluded.
    pub fn admission_bytes(&self) -> WormResult<Vec<u8>> {
        let raw = self.raw_public_key()?;
        Ok(CanonicalWriter::new(KEY_ADMIT_DOMAIN)
            .str(&self.signer_kid)
            .str(self.sig_alg.as_str())
            .bytes(&raw)
            .opt_str(self.tpm_attestation_digest.as_deref())
            .i64(self.valid_from_ms)
            .finish())
    }

    /// Decode and validate the raw public key bytes.
    pub fn raw_public_key(&self) -> WormResult<Vec<u8>> {
        let raw = decode_hex(&self.public_key_hex, self.sig_alg.public_key_len())?;
        validate_public_key(self.sig_alg, &raw)?;
        Ok(raw)
    }

    /// Verify a hex signature by this key over `msg` (no validity-window check).
    pub fn verify(&self, msg: &[u8], signature_hex: &str) -> WormResult<()> {
        verify_hex_signature(self.sig_alg, &self.public_key_hex, msg, signature_hex)
            .map_err(|e| e.with_signature_context(&self.signer_kid, None))
    }
}

/// Root-signed record bridging an outgoing key to its replacement (for example, a TPM swap).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyContinuityRecord {
    /// Outgoing key identifier being retired.
    pub old_kid: String,
    /// Replacement key identifier being activated.
    pub new_kid: String,
    /// Signature algorithm of the replacement key.
    pub new_sig_alg: SigAlg,
    /// Lowercase hex raw public key of the replacement key.
    pub new_public_key_hex: String,
    /// Optional TPM attestation digest for the replacement hardware module.
    pub new_tpm_attestation_digest: Option<String>,
    /// Last verified WORM chain head hash signed under `old_kid`.
    pub last_chain_head_hash: String,
    /// Handover timestamp in Unix milliseconds.
    pub rotated_at_ms: i64,
    /// Reason for rotation (for example, `"tpm-module-replacement"`).
    pub reason: String,
    /// Mandatory lowercase hex root signature over [`KeyContinuityRecord::signing_bytes`].
    pub root_signature: String,
    /// Lowercase hex signature by the outgoing key over the same bytes, when that key
    /// is still available; verified whenever present.
    pub old_key_signature: Option<String>,
}

impl KeyContinuityRecord {
    /// Canonical bytes signed by the root (and optionally the outgoing key).
    ///
    /// Binds the outgoing key's fingerprint so the record cannot be replayed onto a
    /// different key registered under the same id.
    pub fn signing_bytes(&self, old_key_fingerprint: &str) -> WormResult<Vec<u8>> {
        let new_raw = decode_hex(&self.new_public_key_hex, self.new_sig_alg.public_key_len())?;
        validate_public_key(self.new_sig_alg, &new_raw)?;
        Ok(CanonicalWriter::new(KEY_CONTINUITY_DOMAIN)
            .str(&self.old_kid)
            .str(old_key_fingerprint)
            .str(&self.new_kid)
            .str(self.new_sig_alg.as_str())
            .bytes(&new_raw)
            .opt_str(self.new_tpm_attestation_digest.as_deref())
            .str(&self.last_chain_head_hash)
            .i64(self.rotated_at_ms)
            .str(&self.reason)
            .finish())
    }

    /// Build the replacement [`TrustedKey`] this record activates.
    pub fn replacement_key(&self) -> WormResult<TrustedKey> {
        let new_raw = decode_hex(&self.new_public_key_hex, self.new_sig_alg.public_key_len())?;
        Ok(TrustedKey {
            signer_kid: self.new_kid.clone(),
            sig_alg: self.new_sig_alg,
            public_key_hex: self.new_public_key_hex.clone(),
            public_key_fingerprint: fingerprint_public_key(&new_raw),
            tpm_attestation_digest: self.new_tpm_attestation_digest.clone(),
            valid_from_ms: self.rotated_at_ms,
            valid_until_ms: None,
            status: KeyStatus::Active,
            root_signature: self.root_signature.clone(),
        })
    }
}

/// Root-signed revocation of a signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRevocation {
    /// Revoked key identifier.
    pub signer_kid: String,
    /// Revocation timestamp in Unix milliseconds.
    pub revoked_at_ms: i64,
    /// Reason for revocation (for example, `"key-compromise"`).
    pub reason: String,
    /// Lowercase hex root signature over [`KeyRevocation::signing_bytes`].
    pub root_signature: String,
}

impl KeyRevocation {
    /// Canonical bytes signed by the root.
    #[must_use]
    pub fn signing_bytes(&self, key_fingerprint: &str) -> Vec<u8> {
        CanonicalWriter::new(KEY_REVOKE_DOMAIN)
            .str(&self.signer_kid)
            .str(key_fingerprint)
            .i64(self.revoked_at_ms)
            .str(&self.reason)
            .finish()
    }
}

/// Verify a lowercase hex signature against a lowercase hex public key.
pub(crate) fn verify_hex_signature(
    alg: SigAlg,
    public_key_hex: &str,
    msg: &[u8],
    signature_hex: &str,
) -> WormResult<()> {
    let key = decode_hex(public_key_hex, alg.public_key_len())?;
    let sig = decode_hex(signature_hex, alg.signature_len()).map_err(|_| {
        WormError::InvalidSignature {
            signer_kid: String::new(),
            sequence: None,
        }
    })?;
    verify_signature(alg, &key, msg, &sig)
}
