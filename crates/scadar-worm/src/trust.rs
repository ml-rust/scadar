use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chain::encode_hex;
use crate::error::{WormError, WormResult};

/// Lifecycle state of a signing key in [`KeyTrustStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyStatus {
    /// Key is currently active for new signatures.
    Active,
    /// Key was superseded by a verified replacement key; still valid for historical archives.
    Retired,
    /// Key was explicitly revoked and must not be trusted after `revoked_at_ms`.
    Revoked,
}

/// Public signing key metadata tracked by [`KeyTrustStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    /// Unique signing key identifier (`signer_kid`).
    pub signer_kid: String,
    /// Hex-encoded public key fingerprint (for example, SHA-256 of SubjectPublicKeyInfo).
    pub public_key_fingerprint: String,
    /// Optional TPM hardware attestation quote or EK certificate digest.
    pub tpm_attestation_digest: Option<String>,
    /// Inclusive validity start timestamp in Unix milliseconds.
    pub valid_from_ms: i64,
    /// Optional inclusive validity end timestamp in Unix milliseconds (set on rotation/retirement).
    pub valid_until_ms: Option<i64>,
    /// Current lifecycle status.
    pub status: KeyStatus,
}

/// Signed continuity record bridging an outgoing TPM key to its replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyContinuityRecord {
    /// Outgoing key identifier being retired.
    pub old_kid: String,
    /// Replacement key identifier being activated.
    pub new_kid: String,
    /// Public key fingerprint of the replacement key.
    pub new_public_key_fingerprint: String,
    /// Optional TPM attestation digest for the replacement hardware module.
    pub new_tpm_attestation_digest: Option<String>,
    /// Last verified WORM chain head hash signed under `old_kid`.
    pub last_chain_head_hash: String,
    /// Handover timestamp in Unix milliseconds.
    pub rotated_at_ms: i64,
    /// Reason for rotation (for example, `"tpm-module-replacement"`).
    pub reason: String,
    /// Deterministic SHA-256 binding digest over the continuity fields and outgoing key fingerprint.
    pub continuity_digest: String,
}

impl KeyContinuityRecord {
    /// Compute the deterministic continuity digest tying `old_key_fingerprint` to the rotation record.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn compute_digest(
        old_kid: &str,
        old_key_fingerprint: &str,
        new_kid: &str,
        new_public_key_fingerprint: &str,
        last_chain_head_hash: &str,
        rotated_at_ms: i64,
        reason: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"scadar-worm:key-continuity:v1\0");
        for field in [
            old_kid,
            old_key_fingerprint,
            new_kid,
            new_public_key_fingerprint,
            last_chain_head_hash,
            reason,
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.update(rotated_at_ms.to_be_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        encode_hex(&digest)
    }
}

/// Pure-Rust trust store tracking signing keys and TPM-replacement continuity history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyTrustStore {
    keys: BTreeMap<String, TrustedKey>,
    continuity_log: Vec<KeyContinuityRecord>,
}

impl KeyTrustStore {
    /// Create an empty trust store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an initial trusted key.
    pub fn register_key(&mut self, key: TrustedKey) -> WormResult<()> {
        if self.keys.contains_key(&key.signer_kid) {
            return Err(WormError::DuplicateKeyId {
                signer_kid: key.signer_kid,
            });
        }
        self.keys.insert(key.signer_kid.clone(), key);
        Ok(())
    }

    /// Apply a TPM-replacement continuity record, retiring `old_kid` and activating `new_kid`.
    pub fn apply_continuity(&mut self, record: KeyContinuityRecord) -> WormResult<()> {
        if self.keys.contains_key(&record.new_kid) {
            return Err(WormError::DuplicateKeyId {
                signer_kid: record.new_kid,
            });
        }

        let Some(old_key) = self.keys.get(&record.old_kid) else {
            return Err(WormError::InvalidContinuityRecord {
                old_kid: record.old_kid,
                new_kid: record.new_kid,
                reason: "outgoing key is not registered in trust store".to_owned(),
            });
        };

        if old_key.status != KeyStatus::Active {
            return Err(WormError::InvalidContinuityRecord {
                old_kid: record.old_kid,
                new_kid: record.new_kid,
                reason: "outgoing key is not active".to_owned(),
            });
        }

        if record.rotated_at_ms < old_key.valid_from_ms {
            return Err(WormError::InvalidContinuityRecord {
                old_kid: record.old_kid,
                new_kid: record.new_kid,
                reason: "rotation timestamp precedes outgoing key validity start".to_owned(),
            });
        }

        let expected = KeyContinuityRecord::compute_digest(
            &record.old_kid,
            &old_key.public_key_fingerprint,
            &record.new_kid,
            &record.new_public_key_fingerprint,
            &record.last_chain_head_hash,
            record.rotated_at_ms,
            &record.reason,
        );
        if record.continuity_digest != expected {
            return Err(WormError::InvalidContinuityRecord {
                old_kid: record.old_kid,
                new_kid: record.new_kid,
                reason: "continuity digest mismatch".to_owned(),
            });
        }

        if let Some(old_mut) = self.keys.get_mut(&record.old_kid) {
            old_mut.status = KeyStatus::Retired;
            old_mut.valid_until_ms = Some(record.rotated_at_ms);
        }

        let replacement = TrustedKey {
            signer_kid: record.new_kid.clone(),
            public_key_fingerprint: record.new_public_key_fingerprint.clone(),
            tpm_attestation_digest: record.new_tpm_attestation_digest.clone(),
            valid_from_ms: record.rotated_at_ms,
            valid_until_ms: None,
            status: KeyStatus::Active,
        };
        self.keys
            .insert(replacement.signer_kid.clone(), replacement);
        self.continuity_log.push(record);
        Ok(())
    }

    /// Look up a key by `signer_kid`.
    #[must_use]
    pub fn get(&self, signer_kid: &str) -> Option<&TrustedKey> {
        self.keys.get(signer_kid)
    }

    /// Return the chronological continuity log.
    #[must_use]
    pub fn continuity_log(&self) -> &[KeyContinuityRecord] {
        &self.continuity_log
    }

    /// Check that `signer_kid` exists and was valid at `timestamp_ms`.
    pub fn verify_signer_at(&self, signer_kid: &str, timestamp_ms: i64) -> WormResult<&TrustedKey> {
        let Some(key) = self.keys.get(signer_kid) else {
            return Err(WormError::UnknownSignerKey {
                signer_kid: signer_kid.to_owned(),
            });
        };

        if key.status == KeyStatus::Revoked {
            return Err(WormError::KeyNotValidAtTimestamp {
                signer_kid: signer_kid.to_owned(),
                timestamp_ms,
            });
        }

        if timestamp_ms < key.valid_from_ms {
            return Err(WormError::KeyNotValidAtTimestamp {
                signer_kid: signer_kid.to_owned(),
                timestamp_ms,
            });
        }

        if let Some(until) = key.valid_until_ms
            && timestamp_ms > until
        {
            return Err(WormError::KeyNotValidAtTimestamp {
                signer_kid: signer_kid.to_owned(),
                timestamp_ms,
            });
        }

        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm_key_rotation_continuity_preserves_historical_validity() -> WormResult<()> {
        let mut store = KeyTrustStore::new();
        store.register_key(TrustedKey {
            signer_kid: "tpm-slot-0".to_owned(),
            public_key_fingerprint: "fp-old-0001".to_owned(),
            tpm_attestation_digest: Some("ek-old-01".to_owned()),
            valid_from_ms: 1_000,
            valid_until_ms: None,
            status: KeyStatus::Active,
        })?;

        let digest = KeyContinuityRecord::compute_digest(
            "tpm-slot-0",
            "fp-old-0001",
            "tpm-slot-1",
            "fp-new-0002",
            "head-hash-abc",
            5_000,
            "tpm-module-replacement",
        );

        store.apply_continuity(KeyContinuityRecord {
            old_kid: "tpm-slot-0".to_owned(),
            new_kid: "tpm-slot-1".to_owned(),
            new_public_key_fingerprint: "fp-new-0002".to_owned(),
            new_tpm_attestation_digest: Some("ek-new-02".to_owned()),
            last_chain_head_hash: "head-hash-abc".to_owned(),
            rotated_at_ms: 5_000,
            reason: "tpm-module-replacement".to_owned(),
            continuity_digest: digest,
        })?;

        // Historical record signed before rotation remains valid under retired key.
        store.verify_signer_at("tpm-slot-0", 4_500)?;
        // Retired key must reject records after handover.
        assert!(matches!(
            store.verify_signer_at("tpm-slot-0", 5_001),
            Err(WormError::KeyNotValidAtTimestamp { .. })
        ));
        // Replacement key rejects pre-handover timestamps and accepts post-handover timestamps.
        assert!(matches!(
            store.verify_signer_at("tpm-slot-1", 4_999),
            Err(WormError::KeyNotValidAtTimestamp { .. })
        ));
        store.verify_signer_at("tpm-slot-1", 5_000)?;
        store.verify_signer_at("tpm-slot-1", 9_000)?;
        assert_eq!(store.continuity_log().len(), 1);
        Ok(())
    }

    #[test]
    fn tpm_rotation_rejects_forged_continuity_digest() -> WormResult<()> {
        let mut store = KeyTrustStore::new();
        store.register_key(TrustedKey {
            signer_kid: "tpm-slot-0".to_owned(),
            public_key_fingerprint: "fp-old-0001".to_owned(),
            tpm_attestation_digest: None,
            valid_from_ms: 1_000,
            valid_until_ms: None,
            status: KeyStatus::Active,
        })?;

        let err = store.apply_continuity(KeyContinuityRecord {
            old_kid: "tpm-slot-0".to_owned(),
            new_kid: "tpm-slot-1".to_owned(),
            new_public_key_fingerprint: "fp-attacker".to_owned(),
            new_tpm_attestation_digest: None,
            last_chain_head_hash: "head-hash-abc".to_owned(),
            rotated_at_ms: 5_000,
            reason: "tpm-module-replacement".to_owned(),
            continuity_digest: "deadbeef".to_owned(),
        });
        assert!(matches!(
            err,
            Err(WormError::InvalidContinuityRecord { .. })
        ));
        Ok(())
    }
}
