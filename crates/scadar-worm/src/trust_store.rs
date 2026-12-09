use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{WormError, WormResult};
use crate::hex::encode_hex;
use crate::signer::WormSigner;
use crate::trust::{
    KeyContinuityRecord, KeyRevocation, KeyStatus, TrustRoot, TrustedKey, fingerprint_public_key,
};

/// Root-anchored trust store tracking signing keys, rotations, and revocations.
///
/// Every state change is signed by the pinned [`TrustRoot`]. The serialized form holds
/// only the root and the signed admissions, continuity records, and revocations; key
/// status and validity windows are rebuilt by replaying and re-verifying them on
/// deserialization, so a tampered serialized store is rejected rather than trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "KeyTrustStoreWire", into = "KeyTrustStoreWire")]
pub struct KeyTrustStore {
    root: TrustRoot,
    admissions: Vec<TrustedKey>,
    continuity_log: Vec<KeyContinuityRecord>,
    revocations: Vec<KeyRevocation>,
    keys: BTreeMap<String, TrustedKey>,
}

/// Serialized form of [`KeyTrustStore`]; replayed in order admissions, continuity, revocations.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyTrustStoreWire {
    root: TrustRoot,
    admissions: Vec<TrustedKey>,
    continuity_log: Vec<KeyContinuityRecord>,
    revocations: Vec<KeyRevocation>,
}

impl From<KeyTrustStore> for KeyTrustStoreWire {
    fn from(store: KeyTrustStore) -> Self {
        Self {
            root: store.root,
            admissions: store.admissions,
            continuity_log: store.continuity_log,
            revocations: store.revocations,
        }
    }
}

impl TryFrom<KeyTrustStoreWire> for KeyTrustStore {
    type Error = WormError;

    fn try_from(wire: KeyTrustStoreWire) -> WormResult<Self> {
        let mut store = Self::new(wire.root);
        for key in wire.admissions {
            store.register_key(key)?;
        }
        for record in wire.continuity_log {
            store.apply_continuity(record)?;
        }
        for revocation in wire.revocations {
            store.apply_revocation(revocation)?;
        }
        Ok(store)
    }
}

impl KeyTrustStore {
    /// Create an empty trust store anchored to `root`.
    #[must_use]
    pub fn new(root: TrustRoot) -> Self {
        Self {
            root,
            admissions: Vec::new(),
            continuity_log: Vec::new(),
            revocations: Vec::new(),
            keys: BTreeMap::new(),
        }
    }

    /// Pinned root this store is anchored to.
    #[must_use]
    pub fn root(&self) -> &TrustRoot {
        &self.root
    }

    /// Register a root-admitted key.
    ///
    /// Requires an active key with no validity end, a fingerprint matching the public key,
    /// and a valid root signature over [`TrustedKey::admission_bytes`].
    pub fn register_key(&mut self, key: TrustedKey) -> WormResult<()> {
        if self.keys.contains_key(&key.signer_kid) {
            return Err(WormError::DuplicateKeyId {
                signer_kid: key.signer_kid,
            });
        }
        if key.status != KeyStatus::Active || key.valid_until_ms.is_some() {
            return Err(WormError::InvalidKeyAdmission {
                signer_kid: key.signer_kid,
                reason: "admitted key must be active with no validity end".to_owned(),
            });
        }
        let raw = key.raw_public_key()?;
        let expected = fingerprint_public_key(&raw);
        if key.public_key_fingerprint != expected {
            return Err(WormError::FingerprintMismatch {
                signer_kid: key.signer_kid,
                expected,
                found: key.public_key_fingerprint,
            });
        }
        self.root
            .verify(&key.admission_bytes()?, &key.root_signature)?;
        self.keys.insert(key.signer_kid.clone(), key.clone());
        self.admissions.push(key);
        Ok(())
    }

    /// Sign `key` with `root_signer` and register it.
    pub fn admit_key(
        &mut self,
        root_signer: &dyn WormSigner,
        mut key: TrustedKey,
    ) -> WormResult<()> {
        key.root_signature = encode_hex(&root_signer.sign(&key.admission_bytes()?)?);
        self.register_key(key)
    }

    /// Apply a root-signed continuity record, retiring `old_kid` and activating `new_kid`.
    pub fn apply_continuity(&mut self, record: KeyContinuityRecord) -> WormResult<()> {
        let invalid =
            |record: &KeyContinuityRecord, reason: &str| WormError::InvalidContinuityRecord {
                old_kid: record.old_kid.clone(),
                new_kid: record.new_kid.clone(),
                reason: reason.to_owned(),
            };
        if self.keys.contains_key(&record.new_kid) {
            return Err(WormError::DuplicateKeyId {
                signer_kid: record.new_kid,
            });
        }
        let Some(old_key) = self.keys.get(&record.old_kid) else {
            return Err(invalid(
                &record,
                "outgoing key is not registered in trust store",
            ));
        };
        if old_key.status != KeyStatus::Active {
            return Err(invalid(&record, "outgoing key is not active"));
        }
        if record.rotated_at_ms < old_key.valid_from_ms {
            return Err(invalid(
                &record,
                "rotation timestamp precedes outgoing key validity start",
            ));
        }
        if record.root_signature.is_empty() {
            return Err(invalid(&record, "missing root signature"));
        }
        let msg = record.signing_bytes(&old_key.public_key_fingerprint)?;
        self.root
            .verify(&msg, &record.root_signature)
            .map_err(|_| invalid(&record, "root signature does not verify"))?;
        if let Some(old_sig) = &record.old_key_signature {
            old_key
                .verify(&msg, old_sig)
                .map_err(|_| invalid(&record, "outgoing key signature does not verify"))?;
        }

        let replacement = record.replacement_key()?;
        if let Some(old_mut) = self.keys.get_mut(&record.old_kid) {
            old_mut.status = KeyStatus::Retired;
            old_mut.valid_until_ms = Some(record.rotated_at_ms);
        }
        self.keys
            .insert(replacement.signer_kid.clone(), replacement);
        self.continuity_log.push(record);
        Ok(())
    }

    /// Fill in signatures on `record` and apply it.
    ///
    /// `old_signer` signs as the outgoing key when it is still available (for example,
    /// a planned rotation); pass [`None`] when the old module is lost.
    pub fn rotate_key(
        &mut self,
        root_signer: &dyn WormSigner,
        old_signer: Option<&dyn WormSigner>,
        mut record: KeyContinuityRecord,
    ) -> WormResult<()> {
        let Some(old_key) = self.keys.get(&record.old_kid) else {
            return Err(WormError::InvalidContinuityRecord {
                old_kid: record.old_kid,
                new_kid: record.new_kid,
                reason: "outgoing key is not registered in trust store".to_owned(),
            });
        };
        let msg = record.signing_bytes(&old_key.public_key_fingerprint)?;
        record.root_signature = encode_hex(&root_signer.sign(&msg)?);
        record.old_key_signature = match old_signer {
            Some(signer) => Some(encode_hex(&signer.sign(&msg)?)),
            None => None,
        };
        self.apply_continuity(record)
    }

    /// Apply a root-signed revocation; the key is untrusted for every timestamp afterwards.
    pub fn apply_revocation(&mut self, revocation: KeyRevocation) -> WormResult<()> {
        let Some(key) = self.keys.get(&revocation.signer_kid) else {
            return Err(WormError::UnknownSignerKey {
                signer_kid: revocation.signer_kid,
            });
        };
        let msg = revocation.signing_bytes(&key.public_key_fingerprint);
        self.root.verify(&msg, &revocation.root_signature)?;
        if let Some(key_mut) = self.keys.get_mut(&revocation.signer_kid) {
            key_mut.status = KeyStatus::Revoked;
        }
        self.revocations.push(revocation);
        Ok(())
    }

    /// Sign and apply a revocation of `signer_kid`.
    pub fn revoke_key(
        &mut self,
        root_signer: &dyn WormSigner,
        signer_kid: &str,
        revoked_at_ms: i64,
        reason: &str,
    ) -> WormResult<()> {
        let Some(key) = self.keys.get(signer_kid) else {
            return Err(WormError::UnknownSignerKey {
                signer_kid: signer_kid.to_owned(),
            });
        };
        let mut revocation = KeyRevocation {
            signer_kid: signer_kid.to_owned(),
            revoked_at_ms,
            reason: reason.to_owned(),
            root_signature: String::new(),
        };
        let msg = revocation.signing_bytes(&key.public_key_fingerprint);
        revocation.root_signature = encode_hex(&root_signer.sign(&msg)?);
        self.apply_revocation(revocation)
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

    /// Return the chronological revocation log.
    #[must_use]
    pub fn revocations(&self) -> &[KeyRevocation] {
        &self.revocations
    }

    /// Check that `signer_kid` exists, is not revoked, and was valid at `timestamp_ms`.
    pub fn verify_signer_at(&self, signer_kid: &str, timestamp_ms: i64) -> WormResult<&TrustedKey> {
        let Some(key) = self.keys.get(signer_kid) else {
            return Err(WormError::UnknownSignerKey {
                signer_kid: signer_kid.to_owned(),
            });
        };
        let not_valid = || WormError::KeyNotValidAtTimestamp {
            signer_kid: signer_kid.to_owned(),
            timestamp_ms,
        };
        if key.status == KeyStatus::Revoked || timestamp_ms < key.valid_from_ms {
            return Err(not_valid());
        }
        if let Some(until) = key.valid_until_ms
            && timestamp_ms > until
        {
            return Err(not_valid());
        }
        Ok(key)
    }

    /// Check the key's validity at `timestamp_ms`, then verify `signature_hex` over `msg`.
    pub fn verify_signature_at(
        &self,
        signer_kid: &str,
        timestamp_ms: i64,
        msg: &[u8],
        signature_hex: &str,
    ) -> WormResult<&TrustedKey> {
        let key = self.verify_signer_at(signer_kid, timestamp_ms)?;
        key.verify(msg, signature_hex)?;
        Ok(key)
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
