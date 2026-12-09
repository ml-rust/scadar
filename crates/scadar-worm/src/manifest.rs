use serde::{Deserialize, Serialize};

use crate::canon::CanonicalWriter;
use crate::chain::{HashChain, WormRecord, record_signature_message};
use crate::error::{WormError, WormResult};
use crate::hex::encode_hex;
use crate::merkle::merkle_root;
use crate::signer::{SigAlg, WormSigner};
use crate::trust::TrustRoot;
use crate::trust_store::KeyTrustStore;

/// Manifest schema version written and accepted by this crate.
pub const MANIFEST_SCHEMA_VERSION: u32 = 2;

const MANIFEST_SIG_DOMAIN: &[u8] = b"scadar-worm:manifest-sig:v2\0";

/// Cryptographic manifest sealing a WORM archive segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    /// Archive format schema version (currently [`MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique identifier for this sealed archive segment.
    pub archive_id: String,
    /// Number of records sealed in this archive.
    pub record_count: usize,
    /// First record sequence number in this archive.
    pub first_sequence: u64,
    /// Last record sequence number in this archive.
    pub last_sequence: u64,
    /// SHA-256 hash of the final record in the chain.
    pub head_hash: String,
    /// Domain-separated SHA-256 Merkle root over all record hashes.
    pub merkle_root: String,
    /// HA epoch of the final record in the chain.
    pub epoch: u64,
    /// Key identifier that sealed this manifest.
    pub signer_kid: String,
    /// Signature algorithm of [`ArchiveManifest::signature`].
    pub sig_alg: SigAlg,
    /// Manifest sealing timestamp in Unix milliseconds.
    pub sealed_at_ms: i64,
    /// Lowercase hex signature over [`ArchiveManifest::signing_bytes`].
    pub signature: String,
}

impl ArchiveManifest {
    /// Seal a non-empty verified slice of WORM records into a signed [`ArchiveManifest`].
    pub fn seal(
        archive_id: impl Into<String>,
        records: &[WormRecord],
        signer: &dyn WormSigner,
        sealed_at_ms: i64,
    ) -> WormResult<Self> {
        let (Some(first), Some(last)) = (records.first(), records.last()) else {
            return Err(WormError::EmptyRecordSet);
        };
        HashChain::verify_slice(records)?;
        let leaf_hashes: Vec<&str> = records.iter().map(|r| r.record_hash.as_str()).collect();
        let root = merkle_root(&leaf_hashes)?;

        let mut manifest = Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            archive_id: archive_id.into(),
            record_count: records.len(),
            first_sequence: first.sequence,
            last_sequence: last.sequence,
            head_hash: last.record_hash.clone(),
            merkle_root: root,
            epoch: last.epoch,
            signer_kid: signer.kid().to_owned(),
            sig_alg: signer.alg(),
            sealed_at_ms,
            signature: String::new(),
        };
        manifest.signature = encode_hex(&signer.sign(&manifest.signing_bytes())?);
        Ok(manifest)
    }

    /// Canonical bytes covered by the manifest signature.
    ///
    /// Fixed field order, length-prefixed strings, big-endian integers, domain tag
    /// `scadar-worm:manifest-sig:v2\0`. Every field except `signature` is covered.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        CanonicalWriter::new(MANIFEST_SIG_DOMAIN)
            .u64(u64::from(self.schema_version))
            .str(&self.archive_id)
            .u64(self.record_count as u64)
            .u64(self.first_sequence)
            .u64(self.last_sequence)
            .str(&self.head_hash)
            .str(&self.merkle_root)
            .u64(self.epoch)
            .str(&self.signer_kid)
            .str(self.sig_alg.as_str())
            .i64(self.sealed_at_ms)
            .finish()
    }
}

/// Self-contained offline archive bundle consumed by `scadar-verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveBundle {
    /// Sealed manifest metadata.
    pub manifest: ArchiveManifest,
    /// Root-anchored trust store with admitted, retired, and revoked signing keys.
    pub trust_store: KeyTrustStore,
    /// Ordered WORM audit records covered by the manifest.
    pub records: Vec<WormRecord>,
}

/// Summary produced when an [`ArchiveBundle`] passes all integrity and trust checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    /// Verified archive identifier.
    pub archive_id: String,
    /// Total verified record count.
    pub verified_records: usize,
    /// Verified Merkle root hex digest.
    pub merkle_root: String,
    /// Verified head record hash.
    pub head_hash: String,
    /// Verified head epoch.
    pub epoch: u64,
}

/// Verify an offline [`ArchiveBundle`] against a pinned [`TrustRoot`].
///
/// The bundle's trust store is accepted only when anchored to `trust_root`. Then checks
/// schema version, record count, hash chain and epoch continuity, every record signature
/// at its timestamp, head hash, Merkle root, the manifest signature at `sealed_at_ms`,
/// and that the manifest epoch equals the final record's epoch.
pub fn verify_bundle(
    bundle: &ArchiveBundle,
    trust_root: &TrustRoot,
) -> WormResult<VerificationReport> {
    let manifest = &bundle.manifest;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(WormError::UnsupportedSchema {
            found: manifest.schema_version,
        });
    }
    if bundle.trust_store.root() != trust_root {
        return Err(WormError::UntrustedRoot);
    }
    let Some(last) = bundle.records.last() else {
        return Err(WormError::EmptyRecordSet);
    };
    if manifest.record_count != bundle.records.len() {
        return Err(WormError::RecordCountMismatch {
            expected: manifest.record_count,
            found: bundle.records.len(),
        });
    }

    HashChain::verify_slice(&bundle.records)?;

    let store = &bundle.trust_store;
    verify_record_signatures(store, &bundle.records)?;

    if last.record_hash != manifest.head_hash {
        return Err(WormError::HeadHashMismatch {
            expected: last.record_hash.clone(),
            found: manifest.head_hash.clone(),
        });
    }

    let leaf_hashes: Vec<&str> = bundle
        .records
        .iter()
        .map(|r| r.record_hash.as_str())
        .collect();
    let recomputed_root = merkle_root(&leaf_hashes)?;
    if recomputed_root != manifest.merkle_root {
        return Err(WormError::MerkleRootMismatch {
            expected: recomputed_root,
            found: manifest.merkle_root.clone(),
        });
    }

    let key = store.verify_signature_at(
        &manifest.signer_kid,
        manifest.sealed_at_ms,
        &manifest.signing_bytes(),
        &manifest.signature,
    )?;
    if key.sig_alg != manifest.sig_alg {
        return Err(WormError::InvalidSignature {
            signer_kid: manifest.signer_kid.clone(),
            sequence: None,
        });
    }

    if manifest.epoch != last.epoch {
        return Err(WormError::ManifestEpochMismatch {
            expected: last.epoch,
            found: manifest.epoch,
        });
    }

    Ok(VerificationReport {
        archive_id: manifest.archive_id.clone(),
        verified_records: bundle.records.len(),
        merkle_root: recomputed_root,
        head_hash: last.record_hash.clone(),
        epoch: last.epoch,
    })
}

/// Verify every record signature against `store` at the record's timestamp.
pub(crate) fn verify_record_signatures(
    store: &KeyTrustStore,
    records: &[WormRecord],
) -> WormResult<()> {
    for record in records {
        let msg = record_signature_message(&record.record_hash)?;
        let key = store
            .verify_signature_at(
                &record.signer_kid,
                record.timestamp_ms,
                &msg,
                &record.signature,
            )
            .map_err(|e| e.with_signature_context(&record.signer_kid, Some(record.sequence)))?;
        if key.sig_alg != record.sig_alg {
            return Err(WormError::InvalidSignature {
                signer_kid: record.signer_kid.clone(),
                sequence: Some(record.sequence),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
