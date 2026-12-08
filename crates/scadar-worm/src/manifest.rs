use serde::{Deserialize, Serialize};

use crate::chain::{HashChain, WormRecord};
use crate::error::{WormError, WormResult};
use crate::merkle::merkle_root;
use crate::trust::KeyTrustStore;

/// Cryptographic manifest sealing a WORM archive segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    /// Archive format schema version (currently `1`).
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
    /// Key identifier that sealed this manifest.
    pub signer_kid: String,
    /// Manifest sealing timestamp in Unix milliseconds.
    pub sealed_at_ms: i64,
}

impl ArchiveManifest {
    /// Seal a non-empty verified slice of WORM records into an [`ArchiveManifest`].
    pub fn seal(
        archive_id: impl Into<String>,
        records: &[WormRecord],
        signer_kid: impl Into<String>,
        sealed_at_ms: i64,
    ) -> WormResult<Self> {
        if records.is_empty() {
            return Err(WormError::EmptyRecordSet);
        }
        HashChain::verify_slice(records)?;
        let leaf_hashes: Vec<&str> = records.iter().map(|r| r.record_hash.as_str()).collect();
        let root = merkle_root(&leaf_hashes)?;
        let first_sequence = records[0].sequence;
        let last = &records[records.len() - 1];

        Ok(Self {
            schema_version: 1,
            archive_id: archive_id.into(),
            record_count: records.len(),
            first_sequence,
            last_sequence: last.sequence,
            head_hash: last.record_hash.clone(),
            merkle_root: root,
            signer_kid: signer_kid.into(),
            sealed_at_ms,
        })
    }
}

/// Self-contained offline archive bundle consumed by `scadar-verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveBundle {
    /// Sealed manifest metadata.
    pub manifest: ArchiveManifest,
    /// Trust store containing active, retired, and continuity-linked signing keys.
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
}

/// Verify an offline [`ArchiveBundle`]: hash chain, Merkle root, manifest bounds, and signer trust.
pub fn verify_bundle(bundle: &ArchiveBundle) -> WormResult<VerificationReport> {
    if bundle.records.is_empty() {
        return Err(WormError::EmptyRecordSet);
    }
    if bundle.manifest.record_count != bundle.records.len() {
        return Err(WormError::RecordCountMismatch {
            expected: bundle.manifest.record_count,
            found: bundle.records.len(),
        });
    }

    HashChain::verify_slice(&bundle.records)?;

    for record in &bundle.records {
        bundle
            .trust_store
            .verify_signer_at(&record.signer_kid, record.timestamp_ms)?;
    }

    bundle
        .trust_store
        .verify_signer_at(&bundle.manifest.signer_kid, bundle.manifest.sealed_at_ms)?;

    let last = &bundle.records[bundle.records.len() - 1];
    if last.record_hash != bundle.manifest.head_hash {
        return Err(WormError::HeadHashMismatch {
            expected: last.record_hash.clone(),
            found: bundle.manifest.head_hash.clone(),
        });
    }

    let leaf_hashes: Vec<&str> = bundle
        .records
        .iter()
        .map(|r| r.record_hash.as_str())
        .collect();
    let recomputed_root = merkle_root(&leaf_hashes)?;
    if recomputed_root != bundle.manifest.merkle_root {
        return Err(WormError::MerkleRootMismatch {
            expected: recomputed_root,
            found: bundle.manifest.merkle_root.clone(),
        });
    }

    Ok(VerificationReport {
        archive_id: bundle.manifest.archive_id.clone(),
        verified_records: bundle.records.len(),
        merkle_root: recomputed_root,
        head_hash: last.record_hash.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{KeyContinuityRecord, KeyStatus, TrustedKey};

    #[test]
    fn verify_bundle_succeeds_across_tpm_rotation_and_detects_manifest_tamper() -> WormResult<()> {
        let mut trust_store = KeyTrustStore::new();
        trust_store.register_key(TrustedKey {
            signer_kid: "tpm-a".to_owned(),
            public_key_fingerprint: "fp-a".to_owned(),
            tpm_attestation_digest: Some("att-a".to_owned()),
            valid_from_ms: 1_000,
            valid_until_ms: None,
            status: KeyStatus::Active,
        })?;

        let mut chain = HashChain::new();
        chain.append(1_500, "tpm-a", "boot", "{}");
        let head_before_rotation = chain.head_hash().unwrap_or_default().to_owned();

        let digest = KeyContinuityRecord::compute_digest(
            "tpm-a",
            "fp-a",
            "tpm-b",
            "fp-b",
            &head_before_rotation,
            2_000,
            "tpm-replacement",
        );
        trust_store.apply_continuity(KeyContinuityRecord {
            old_kid: "tpm-a".to_owned(),
            new_kid: "tpm-b".to_owned(),
            new_public_key_fingerprint: "fp-b".to_owned(),
            new_tpm_attestation_digest: Some("att-b".to_owned()),
            last_chain_head_hash: head_before_rotation,
            rotated_at_ms: 2_000,
            reason: "tpm-replacement".to_owned(),
            continuity_digest: digest,
        })?;

        chain.append(2_500, "tpm-b", "valve.open", r#"{"tag":7}"#);

        let manifest = ArchiveManifest::seal("seg-0001", chain.records(), "tpm-b", 3_000)?;
        let bundle = ArchiveBundle {
            manifest,
            trust_store,
            records: chain.records().to_vec(),
        };

        let report = verify_bundle(&bundle)?;
        assert_eq!(report.verified_records, 2);

        let mut tampered_manifest = bundle.clone();
        tampered_manifest.manifest.merkle_root = "0".repeat(64);
        assert!(matches!(
            verify_bundle(&tampered_manifest),
            Err(WormError::MerkleRootMismatch { .. })
        ));
        Ok(())
    }
}
