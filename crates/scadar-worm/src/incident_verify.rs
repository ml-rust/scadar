//! Offline verification of an incident bundle against a pinned trust root.

use crate::chain::HashChain;
use crate::error::{WormError, WormResult};
use crate::incident::{
    INCIDENT_BUNDLE_KIND, INCIDENT_SCHEMA_VERSION, IncidentBundle, IncidentReport, check_anchor,
    slice_root,
};
use crate::manifest::verify_record_signatures;
use crate::trust::TrustRoot;

/// Verify an offline [`IncidentBundle`] against a pinned [`TrustRoot`].
///
/// Checks the bundle kind and schema, that the trust store is anchored to `trust_root`,
/// record count, that the slice starts at `first_sequence` and links to `anchor_hash`,
/// hash links, digests and epochs, every record signature, head hash, Merkle root, every
/// snapshot digest, and the manifest signature at `sealed_at_ms`.
pub fn verify_incident_bundle(
    bundle: &IncidentBundle,
    trust_root: &TrustRoot,
) -> WormResult<IncidentReport> {
    if bundle.kind != INCIDENT_BUNDLE_KIND {
        return Err(WormError::UnsupportedBundleKind {
            found: bundle.kind.clone(),
        });
    }
    let manifest = &bundle.manifest;
    if manifest.schema_version != INCIDENT_SCHEMA_VERSION {
        return Err(WormError::UnsupportedSchema {
            found: manifest.schema_version,
        });
    }
    if bundle.trust_store.root() != trust_root {
        return Err(WormError::UntrustedRoot);
    }
    if manifest.record_count != bundle.records.len() {
        return Err(WormError::RecordCountMismatch {
            expected: manifest.record_count,
            found: bundle.records.len(),
        });
    }
    check_anchor(manifest.first_sequence, &manifest.anchor_hash)?;
    HashChain::verify_slice_from(
        &bundle.records,
        manifest.first_sequence,
        &manifest.anchor_hash,
    )?;
    verify_record_signatures(&bundle.trust_store, &bundle.records)?;

    let head = bundle
        .records
        .last()
        .map_or(manifest.anchor_hash.as_str(), |r| r.record_hash.as_str());
    if head != manifest.head_hash {
        return Err(WormError::HeadHashMismatch {
            expected: head.to_owned(),
            found: manifest.head_hash.clone(),
        });
    }
    let root = slice_root(&bundle.records)?;
    if root != manifest.merkle_root {
        return Err(WormError::MerkleRootMismatch {
            expected: root.unwrap_or_default(),
            found: manifest.merkle_root.clone().unwrap_or_default(),
        });
    }

    let expected: Vec<String> = manifest.snapshots.iter().map(|s| s.name.clone()).collect();
    let found: Vec<String> = bundle.snapshots.iter().map(|s| s.name.clone()).collect();
    if expected != found {
        return Err(WormError::SnapshotSetMismatch { expected, found });
    }
    for (signed, snapshot) in manifest.snapshots.iter().zip(&bundle.snapshots) {
        let digest = snapshot.sha256();
        if digest != signed.sha256 {
            return Err(WormError::SnapshotDigestMismatch {
                name: signed.name.clone(),
                expected: signed.sha256.clone(),
                found: digest,
            });
        }
    }

    let key = bundle.trust_store.verify_signature_at(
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

    Ok(IncidentReport {
        incident_id: manifest.incident_id.clone(),
        node_id: manifest.node_id.clone(),
        window_from_ms: manifest.window_from_ms,
        window_to_ms: manifest.window_to_ms,
        verified_records: bundle.records.len(),
        first_sequence: manifest.first_sequence,
        anchor_hash: manifest.anchor_hash.clone(),
        head_hash: manifest.head_hash.clone(),
        merkle_root: manifest.merkle_root.clone(),
        snapshots: found,
    })
}
