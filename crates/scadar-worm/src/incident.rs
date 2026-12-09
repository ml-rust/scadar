//! Signed incident bundle: manifest, sealing, and bundle types.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canon::CanonicalWriter;
use crate::chain::{GENESIS_PREV_HASH, HashChain, WormRecord};
use crate::error::{WormError, WormResult};
use crate::hex::encode_hex;
use crate::merkle::merkle_root;
use crate::signer::{SigAlg, WormSigner};
use crate::trust_store::KeyTrustStore;

/// Incident manifest schema version written and accepted by this crate.
pub const INCIDENT_SCHEMA_VERSION: u32 = 1;

/// Value of [`IncidentBundle::kind`]; tells verifiers the file is an incident bundle.
pub const INCIDENT_BUNDLE_KIND: &str = "scadar.incident";

/// Domain separation tag prefixed to the manifest signing bytes.
const INCIDENT_SIG_DOMAIN: &[u8] = b"scadar-worm:incident-sig:v1\0";

/// Named JSON document captured at export time, carried verbatim so its digest is exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentSnapshot {
    /// Snapshot name, for example `"assets"` or `"health"`.
    pub name: String,
    /// Snapshot content as JSON text; its SHA-256 is signed in the manifest.
    pub content: String,
}

impl IncidentSnapshot {
    /// Lowercase hex SHA-256 of [`IncidentSnapshot::content`] bytes.
    #[must_use]
    pub fn sha256(&self) -> String {
        sha256_hex(self.content.as_bytes())
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    encode_hex(&digest)
}

/// Snapshot name and content digest as signed in an [`IncidentManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDigest {
    /// Snapshot name.
    pub name: String,
    /// Lowercase hex SHA-256 of the snapshot content.
    pub sha256: String,
}

/// What an incident bundle covers, fixed before sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentScope {
    /// Unique incident bundle identifier.
    pub incident_id: String,
    /// Node whose audit chain the bundle slices.
    pub node_id: String,
    /// Window start in Unix milliseconds, inclusive.
    pub window_from_ms: i64,
    /// Window end in Unix milliseconds, inclusive.
    pub window_to_ms: i64,
    /// Sequence the first record carries (the next sequence when the slice is empty).
    pub first_sequence: u64,
    /// Hash of the record before the slice, or [`GENESIS_PREV_HASH`] at sequence 0.
    pub anchor_hash: String,
}

/// Signed manifest of an incident bundle: audit chain slice plus snapshot digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentManifest {
    /// Schema version (currently [`INCIDENT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique incident bundle identifier.
    pub incident_id: String,
    /// Node whose audit chain the bundle slices.
    pub node_id: String,
    /// Window start in Unix milliseconds, inclusive.
    pub window_from_ms: i64,
    /// Window end in Unix milliseconds, inclusive.
    pub window_to_ms: i64,
    /// Sequence the first record carries.
    pub first_sequence: u64,
    /// Hash the first record links to through its `prev_hash`.
    pub anchor_hash: String,
    /// Number of records in the slice.
    pub record_count: usize,
    /// Hash of the final record, or the anchor hash when the slice is empty.
    pub head_hash: String,
    /// Merkle root over record hashes; `None` for an empty slice.
    pub merkle_root: Option<String>,
    /// Snapshot names and digests, in bundle order.
    pub snapshots: Vec<SnapshotDigest>,
    /// Key identifier that sealed this manifest.
    pub signer_kid: String,
    /// Signature algorithm of [`IncidentManifest::signature`].
    pub sig_alg: SigAlg,
    /// Sealing timestamp in Unix milliseconds.
    pub sealed_at_ms: i64,
    /// Lowercase hex signature over [`IncidentManifest::signing_bytes`].
    pub signature: String,
}

impl IncidentManifest {
    /// Check the slice against `scope`, digest the snapshots, and sign the manifest.
    pub fn seal(
        scope: IncidentScope,
        records: &[WormRecord],
        snapshots: &[IncidentSnapshot],
        signer: &dyn WormSigner,
        sealed_at_ms: i64,
    ) -> WormResult<Self> {
        check_anchor(scope.first_sequence, &scope.anchor_hash)?;
        HashChain::verify_slice_from(records, scope.first_sequence, &scope.anchor_hash)?;
        let head_hash = records
            .last()
            .map_or_else(|| scope.anchor_hash.clone(), |r| r.record_hash.clone());
        let mut manifest = Self {
            schema_version: INCIDENT_SCHEMA_VERSION,
            incident_id: scope.incident_id,
            node_id: scope.node_id,
            window_from_ms: scope.window_from_ms,
            window_to_ms: scope.window_to_ms,
            first_sequence: scope.first_sequence,
            anchor_hash: scope.anchor_hash,
            record_count: records.len(),
            head_hash,
            merkle_root: slice_root(records)?,
            snapshots: snapshots
                .iter()
                .map(|s| SnapshotDigest {
                    name: s.name.clone(),
                    sha256: s.sha256(),
                })
                .collect(),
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
    /// `scadar-worm:incident-sig:v1\0`. Every field except `signature` is covered.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::new(INCIDENT_SIG_DOMAIN);
        w.u64(u64::from(self.schema_version))
            .str(&self.incident_id)
            .str(&self.node_id)
            .i64(self.window_from_ms)
            .i64(self.window_to_ms)
            .u64(self.first_sequence)
            .str(&self.anchor_hash)
            .u64(u64::try_from(self.record_count).unwrap_or(u64::MAX))
            .str(&self.head_hash)
            .opt_str(self.merkle_root.as_deref())
            .u64(u64::try_from(self.snapshots.len()).unwrap_or(u64::MAX));
        for snapshot in &self.snapshots {
            w.str(&snapshot.name).str(&snapshot.sha256);
        }
        w.str(&self.signer_kid)
            .str(self.sig_alg.as_str())
            .i64(self.sealed_at_ms)
            .finish()
    }
}

/// Merkle root over the slice's record hashes, `None` when empty.
pub(crate) fn slice_root(records: &[WormRecord]) -> WormResult<Option<String>> {
    if records.is_empty() {
        return Ok(None);
    }
    let leaves: Vec<&str> = records.iter().map(|r| r.record_hash.as_str()).collect();
    merkle_root(&leaves).map(Some)
}

/// A slice starting at sequence 0 must link to genesis, and only such a slice may.
pub(crate) fn check_anchor(first_sequence: u64, anchor_hash: &str) -> WormResult<()> {
    let genesis = anchor_hash == GENESIS_PREV_HASH;
    match (first_sequence == 0, genesis) {
        (true, false) => Err(WormError::AnchorMismatch {
            reason: "a slice starting at sequence 0 must link to the genesis hash".to_owned(),
        }),
        (false, true) => Err(WormError::AnchorMismatch {
            reason: format!("slice starting at sequence {first_sequence} links to genesis"),
        }),
        _ => Ok(()),
    }
}

/// Self-contained offline incident bundle consumed by `scadar-verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentBundle {
    /// Always [`INCIDENT_BUNDLE_KIND`].
    pub kind: String,
    /// Signed manifest.
    pub manifest: IncidentManifest,
    /// Root-anchored trust store holding the signing keys.
    pub trust_store: KeyTrustStore,
    /// Audit chain slice covering the window, in sequence order.
    pub records: Vec<WormRecord>,
    /// Snapshots captured at export, in manifest order.
    pub snapshots: Vec<IncidentSnapshot>,
}

/// Summary produced when an [`IncidentBundle`] passes every check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentReport {
    /// Verified incident identifier.
    pub incident_id: String,
    /// Node the slice belongs to.
    pub node_id: String,
    /// Window start in Unix milliseconds.
    pub window_from_ms: i64,
    /// Window end in Unix milliseconds.
    pub window_to_ms: i64,
    /// Verified record count.
    pub verified_records: usize,
    /// Sequence of the first record.
    pub first_sequence: u64,
    /// Verified anchor hash.
    pub anchor_hash: String,
    /// Verified head hash.
    pub head_hash: String,
    /// Verified Merkle root, `None` for an empty slice.
    pub merkle_root: Option<String>,
    /// Names of the verified snapshots.
    pub snapshots: Vec<String>,
}

#[cfg(test)]
#[path = "incident_tests.rs"]
mod tests;
