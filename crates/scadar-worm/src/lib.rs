//! Zero-SQLite pure-Rust cryptographic WORM audit chain with Ed25519-signed records and
//! manifests, Merkle root builder, root-anchored key trust store, and offline archive
//! manifest verifier.

mod canon;
mod chain;
mod error;
mod head;
mod hex;
mod incident;
mod incident_verify;
mod manifest;
mod merkle;
mod signer;
#[cfg(test)]
mod test_support;
mod trust;
mod trust_store;

pub use chain::{
    GENESIS_PREV_HASH, HashChain, WormRecord, compute_record_hash, record_signature_message,
};
pub use error::{WormError, WormResult};
pub use head::{ChainHead, seal_record};
pub use hex::{decode_hex, encode_hex};
pub use incident::{
    INCIDENT_BUNDLE_KIND, INCIDENT_SCHEMA_VERSION, IncidentBundle, IncidentManifest,
    IncidentReport, IncidentScope, IncidentSnapshot, SnapshotDigest, sha256_hex,
};
pub use incident_verify::verify_incident_bundle;
pub use manifest::{
    ArchiveBundle, ArchiveManifest, MANIFEST_SCHEMA_VERSION, VerificationReport, verify_bundle,
};
pub use merkle::{
    MerkleProof, MerkleStep, Side, build_merkle_proof, merkle_root, verify_merkle_proof,
};
pub use signer::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519SoftwareSigner, SigAlg, WormSigner,
    validate_public_key, verify_signature,
};
pub use trust::{
    KeyContinuityRecord, KeyRevocation, KeyStatus, TrustRoot, TrustedKey, fingerprint_public_key,
};
pub use trust_store::KeyTrustStore;
