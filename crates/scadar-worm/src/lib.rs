//! Zero-SQLite pure-Rust cryptographic WORM audit chain, Merkle root builder,
//! TPM key trust store, and offline archive manifest verifier.

mod chain;
mod error;
mod manifest;
mod merkle;
mod trust;

pub use chain::{GENESIS_PREV_HASH, HashChain, WormRecord, compute_record_hash, encode_hex};
pub use error::{WormError, WormResult};
pub use manifest::{ArchiveBundle, ArchiveManifest, VerificationReport, verify_bundle};
pub use merkle::{
    MerkleProof, MerkleStep, Side, build_merkle_proof, merkle_root, verify_merkle_proof,
};
pub use trust::{KeyContinuityRecord, KeyStatus, KeyTrustStore, TrustedKey};
