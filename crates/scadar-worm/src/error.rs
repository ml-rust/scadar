use thiserror::Error;

/// Result alias for `scadar-worm` operations.
pub type WormResult<T> = Result<T, WormError>;

/// Typed errors returned by WORM chain, trust store, and manifest verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WormError {
    /// Chain sequence numbers are not contiguous starting at zero.
    #[error("sequence gap at index {index}: expected {expected}, found {found}")]
    SequenceGap {
        /// Zero-based position in the record list.
        index: usize,
        /// Expected monotonic sequence number.
        expected: u64,
        /// Observed sequence number.
        found: u64,
    },

    /// Previous-hash link does not match the prior record's hash.
    #[error("broken previous-hash link at sequence {sequence}: expected {expected}, found {found}")]
    BrokenLink {
        /// Sequence number where the link failed.
        sequence: u64,
        /// Expected SHA-256 hex digest of the previous record.
        expected: String,
        /// Recorded `prev_hash` field.
        found: String,
    },

    /// Record digest does not match recomputed SHA-256 over canonical fields.
    #[error("hash mismatch at sequence {sequence}: expected {expected}, found {found}")]
    HashMismatch {
        /// Sequence number of the tampered record.
        sequence: u64,
        /// Recomputed SHA-256 hex digest.
        expected: String,
        /// Stored `record_hash` field.
        found: String,
    },

    /// Manifest Merkle root does not match the recomputed root over record hashes.
    #[error("merkle root mismatch: expected {expected}, found {found}")]
    MerkleRootMismatch {
        /// Recomputed Merkle root hex digest.
        expected: String,
        /// Manifest-declared Merkle root hex digest.
        found: String,
    },

    /// Manifest record count or sequence range disagrees with the supplied records.
    #[error("manifest record count mismatch: manifest declares {expected}, archive has {found}")]
    RecordCountMismatch {
        /// Count declared in the manifest.
        expected: usize,
        /// Actual number of records supplied.
        found: usize,
    },

    /// Manifest head hash disagrees with the final record in the chain.
    #[error("manifest head hash mismatch: expected {expected}, found {found}")]
    HeadHashMismatch {
        /// Final record hash in the verified chain.
        expected: String,
        /// Manifest-declared head hash.
        found: String,
    },

    /// Signer key identifier is unknown to the trust store.
    #[error("unknown signer key id: {signer_kid}")]
    UnknownSignerKey {
        /// Unrecognized key identifier.
        signer_kid: String,
    },

    /// Signer key was not valid at the record or manifest timestamp.
    #[error("signer key {signer_kid} is not valid at timestamp {timestamp_ms}")]
    KeyNotValidAtTimestamp {
        /// Key identifier checked.
        signer_kid: String,
        /// Event or archive timestamp in Unix milliseconds.
        timestamp_ms: i64,
    },

    /// TPM key-rotation continuity record failed validation.
    #[error("invalid key continuity record for {old_kid} -> {new_kid}: {reason}")]
    InvalidContinuityRecord {
        /// Previous key identifier being retired.
        old_kid: String,
        /// Replacement key identifier being introduced.
        new_kid: String,
        /// Concrete reason validation failed.
        reason: String,
    },

    /// Duplicate key identifier registered in the trust store.
    #[error("duplicate key id in trust store: {signer_kid}")]
    DuplicateKeyId {
        /// Duplicate key identifier.
        signer_kid: String,
    },

    /// Input archive or Merkle leaf list is empty.
    #[error("cannot compute root or verify an empty record set")]
    EmptyRecordSet,

    /// Merkle proof verification failed.
    #[error("merkle inclusion proof failed for leaf index {leaf_index}")]
    InvalidMerkleProof {
        /// Leaf index whose proof failed.
        leaf_index: usize,
    },

    /// Canonical serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
}
