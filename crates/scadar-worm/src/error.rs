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

    /// Cryptographic signature verification failed or the signature was malformed.
    #[error("invalid signature by key {signer_kid:?} at sequence {sequence:?}")]
    InvalidSignature {
        /// Key identifier the signature was checked against (empty when not yet known).
        signer_kid: String,
        /// Record sequence number, or [`None`] for manifests and trust-store entries.
        sequence: Option<u64>,
    },

    /// Hex input is not strict lowercase hex of the expected length.
    #[error(
        "malformed hex: expected {expected_bytes} bytes as lowercase hex, got {input_len} characters"
    )]
    MalformedHex {
        /// Expected decoded length in bytes.
        expected_bytes: usize,
        /// Length of the supplied hex string in characters.
        input_len: usize,
    },

    /// Public key bytes are not a valid key for the declared algorithm.
    #[error("invalid public key")]
    InvalidPublicKey,

    /// Declared key fingerprint disagrees with the fingerprint derived from the public key.
    #[error("fingerprint mismatch for key {signer_kid}: expected {expected}, found {found}")]
    FingerprintMismatch {
        /// Key identifier being registered.
        signer_kid: String,
        /// Fingerprint derived from the public key.
        expected: String,
        /// Fingerprint declared in the key entry.
        found: String,
    },

    /// HA epoch decreased between consecutive records or chain updates.
    #[error("epoch regression at sequence {sequence}: previous epoch {previous}, found {found}")]
    EpochRegression {
        /// Sequence number at which the regression was detected.
        sequence: u64,
        /// Epoch of the preceding record or the chain's current epoch.
        previous: u64,
        /// Lower epoch that was supplied.
        found: u64,
    },

    /// Manifest head epoch disagrees with the epoch of the final record.
    #[error("manifest epoch mismatch: final record epoch {expected}, manifest declares {found}")]
    ManifestEpochMismatch {
        /// Epoch of the final record.
        expected: u64,
        /// Epoch declared in the manifest.
        found: u64,
    },

    /// Bundle trust store is anchored to a root other than the pinned trust root.
    #[error("trust store root does not match the pinned trust root")]
    UntrustedRoot,

    /// Manifest schema version is not supported by this verifier.
    #[error("unsupported manifest schema version {found}")]
    UnsupportedSchema {
        /// Schema version declared in the manifest.
        found: u32,
    },

    /// Key admission to the trust store is invalid.
    #[error("invalid key admission for {signer_kid}: {reason}")]
    InvalidKeyAdmission {
        /// Key identifier being admitted.
        signer_kid: String,
        /// Concrete reason admission failed.
        reason: String,
    },

    /// Signing backend failed to produce a signature.
    #[error("signer error: {0}")]
    Signer(String),

    /// The chain reached the largest sequence number; no further record can be sealed.
    #[error("audit chain sequence exhausted")]
    SequenceExhausted,

    /// Incident bundle anchor disagrees with its first sequence (genesis must start at 0).
    #[error("incident anchor mismatch: {reason}")]
    AnchorMismatch {
        /// Concrete reason the anchor was refused.
        reason: String,
    },

    /// Incident bundle snapshot list differs from the names the manifest signs.
    #[error("incident snapshot set mismatch: manifest lists {expected:?}, bundle has {found:?}")]
    SnapshotSetMismatch {
        /// Snapshot names listed in the manifest.
        expected: Vec<String>,
        /// Snapshot names present in the bundle.
        found: Vec<String>,
    },

    /// Incident bundle snapshot content does not match its signed SHA-256 digest.
    #[error("incident snapshot '{name}' digest mismatch: manifest {expected}, content {found}")]
    SnapshotDigestMismatch {
        /// Snapshot name.
        name: String,
        /// Digest signed in the manifest.
        expected: String,
        /// Digest of the content in the bundle.
        found: String,
    },

    /// Bundle `kind` is not the one this verifier expects.
    #[error("unsupported bundle kind '{found}'")]
    UnsupportedBundleKind {
        /// Kind declared by the bundle.
        found: String,
    },
}

impl WormError {
    /// Attach key and record context to a bare [`WormError::InvalidSignature`].
    ///
    /// Other variants are returned unchanged.
    #[must_use]
    pub fn with_signature_context(self, signer_kid: &str, sequence: Option<u64>) -> Self {
        match self {
            Self::InvalidSignature { .. } => Self::InvalidSignature {
                signer_kid: signer_kid.to_owned(),
                sequence,
            },
            other => other,
        }
    }
}
