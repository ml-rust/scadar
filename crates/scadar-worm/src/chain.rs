use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{WormError, WormResult};
use crate::head::seal_record;
use crate::hex::{decode_hex32, encode_hex};
use crate::signer::{SigAlg, WormSigner};

/// Fixed 64-character lowercase hex zero digest used as `prev_hash` for sequence `0`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain tag prefixed to the canonical record hash preimage.
const RECORD_HASH_DOMAIN: &[u8] = b"scadar-worm:v2\0";

/// Domain tag prefixed to the 32-byte record hash before signing.
const RECORD_SIG_DOMAIN: &[u8] = b"scadar-worm:rec-sig:v2\0";

/// Immutable append-only audit record in a WORM hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormRecord {
    /// Monotonic zero-based sequence number.
    pub sequence: u64,
    /// HA fencing epoch of the node that wrote this record; never decreases along the chain.
    pub epoch: u64,
    /// UTC event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Identifier of the signing key (`signer_kid`) active at record creation.
    pub signer_kid: String,
    /// Logical event category (for example, `"alarm.ack"` or `"setpoint.write"`).
    pub event_type: String,
    /// Canonical JSON payload string for the audit event.
    pub payload: String,
    /// SHA-256 hex digest of the preceding record, or [`GENESIS_PREV_HASH`] for sequence 0.
    pub prev_hash: String,
    /// SHA-256 hex digest over all canonical fields of this record (excluding the signature).
    pub record_hash: String,
    /// Signature algorithm of [`WormRecord::signature`].
    pub sig_alg: SigAlg,
    /// Lowercase hex signature over [`record_signature_message`] of `record_hash`.
    pub signature: String,
}

/// Compute the canonical SHA-256 hex digest for a WORM record's unsigned fields.
///
/// Preimage: domain tag `scadar-worm:v2\0`, raw 32-byte previous hash, `epoch` and
/// `sequence` as big-endian `u64`, `timestamp_ms` as big-endian `i64`, then `signer_kid`,
/// `event_type`, and `payload` each prefixed with a big-endian `u64` byte length.
pub fn compute_record_hash(
    epoch: u64,
    sequence: u64,
    timestamp_ms: i64,
    signer_kid: &str,
    event_type: &str,
    payload: &str,
    prev_hash: &str,
) -> WormResult<String> {
    let prev = decode_hex32(prev_hash)?;
    let mut hasher = Sha256::new();
    hasher.update(RECORD_HASH_DOMAIN);
    hasher.update(prev);
    hasher.update(epoch.to_be_bytes());
    hasher.update(sequence.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    for field in [signer_kid, event_type, payload] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(encode_hex(&digest))
}

/// Build the exact message a record signature covers: domain tag plus raw 32-byte hash.
pub fn record_signature_message(record_hash: &str) -> WormResult<Vec<u8>> {
    let hash = decode_hex32(record_hash)?;
    let mut msg = Vec::with_capacity(RECORD_SIG_DOMAIN.len().saturating_add(32));
    msg.extend_from_slice(RECORD_SIG_DOMAIN);
    msg.extend_from_slice(&hash);
    Ok(msg)
}

impl WormRecord {
    /// Recompute this record's canonical hash from its fields.
    pub fn recompute_hash(&self) -> WormResult<String> {
        compute_record_hash(
            self.epoch,
            self.sequence,
            self.timestamp_ms,
            &self.signer_kid,
            &self.event_type,
            &self.payload,
            &self.prev_hash,
        )
    }
}

/// In-memory append-only cryptographic hash chain builder and verifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashChain {
    records: Vec<WormRecord>,
    epoch: u64,
}

impl HashChain {
    /// Create an empty hash chain at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty hash chain writing records under `epoch`.
    #[must_use]
    pub fn with_epoch(epoch: u64) -> Self {
        Self {
            records: Vec::new(),
            epoch,
        }
    }

    /// Construct a chain from existing records after verifying hash and epoch continuity.
    ///
    /// The chain's current epoch is set to the final record's epoch (or `0` when empty).
    pub fn from_records(records: Vec<WormRecord>) -> WormResult<Self> {
        Self::verify_slice(&records)?;
        let epoch = records.last().map_or(0, |r| r.epoch);
        Ok(Self { records, epoch })
    }

    /// Current epoch stamped onto newly appended records.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Advance the epoch used for new records; rejects any decrease.
    pub fn set_epoch(&mut self, epoch: u64) -> WormResult<()> {
        if epoch < self.epoch {
            return Err(WormError::EpochRegression {
                sequence: self.records.len() as u64,
                previous: self.epoch,
                found: epoch,
            });
        }
        self.epoch = epoch;
        Ok(())
    }

    /// Append a new record signed by `signer` and return a reference to the sealed entry.
    pub fn append(
        &mut self,
        signer: &dyn WormSigner,
        timestamp_ms: i64,
        event_type: impl Into<String>,
        payload: impl Into<String>,
    ) -> WormResult<&WormRecord> {
        let sequence = self.records.len() as u64;
        let prev_hash = self
            .records
            .last()
            .map_or(GENESIS_PREV_HASH, |r| r.record_hash.as_str());
        let record = seal_record(
            signer,
            self.epoch,
            sequence,
            prev_hash,
            timestamp_ms,
            event_type.into(),
            payload.into(),
        )?;
        self.records.push(record);
        self.records.last().ok_or(WormError::EmptyRecordSet)
    }

    /// Return all sealed records in sequence order.
    #[must_use]
    pub fn records(&self) -> &[WormRecord] {
        &self.records
    }

    /// Return the latest record hash, or [`None`] if the chain is empty.
    #[must_use]
    pub fn head_hash(&self) -> Option<&str> {
        self.records.last().map(|r| r.record_hash.as_str())
    }

    /// Return the number of records in the chain.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Return `true` when the chain contains no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Verify sequence continuity, previous-hash links, per-record SHA-256 digests, and
    /// non-decreasing epochs of a chain starting at genesis.
    ///
    /// Signatures are not checked here; they require a trust store (see
    /// [`crate::verify_bundle`]).
    pub fn verify_slice(records: &[WormRecord]) -> WormResult<()> {
        Self::verify_slice_from(records, 0, GENESIS_PREV_HASH)
    }

    /// Verify a contiguous slice whose first record has `first_sequence` and links to
    /// `anchor_hash`, the hash of the record before it.
    ///
    /// Checks the same properties as [`HashChain::verify_slice`]; signatures are not checked.
    pub fn verify_slice_from(
        records: &[WormRecord],
        first_sequence: u64,
        anchor_hash: &str,
    ) -> WormResult<()> {
        let mut expected_prev = anchor_hash;
        let mut previous_epoch: Option<u64> = None;
        let mut expected_seq = first_sequence;
        for (index, rec) in records.iter().enumerate() {
            if rec.sequence != expected_seq {
                return Err(WormError::SequenceGap {
                    index,
                    expected: expected_seq,
                    found: rec.sequence,
                });
            }
            if rec.prev_hash != expected_prev {
                return Err(WormError::BrokenLink {
                    sequence: rec.sequence,
                    expected: expected_prev.to_owned(),
                    found: rec.prev_hash.clone(),
                });
            }
            if let Some(previous) = previous_epoch
                && rec.epoch < previous
            {
                return Err(WormError::EpochRegression {
                    sequence: rec.sequence,
                    previous,
                    found: rec.epoch,
                });
            }
            let recomputed = rec.recompute_hash()?;
            if rec.record_hash != recomputed {
                return Err(WormError::HashMismatch {
                    sequence: rec.sequence,
                    expected: recomputed,
                    found: rec.record_hash.clone(),
                });
            }
            expected_prev = rec.record_hash.as_str();
            previous_epoch = Some(rec.epoch);
            expected_seq = expected_seq.saturating_add(1);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "chain_tests.rs"]
mod tests;
