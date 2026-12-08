use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{WormError, WormResult};

/// Fixed 64-character lowercase hex zero digest used as `prev_hash` for sequence `0`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Encode a byte slice into lowercase hexadecimal without external dependencies.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

/// Immutable append-only audit record in a WORM hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormRecord {
    /// Monotonic zero-based sequence number.
    pub sequence: u64,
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
    /// SHA-256 hex digest over all canonical fields of this record.
    pub record_hash: String,
}

/// Compute the canonical SHA-256 hex digest for a WORM record's unsigned fields.
#[must_use]
pub fn compute_record_hash(
    sequence: u64,
    timestamp_ms: i64,
    signer_kid: &str,
    event_type: &str,
    payload: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"scadar-worm:v1\0");
    hasher.update(sequence.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    hasher.update((signer_kid.len() as u64).to_be_bytes());
    hasher.update(signer_kid.as_bytes());
    hasher.update((event_type.len() as u64).to_be_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload.as_bytes());
    hasher.update((prev_hash.len() as u64).to_be_bytes());
    hasher.update(prev_hash.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    encode_hex(&digest)
}

/// In-memory append-only cryptographic hash chain builder and verifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashChain {
    records: Vec<WormRecord>,
}

impl HashChain {
    /// Create an empty hash chain.
    #[must_use]
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Construct a chain from existing records after verifying full hash continuity.
    pub fn from_records(records: Vec<WormRecord>) -> WormResult<Self> {
        Self::verify_slice(&records)?;
        Ok(Self { records })
    }

    /// Append a new record and return a reference to the sealed entry.
    pub fn append(
        &mut self,
        timestamp_ms: i64,
        signer_kid: impl Into<String>,
        event_type: impl Into<String>,
        payload: impl Into<String>,
    ) -> &WormRecord {
        let sequence = self.records.len() as u64;
        let prev_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_PREV_HASH.to_owned(), |r| r.record_hash.clone());
        let signer_kid = signer_kid.into();
        let event_type = event_type.into();
        let payload = payload.into();
        let record_hash = compute_record_hash(
            sequence,
            timestamp_ms,
            &signer_kid,
            &event_type,
            &payload,
            &prev_hash,
        );
        self.records.push(WormRecord {
            sequence,
            timestamp_ms,
            signer_kid,
            event_type,
            payload,
            prev_hash,
            record_hash,
        });
        // Safety: we just pushed an element above, so `last()` is always `Some`.
        // Use indexing without unwrap to honor workspace lints.
        let idx = self.records.len() - 1;
        &self.records[idx]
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

    /// Verify sequence continuity, previous-hash links, and per-record SHA-256 digests.
    pub fn verify_slice(records: &[WormRecord]) -> WormResult<()> {
        let mut expected_prev = GENESIS_PREV_HASH;
        for (index, rec) in records.iter().enumerate() {
            let expected_seq = index as u64;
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
            let recomputed = compute_record_hash(
                rec.sequence,
                rec.timestamp_ms,
                &rec.signer_kid,
                &rec.event_type,
                &rec.payload,
                &rec.prev_hash,
            );
            if rec.record_hash != recomputed {
                return Err(WormError::HashMismatch {
                    sequence: rec.sequence,
                    expected: recomputed,
                    found: rec.record_hash.clone(),
                });
            }
            expected_prev = rec.record_hash.as_str();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_validates_and_detects_payload_tamper() -> WormResult<()> {
        let mut chain = HashChain::new();
        chain.append(1_000, "tpm-k1", "system.start", r#"{"node":"rtu-01"}"#);
        chain.append(
            2_000,
            "tpm-k1",
            "setpoint.write",
            r#"{"tag":101,"val":42.5}"#,
        );
        chain.append(3_000, "tpm-k1", "alarm.ack", r#"{"tag":101,"op":"alice"}"#);

        HashChain::verify_slice(chain.records())?;

        // Tamper with the middle record payload without recomputing hashes.
        let mut tampered = chain.records().to_vec();
        tampered[1].payload = r#"{"tag":101,"val":99.9}"#.to_owned();
        let err = HashChain::verify_slice(&tampered);
        assert!(matches!(
            err,
            Err(WormError::HashMismatch { sequence: 1, .. })
        ));

        // Recompute record 1 hash only; record 2's prev_hash link must still break.
        tampered[1].record_hash = compute_record_hash(
            tampered[1].sequence,
            tampered[1].timestamp_ms,
            &tampered[1].signer_kid,
            &tampered[1].event_type,
            &tampered[1].payload,
            &tampered[1].prev_hash,
        );
        let link_err = HashChain::verify_slice(&tampered);
        assert!(matches!(
            link_err,
            Err(WormError::BrokenLink { sequence: 2, .. })
        ));
        Ok(())
    }

    #[test]
    fn hash_chain_detects_deleted_record() {
        let mut chain = HashChain::new();
        chain.append(1_000, "tpm-k1", "a", "{}");
        chain.append(2_000, "tpm-k1", "b", "{}");
        let mut truncated = chain.records().to_vec();
        truncated.remove(0);

        let err = HashChain::verify_slice(&truncated);
        assert!(matches!(
            err,
            Err(WormError::SequenceGap {
                index: 0,
                expected: 0,
                found: 1
            })
        ));
    }
}
