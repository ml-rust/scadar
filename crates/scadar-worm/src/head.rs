use crate::chain::{GENESIS_PREV_HASH, WormRecord, compute_record_hash, record_signature_message};
use crate::error::{WormError, WormResult};
use crate::hex::{decode_hex32, encode_hex};
use crate::signer::WormSigner;

/// Seal one record at `sequence`, linked to `prev_hash`, under `epoch`.
pub fn seal_record(
    signer: &dyn WormSigner,
    epoch: u64,
    sequence: u64,
    prev_hash: &str,
    timestamp_ms: i64,
    event_type: String,
    payload: String,
) -> WormResult<WormRecord> {
    let signer_kid = signer.kid().to_owned();
    let record_hash = compute_record_hash(
        epoch,
        sequence,
        timestamp_ms,
        &signer_kid,
        &event_type,
        &payload,
        prev_hash,
    )?;
    let signature = encode_hex(&signer.sign(&record_signature_message(&record_hash)?)?);
    Ok(WormRecord {
        sequence,
        epoch,
        timestamp_ms,
        signer_kid,
        event_type,
        payload,
        prev_hash: prev_hash.to_owned(),
        record_hash,
        sig_alg: signer.alg(),
        signature,
    })
}

/// Append position of a chain whose records live elsewhere: next sequence, link hash, epoch.
///
/// Seals records one at a time without holding the chain in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    next_sequence: u64,
    prev_hash: String,
    epoch: u64,
}

impl ChainHead {
    /// Head of an empty chain writing under `epoch`.
    #[must_use]
    pub fn genesis(epoch: u64) -> Self {
        Self {
            next_sequence: 0,
            prev_hash: GENESIS_PREV_HASH.to_owned(),
            epoch,
        }
    }

    /// Head after the stored record (`sequence`, `record_hash`), writing under `epoch`.
    ///
    /// The caller guarantees `epoch` is not below the stored record's epoch.
    pub fn after(sequence: u64, record_hash: &str, epoch: u64) -> WormResult<Self> {
        decode_hex32(record_hash)?;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(WormError::SequenceExhausted)?;
        Ok(Self {
            next_sequence,
            prev_hash: record_hash.to_owned(),
            epoch,
        })
    }

    /// Sequence the next sealed record receives.
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Hash the next sealed record links to.
    #[must_use]
    pub fn prev_hash(&self) -> &str {
        &self.prev_hash
    }

    /// Epoch stamped onto the next sealed record.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Advance the epoch; rejects any decrease.
    pub fn set_epoch(&mut self, epoch: u64) -> WormResult<()> {
        if epoch < self.epoch {
            return Err(WormError::EpochRegression {
                sequence: self.next_sequence,
                previous: self.epoch,
                found: epoch,
            });
        }
        self.epoch = epoch;
        Ok(())
    }

    /// Seal the next record and advance the head; on error the head is unchanged.
    pub fn seal(
        &mut self,
        signer: &dyn WormSigner,
        timestamp_ms: i64,
        event_type: impl Into<String>,
        payload: impl Into<String>,
    ) -> WormResult<WormRecord> {
        let following = self
            .next_sequence
            .checked_add(1)
            .ok_or(WormError::SequenceExhausted)?;
        let record = seal_record(
            signer,
            self.epoch,
            self.next_sequence,
            &self.prev_hash,
            timestamp_ms,
            event_type.into(),
            payload.into(),
        )?;
        self.next_sequence = following;
        self.prev_hash.clone_from(&record.record_hash);
        Ok(record)
    }
}

#[cfg(test)]
#[path = "head_tests.rs"]
mod tests;
