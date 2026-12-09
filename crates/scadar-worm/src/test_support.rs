//! Shared fixtures for in-crate tests.

use crate::chain::WormRecord;
use crate::error::{WormError, WormResult};
use crate::signer::Ed25519SoftwareSigner;

/// Deterministic signer whose seed is `byte` repeated 32 times.
pub(crate) fn seeded(kid: &str, byte: u8) -> Ed25519SoftwareSigner {
    Ed25519SoftwareSigner::from_seed(kid, [byte; 32])
}

/// Borrow record `index` or fail the test with [`WormError::EmptyRecordSet`].
pub(crate) fn record(records: &[WormRecord], index: usize) -> WormResult<&WormRecord> {
    records.get(index).ok_or(WormError::EmptyRecordSet)
}

/// Mutably borrow record `index` or fail the test with [`WormError::EmptyRecordSet`].
pub(crate) fn record_mut(records: &mut [WormRecord], index: usize) -> WormResult<&mut WormRecord> {
    records.get_mut(index).ok_or(WormError::EmptyRecordSet)
}
