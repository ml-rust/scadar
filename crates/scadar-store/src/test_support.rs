//! Shared fixtures for in-crate tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use scadar_core::{CriticalRejected, IngestAction, Quality, TagId};
use scadar_worm::{Ed25519SoftwareSigner, HashChain, WormRecord};

use crate::error::{StoreError, StoreResult};
use crate::pipeline::IngestItem;
use crate::traits::HistorianSample;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Unique temporary file path removed on drop.
pub(crate) struct TempPath(PathBuf);

impl TempPath {
    /// New unique path under the system temp directory; nothing is created.
    pub(crate) fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("scadar-store-{}-{n}-{tag}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let this = Self(path);
        this.remove_all();
        this
    }

    /// Borrow the path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// Remove the file and any SQLite `-wal` / `-shm` siblings.
    fn remove_all(&self) {
        let _ = std::fs::remove_file(&self.0);
        for suffix in ["-wal", "-shm"] {
            let mut sibling = self.0.clone().into_os_string();
            sibling.push(suffix);
            let _ = std::fs::remove_file(sibling);
        }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        self.remove_all();
    }
}

/// Map any displayable error into a test-friendly [`StoreError`].
pub(crate) fn io(err: impl std::fmt::Display) -> StoreError {
    StoreError::SpillIo(err.to_string())
}

/// Hash chain of `count` records signed with a key derived from `seed`.
pub(crate) fn chain_with_seed(seed: u8, count: u64, payload: &str) -> StoreResult<Vec<WormRecord>> {
    let signer = Ed25519SoftwareSigner::from_seed("k1", [seed; 32]);
    let mut chain = HashChain::with_epoch(1);
    for n in 0..count {
        let ts = i64::try_from(n).map_err(|e| StoreError::Serialization(e.to_string()))?;
        chain.append(&signer, ts, "event", payload)?;
    }
    Ok(chain.records().to_vec())
}

/// Good-quality historian sample.
pub(crate) fn historian_sample(tag: u32, ts: i64, value: f64) -> HistorianSample {
    HistorianSample {
        tag_id: TagId(tag),
        timestamp_ms: ts,
        value,
        quality: Quality::Good,
    }
}

/// Map a critical submit result to `Ok(())` or the refusal cause.
pub(crate) fn accepted(
    result: Result<IngestAction, Box<CriticalRejected<IngestItem>>>,
) -> StoreResult<()> {
    result.map(|_| ()).map_err(|r| StoreError::Core(r.error))
}
