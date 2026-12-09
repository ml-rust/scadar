//! Shared fixtures for in-crate tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::StoreError;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Unique temporary file path removed on drop.
pub(crate) struct TempPath(PathBuf);

impl TempPath {
    /// New unique path under the system temp directory; nothing is created.
    pub(crate) fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("scadar-store-{}-{n}-{tag}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_file(&path);
        Self(path)
    }

    /// Borrow the path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Map any displayable error into a test-friendly [`StoreError`].
pub(crate) fn io(err: impl std::fmt::Display) -> StoreError {
    StoreError::SpillIo(err.to_string())
}
