use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::file::{Entry, FileSpill, io_err, payload_len, sync_parent_dir};
use super::frame::{self, FrameKind};
use crate::error::{StoreError, StoreResult};

/// Path of the temporary file a rewrite builds before it replaces the spill.
fn rewrite_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".rewrite");
    PathBuf::from(name)
}

/// Create `path` with `bytes` and flush it to stable storage.
fn write_synced(path: &Path, bytes: &[u8]) -> StoreResult<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| io_err("create spill rewrite", &e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err("write spill rewrite", &e))?;
    Ok(file)
}

/// Encode `payloads` as a fresh spill file: header, then data frames numbered from 1.
fn encode_file(payloads: &[Vec<u8>]) -> StoreResult<(Vec<u8>, VecDeque<Entry>, u64)> {
    let mut bytes = frame::header().to_vec();
    let mut entries = VecDeque::with_capacity(payloads.len());
    let mut seq = 1_u64;
    for payload in payloads {
        let len = payload_len(payload)?;
        let offset = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let encoded = frame::encode(FrameKind::Data, seq, payload)
            .map_err(|e| io_err("encode spill frame", &e))?;
        bytes.extend_from_slice(&encoded);
        entries.push_back(Entry { seq, offset, len });
        seq = seq
            .checked_add(1)
            .ok_or_else(|| StoreError::SpillIo("spill sequence exhausted".to_owned()))?;
    }
    Ok((bytes, entries, seq))
}

impl<T> FileSpill<T> {
    /// Replace the file with `front` followed by every unacknowledged payload, atomically.
    ///
    /// The new contents are written and synced to `<path>.rewrite`, renamed over the spill
    /// file, and the directory is synced. A crash before the rename leaves the old file; a
    /// crash after it leaves the new one, so a restart replays either the old items or
    /// `front` then the old items, never a partial or reordered mix. Acknowledge frames are
    /// compacted away. The byte budget applies to the new file.
    ///
    /// # Errors
    ///
    /// [`StoreError::SpillFull`] over the byte budget, [`StoreError::SpillFrameTooLarge`]
    /// for an oversized payload, [`StoreError::SpillCorrupt`] when a stored frame fails its
    /// check, or [`StoreError::SpillIo`]. Before the rename the spill is unchanged. A
    /// directory sync failure after the rename is returned with the new contents in place.
    pub(super) fn rewrite_with_front(&mut self, front: Vec<Vec<u8>>) -> StoreResult<()> {
        if front.is_empty() {
            return Ok(());
        }
        let mut payloads = front;
        payloads.reserve(self.unacked.len());
        for entry in self.unacked.iter().copied() {
            payloads.push(self.read_entry(entry)?);
        }
        let (bytes, entries, next_seq) = encode_file(&payloads)?;
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if total > self.config.max_bytes {
            return Err(StoreError::SpillFull {
                max_bytes: self.config.max_bytes,
            });
        }
        let tmp = rewrite_path(&self.config.path);
        let replaced = write_synced(&tmp, &bytes).and_then(|file| {
            fs::rename(&tmp, &self.config.path)
                .map(|()| file)
                .map_err(|e| io_err("replace spill", &e))
        });
        let file = match replaced {
            Ok(file) => file,
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
        };
        self.file = file;
        self.unacked = entries;
        self.next_seq = next_seq;
        self.len = total;
        self.appends_since_sync = 0;
        self.acks_since_sync = 0;
        self.sync_due = false;
        sync_parent_dir(&self.config.path)
    }
}
