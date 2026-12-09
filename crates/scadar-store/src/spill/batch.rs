use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use scadar_core::{CoreError, SpillFlush};

use super::file::{Entry, FileSpill, SyncPolicy, core_err, io_err, payload_len};
use super::frame::{self, FrameKind};
use crate::error::{StoreError, StoreResult};

/// One data frame ready to write, with the entry it becomes once written.
struct Pending {
    bytes: Vec<u8>,
    entry: Entry,
}

/// Sync `file` and count the sync.
fn sync_counted(file: &File, syncs: &AtomicU64) -> StoreResult<()> {
    file.sync_data().map_err(|e| io_err("sync spill", &e))?;
    syncs.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

impl<T> FileSpill<T> {
    /// Append `payloads` as data frames in order with one write and no sync.
    ///
    /// Returns the refused payloads by position: oversized, over the byte budget, or all
    /// of them when the write fails. Accepted payloads keep their relative order and owe a
    /// sync per [`SyncPolicy`], taken with [`Self::take_owed_flush`].
    pub(super) fn append_payloads(&mut self, payloads: &[Vec<u8>]) -> Vec<(usize, CoreError)> {
        let mut refused = Vec::new();
        let mut pending: Vec<(usize, Pending)> = Vec::with_capacity(payloads.len());
        let mut seq = self.next_seq;
        let mut end = self.len;
        for (index, payload) in payloads.iter().enumerate() {
            match self.encode_at(payload, seq, end) {
                Ok(frame) => {
                    let grown = u64::try_from(frame.bytes.len()).unwrap_or(u64::MAX);
                    end = end.saturating_add(grown);
                    seq = frame.entry.seq.saturating_add(1);
                    pending.push((index, frame));
                }
                Err(err) => refused.push((index, core_err(&err))),
            }
        }
        if pending.is_empty() {
            return refused;
        }
        if seq == u64::MAX {
            let err = core_err(&StoreError::SpillIo("spill sequence exhausted".to_owned()));
            refused.extend(pending.into_iter().map(|(i, _)| (i, err.clone())));
            refused.sort_by_key(|&(i, _)| i);
            return refused;
        }
        let total = pending.iter().map(|(_, p)| p.bytes.len()).sum();
        let mut bytes = Vec::with_capacity(total);
        for (_, p) in &pending {
            bytes.extend_from_slice(&p.bytes);
        }
        if let Err(err) = self.write_end(&bytes) {
            let err = core_err(&err);
            refused.extend(pending.into_iter().map(|(i, _)| (i, err.clone())));
            refused.sort_by_key(|&(i, _)| i);
            return refused;
        }
        let written = pending.len();
        self.unacked
            .extend(pending.into_iter().map(|(_, p)| p.entry));
        self.next_seq = seq;
        self.owe_append_sync(written);
        refused
    }

    /// Encode one data frame numbered `seq` to be written at `offset`, within the budget.
    fn encode_at(&self, payload: &[u8], seq: u64, offset: u64) -> StoreResult<Pending> {
        let len = payload_len(payload)?;
        let bytes = frame::encode(FrameKind::Data, seq, payload)
            .map_err(|e| io_err("encode spill frame", &e))?;
        let frame_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if offset.saturating_add(frame_len) > self.config.max_bytes {
            return Err(StoreError::SpillFull {
                max_bytes: self.config.max_bytes,
            });
        }
        Ok(Pending {
            bytes,
            entry: Entry { seq, offset, len },
        })
    }

    /// Mark the sync owed for `written` appended items under the sync policy.
    fn owe_append_sync(&mut self, written: usize) {
        let written = u32::try_from(written).unwrap_or(u32::MAX);
        match self.config.sync {
            SyncPolicy::EveryAppend => {
                self.appends_since_sync = 0;
                self.sync_due = true;
            }
            SyncPolicy::EveryN(n) => {
                let since = self.appends_since_sync.saturating_add(written);
                if since >= n.get() {
                    self.appends_since_sync = 0;
                    self.sync_due = true;
                } else {
                    self.appends_since_sync = since;
                }
            }
        }
    }

    /// Hand out the owed sync, if any, as a flush over a duplicate of the file handle.
    ///
    /// The flush syncs the file it was taken from, which covers every frame written before
    /// it runs; a rewrite in between leaves it syncing the replaced file, harmlessly, since
    /// a rewrite syncs its own result.
    pub(super) fn take_owed_flush(&mut self) -> Option<SpillFlush> {
        if !self.sync_due {
            return None;
        }
        self.sync_due = false;
        let syncs = Arc::clone(&self.data_syncs);
        let flush = match self.file.try_clone() {
            Ok(file) => {
                SpillFlush::new(move || sync_counted(&file, &syncs).map_err(|e| core_err(&e)))
            }
            Err(e) => {
                let err = core_err(&io_err("duplicate spill handle", &e));
                SpillFlush::new(move || Err(err))
            }
        };
        Some(flush)
    }
}
