use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use scadar_core::{CoreError, CoreResult, CriticalSpill, SpillFlush};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::frame::{
    self, Frame, FrameKind, HEADER_LEN, MAX_FRAME_PAYLOAD, ReadOutcome, find_valid_frame,
    read_frame,
};
use crate::error::{StoreError, StoreResult};

/// Acknowledge frames written between owed syncs while the spill stays non-empty.
const ACK_SYNC_EVERY: u32 = 64;

/// When appended data frames are flushed to stable storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncPolicy {
    /// Every append owes a `sync_data`; a batch append owes one for the whole batch.
    #[default]
    EveryAppend,
    /// A `sync_data` is owed once N items were appended since the last sync; up to N - 1
    /// appended items can be lost on power loss.
    EveryN(NonZeroU32),
}

/// [`FileSpill`] configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillConfig {
    /// Spill file path.
    pub path: PathBuf,
    /// Data frame sync policy.
    pub sync: SyncPolicy,
    /// Byte budget for the file; an append that would exceed it is refused.
    pub max_bytes: u64,
}

impl SpillConfig {
    /// Configuration with [`SyncPolicy::EveryAppend`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            path: path.into(),
            sync: SyncPolicy::EveryAppend,
            max_bytes,
        }
    }
}

/// [`FileSpill`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpillStats {
    /// Data frames not yet acknowledged.
    pub unacked: usize,
    /// Current file length in bytes.
    pub bytes: u64,
    /// Bytes of torn tail truncated when the file was opened.
    pub recovered_truncated_bytes: u64,
    /// Data syncs of appended and acknowledge frames run since the spill was opened.
    pub data_syncs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) seq: u64,
    pub(super) offset: u64,
    pub(super) len: u32,
}

/// Append-only file spill for critical ingest items with checksummed frames.
///
/// Data frames carry serde JSON payloads with strictly increasing sequence numbers starting
/// at 1; ack frames remove the oldest data frame. Payloads stay on disk: only frame offsets
/// are kept in memory. When the last item is acknowledged the file is truncated to its header
/// and sequence numbers restart at 1. The byte budget applies to data appends; ack frames
/// are always written so the spill can drain.
///
/// Writes do not sync inline, except [`CriticalSpill::append`]. Data frames owe a sync per
/// [`SyncPolicy`], ack frames every 64 acks and when the spill empties; the owed sync is
/// handed out by [`CriticalSpill::take_flush`] to run outside any lock guarding the spill,
/// and one sync covers every frame written before it. After power loss a delivered item
/// can be replayed (at-least-once).
#[derive(Debug)]
pub struct FileSpill<T> {
    pub(super) file: File,
    pub(super) config: SpillConfig,
    pub(super) unacked: VecDeque<Entry>,
    pub(super) next_seq: u64,
    pub(super) len: u64,
    pub(super) appends_since_sync: u32,
    pub(super) acks_since_sync: u32,
    recovered_truncated_bytes: u64,
    /// True while written frames await a sync owed by the sync policy.
    pub(super) sync_due: bool,
    /// Shared with every [`SpillFlush`] handed out, which counts its sync here.
    pub(super) data_syncs: Arc<AtomicU64>,
    _item: PhantomData<fn() -> T>,
}

pub(super) fn io_err(context: &str, err: &io::Error) -> StoreError {
    StoreError::SpillIo(format!("{context}: {err}"))
}

#[cfg(unix)]
pub(super) fn sync_parent_dir(path: &Path) -> StoreResult<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err("sync spill directory", &e))
}

#[cfg(not(unix))]
pub(super) fn sync_parent_dir(_path: &Path) -> StoreResult<()> {
    Ok(())
}

/// State rebuilt from the frames of an existing file.
struct Recovered {
    unacked: VecDeque<Entry>,
    last_seq: u64,
    valid_end: u64,
}

/// Apply one valid frame to the recovery state; `false` when it breaks sequence rules.
fn apply_frame(state: &mut Recovered, frame: &Frame, offset: u64) -> bool {
    match frame.kind {
        FrameKind::Data => {
            let Ok(len) = u32::try_from(frame.payload.len()) else {
                return false;
            };
            if Some(frame.seq) != state.last_seq.checked_add(1) {
                return false;
            }
            state.unacked.push_back(Entry {
                seq: frame.seq,
                offset,
                len,
            });
            state.last_seq = frame.seq;
            true
        }
        FrameKind::Ack => {
            let front_matches = state.unacked.front().is_some_and(|e| e.seq == frame.seq);
            if !frame.payload.is_empty() || !front_matches {
                return false;
            }
            state.unacked.pop_front();
            true
        }
    }
}

/// Scan frames after the header, truncating a torn tail and refusing mid-file corruption.
fn recover(file: &File, file_len: u64) -> StoreResult<Recovered> {
    let mut state = Recovered {
        unacked: VecDeque::new(),
        last_seq: 0,
        valid_end: HEADER_LEN,
    };
    let mut offset = HEADER_LEN;
    while offset < file_len {
        let outcome = read_frame(file, offset, file_len).map_err(|e| io_err("scan spill", &e))?;
        let ReadOutcome::Valid(frame) = outcome else {
            let resync = offset.saturating_add(1);
            let later =
                find_valid_frame(file, resync, file_len).map_err(|e| io_err("resync spill", &e))?;
            if later.is_some() {
                return Err(StoreError::SpillCorrupt { offset });
            }
            break;
        };
        if !apply_frame(&mut state, &frame, offset) {
            return Err(StoreError::SpillCorrupt { offset });
        }
        offset = offset.saturating_add(frame.encoded_len());
        state.valid_end = offset;
    }
    Ok(state)
}

/// Check the header of a non-empty file; `Ok(false)` means a torn header to rewrite.
fn check_header(file: &File, file_len: u64) -> StoreResult<bool> {
    let expected = frame::header();
    let have = usize::try_from(file_len.min(HEADER_LEN)).unwrap_or(0);
    let mut buf = vec![0u8; have];
    frame::read_at(file, 0, &mut buf).map_err(|e| io_err("read spill header", &e))?;
    if expected.get(..have) != Some(buf.as_slice()) {
        return Err(StoreError::SpillCorrupt { offset: 0 });
    }
    Ok(file_len >= HEADER_LEN)
}

impl<T> FileSpill<T> {
    /// Open or create the spill file and recover its unacknowledged frames.
    ///
    /// A torn final frame is truncated and counted in
    /// [`SpillStats::recovered_truncated_bytes`]. A damaged frame followed by a valid one,
    /// a sequence violation, or a bad header returns [`StoreError::SpillCorrupt`].
    pub fn open(config: SpillConfig) -> StoreResult<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&config.path)
            .map_err(|e| io_err("open spill", &e))?;
        let file_len = file.metadata().map_err(|e| io_err("stat spill", &e))?.len();
        let mut spill = Self {
            file,
            config,
            unacked: VecDeque::new(),
            next_seq: 1,
            len: file_len,
            appends_since_sync: 0,
            acks_since_sync: 0,
            recovered_truncated_bytes: 0,
            sync_due: false,
            data_syncs: Arc::new(AtomicU64::new(0)),
            _item: PhantomData,
        };
        if file_len == 0 || !check_header(&spill.file, file_len)? {
            spill.write_header()?;
            return Ok(spill);
        }
        let state = recover(&spill.file, file_len)?;
        if state.valid_end < file_len {
            spill.truncate_to(state.valid_end)?;
            spill.recovered_truncated_bytes = file_len.saturating_sub(state.valid_end);
        }
        if state.unacked.is_empty() {
            if spill.len > HEADER_LEN {
                spill.truncate_to(HEADER_LEN)?;
            }
        } else {
            spill.next_seq = state
                .last_seq
                .checked_add(1)
                .ok_or_else(|| StoreError::SpillIo("spill sequence exhausted".to_owned()))?;
            spill.unacked = state.unacked;
        }
        Ok(spill)
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> SpillStats {
        SpillStats {
            unacked: self.unacked.len(),
            bytes: self.len,
            recovered_truncated_bytes: self.recovered_truncated_bytes,
            data_syncs: self.data_syncs.load(Ordering::Relaxed),
        }
    }

    /// Flush all written frames to stable storage now, settling any owed sync.
    pub fn sync(&mut self) -> StoreResult<()> {
        self.file
            .sync_data()
            .map_err(|e| io_err("sync spill", &e))?;
        self.data_syncs.fetch_add(1, Ordering::Relaxed);
        self.appends_since_sync = 0;
        self.acks_since_sync = 0;
        self.sync_due = false;
        Ok(())
    }

    fn write_header(&mut self) -> StoreResult<()> {
        self.file
            .set_len(0)
            .and_then(|()| self.file.seek(SeekFrom::Start(0)))
            .and_then(|_| self.file.write_all(&frame::header()))
            .and_then(|()| self.file.sync_all())
            .map_err(|e| io_err("write spill header", &e))?;
        self.len = HEADER_LEN;
        sync_parent_dir(&self.config.path)
    }

    fn truncate_to(&mut self, len: u64) -> StoreResult<()> {
        self.file
            .set_len(len)
            .and_then(|()| self.file.sync_all())
            .map_err(|e| io_err("truncate spill", &e))?;
        self.len = len;
        Ok(())
    }

    /// Write `bytes` at the end without syncing; on failure the file is cut back to its
    /// previous length.
    pub(super) fn write_end(&mut self, bytes: &[u8]) -> StoreResult<()> {
        let start = self.len;
        let written = self
            .file
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.file.write_all(bytes));
        if let Err(err) = written {
            // Best effort: a stale tail is also cut by torn-tail recovery on open.
            let _ = self.file.set_len(start);
            return Err(io_err("write spill frame", &err));
        }
        let grown = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.len = start.saturating_add(grown);
        Ok(())
    }

    fn read_front(&self) -> StoreResult<Option<Vec<u8>>> {
        let Some(entry) = self.unacked.front().copied() else {
            return Ok(None);
        };
        self.read_entry(entry).map(Some)
    }

    /// Read and verify the data frame payload of `entry`.
    pub(super) fn read_entry(&self, entry: Entry) -> StoreResult<Vec<u8>> {
        let corrupt = StoreError::SpillCorrupt {
            offset: entry.offset,
        };
        let outcome =
            read_frame(&self.file, entry.offset, self.len).map_err(|e| io_err("read spill", &e))?;
        match outcome {
            ReadOutcome::Valid(frame)
                if frame.kind == FrameKind::Data
                    && frame.seq == entry.seq
                    && u32::try_from(frame.payload.len()).ok() == Some(entry.len) =>
            {
                Ok(frame.payload)
            }
            _ => Err(corrupt),
        }
    }

    fn ack(&mut self) -> StoreResult<()> {
        let Some(entry) = self.unacked.front().copied() else {
            return Ok(());
        };
        if self.unacked.len() == 1 {
            // The truncation's sync is owed, not run: until it lands a crash replays the
            // last item, which at-least-once delivery allows.
            self.file
                .set_len(HEADER_LEN)
                .map_err(|e| io_err("truncate spill", &e))?;
            self.len = HEADER_LEN;
            self.unacked.clear();
            self.next_seq = 1;
            self.appends_since_sync = 0;
            self.acks_since_sync = 0;
            self.sync_due = true;
            return Ok(());
        }
        let bytes = frame::encode(FrameKind::Ack, entry.seq, &[])
            .map_err(|e| io_err("encode spill ack", &e))?;
        self.write_end(&bytes)?;
        self.acks_since_sync = self.acks_since_sync.saturating_add(1);
        if self.acks_since_sync >= ACK_SYNC_EVERY {
            self.acks_since_sync = 0;
            self.sync_due = true;
        }
        self.unacked.pop_front();
        Ok(())
    }
}

/// Payload length as stored in a frame; refused above [`MAX_FRAME_PAYLOAD`].
pub(super) fn payload_len(payload: &[u8]) -> StoreResult<u32> {
    let too_large = || StoreError::SpillFrameTooLarge {
        len: u64::try_from(payload.len()).unwrap_or(u64::MAX),
        max: u64::from(MAX_FRAME_PAYLOAD),
    };
    let len = u32::try_from(payload.len()).map_err(|_| too_large())?;
    if len > MAX_FRAME_PAYLOAD {
        return Err(too_large());
    }
    Ok(len)
}

pub(super) fn core_err(err: &StoreError) -> CoreError {
    CoreError::CriticalSpillFailed {
        reason: err.to_string(),
    }
}

fn decode<T: DeserializeOwned>(payload: &[u8]) -> CoreResult<T> {
    serde_json::from_slice(payload).map_err(|e| CoreError::CriticalSpillFailed {
        reason: format!("deserialize spill item: {e}"),
    })
}

fn encode_item<T: Serialize>(item: &T) -> CoreResult<Vec<u8>> {
    serde_json::to_vec(item).map_err(|e| CoreError::CriticalSpillFailed {
        reason: format!("serialize spill item: {e}"),
    })
}

impl<T: Serialize + DeserializeOwned> CriticalSpill<T> for FileSpill<T> {
    /// Appends one item and runs any owed sync before returning.
    fn append(&mut self, item: &T) -> CoreResult<()> {
        let payload = encode_item(item)?;
        self.append_payloads(&[payload])
            .into_iter()
            .next()
            .map_or(Ok(()), |(_, e)| Err(e))?;
        self.take_owed_flush().map_or(Ok(()), SpillFlush::run)
    }

    /// Writes every accepted item with one write; the sync is owed to
    /// [`CriticalSpill::take_flush`].
    fn append_batch(&mut self, items: &[T]) -> Vec<(usize, CoreError)> {
        let mut refused = Vec::new();
        let mut payloads = Vec::with_capacity(items.len());
        let mut index_of = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            match encode_item(item) {
                Ok(payload) => {
                    payloads.push(payload);
                    index_of.push(index);
                }
                Err(e) => refused.push((index, e)),
            }
        }
        for (at, err) in self.append_payloads(&payloads) {
            if let Some(&index) = index_of.get(at) {
                refused.push((index, err));
            }
        }
        refused.sort_by_key(|&(index, _)| index);
        refused
    }

    fn take_flush(&mut self) -> Option<SpillFlush> {
        self.take_owed_flush()
    }

    /// Rewrites the whole file through a synced temporary file and an atomic rename, so a
    /// crash leaves either the old contents or `items` followed by the old contents.
    fn prepend_batch(&mut self, items: &[T]) -> CoreResult<()> {
        if items.is_empty() {
            return Ok(());
        }
        let front = items
            .iter()
            .map(encode_item)
            .collect::<CoreResult<Vec<_>>>()?;
        self.rewrite_with_front(front).map_err(|e| core_err(&e))
    }

    fn peek_front(&mut self) -> CoreResult<Option<T>> {
        let Some(payload) = self.read_front().map_err(|e| core_err(&e))? else {
            return Ok(None);
        };
        decode(&payload).map(Some)
    }

    fn peek_front_n(&mut self, max: usize) -> CoreResult<Vec<T>> {
        self.unacked
            .iter()
            .take(max)
            .map(|&entry| {
                let payload = self.read_entry(entry).map_err(|e| core_err(&e))?;
                decode(&payload)
            })
            .collect()
    }

    fn ack_front(&mut self) -> CoreResult<()> {
        self.ack().map_err(|e| core_err(&e))
    }

    fn len(&self) -> usize {
        self.unacked.len()
    }
}
