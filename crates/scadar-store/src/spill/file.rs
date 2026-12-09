use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use scadar_core::{CoreError, CoreResult, CriticalSpill};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::frame::{
    self, Frame, FrameKind, HEADER_LEN, MAX_FRAME_PAYLOAD, ReadOutcome, find_valid_frame,
    read_frame,
};
use crate::error::{StoreError, StoreResult};

/// Acknowledge frames written between syncs while the spill stays non-empty.
const ACK_SYNC_EVERY: u32 = 64;

/// When appended data frames are flushed to stable storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncPolicy {
    /// `sync_data` after every append.
    #[default]
    EveryAppend,
    /// `sync_data` after every N appends; up to N - 1 appends can be lost on power loss.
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
/// and sequence numbers restart at 1. Ack frames are synced every 64 acks and when the spill
/// empties, so after power loss a delivered item can be replayed (at-least-once). The byte
/// budget applies to data appends; ack frames are always written so the spill can drain.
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
        }
    }

    /// Flush all written frames to stable storage.
    pub fn sync(&mut self) -> StoreResult<()> {
        self.file
            .sync_data()
            .map_err(|e| io_err("sync spill", &e))?;
        self.appends_since_sync = 0;
        self.acks_since_sync = 0;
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

    /// Write `bytes` at the end; on failure the file is cut back to its previous length.
    fn write_end(&mut self, bytes: &[u8], sync: bool) -> StoreResult<()> {
        let start = self.len;
        let written = self
            .file
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.file.write_all(bytes))
            .and_then(|()| if sync { self.file.sync_data() } else { Ok(()) });
        if let Err(err) = written {
            // Best effort: a stale tail is also cut by torn-tail recovery on open.
            let _ = self.file.set_len(start);
            return Err(io_err("write spill frame", &err));
        }
        let grown = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.len = start.saturating_add(grown);
        Ok(())
    }

    fn append_payload(&mut self, payload: &[u8]) -> StoreResult<()> {
        let len = payload_len(payload)?;
        let bytes = frame::encode(FrameKind::Data, self.next_seq, payload)
            .map_err(|e| io_err("encode spill frame", &e))?;
        let frame_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.len.saturating_add(frame_len) > self.config.max_bytes {
            return Err(StoreError::SpillFull {
                max_bytes: self.config.max_bytes,
            });
        }
        let next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::SpillIo("spill sequence exhausted".to_owned()))?;
        let sync = match self.config.sync {
            SyncPolicy::EveryAppend => true,
            SyncPolicy::EveryN(n) => self.appends_since_sync.saturating_add(1) >= n.get(),
        };
        let offset = self.len;
        self.write_end(&bytes, sync)?;
        self.appends_since_sync = if sync {
            0
        } else {
            self.appends_since_sync.saturating_add(1)
        };
        self.unacked.push_back(Entry {
            seq: self.next_seq,
            offset,
            len,
        });
        self.next_seq = next_seq;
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
            self.truncate_to(HEADER_LEN)?;
            self.unacked.clear();
            self.next_seq = 1;
            self.appends_since_sync = 0;
            self.acks_since_sync = 0;
            return Ok(());
        }
        let bytes = frame::encode(FrameKind::Ack, entry.seq, &[])
            .map_err(|e| io_err("encode spill ack", &e))?;
        let sync = self.acks_since_sync.saturating_add(1) >= ACK_SYNC_EVERY;
        self.write_end(&bytes, sync)?;
        self.acks_since_sync = if sync {
            0
        } else {
            self.acks_since_sync.saturating_add(1)
        };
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

fn core_err(err: &StoreError) -> CoreError {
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
    fn append(&mut self, item: &T) -> CoreResult<()> {
        let payload = encode_item(item)?;
        self.append_payload(&payload).map_err(|e| core_err(&e))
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
