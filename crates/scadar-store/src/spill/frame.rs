use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

/// File magic at offset 0.
pub(crate) const MAGIC: &[u8; 8] = b"SCSPILL1";
/// On-disk format version.
pub(crate) const VERSION: u32 = 1;
/// Header length in bytes: magic, version, reserved.
pub(crate) const HEADER_LEN: u64 = 16;
/// Largest accepted frame payload in bytes (1 MiB).
pub const MAX_FRAME_PAYLOAD: u32 = 1 << 20;
/// Frame head length: kind, payload length, sequence.
const HEAD_LEN: usize = 13;
/// Truncated SHA-256 checksum length.
const CHECKSUM_LEN: usize = 16;
/// Bytes a frame adds around its payload.
pub(crate) const FRAME_OVERHEAD: u64 = 29;

/// Frame kind byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameKind {
    Data,
    Ack,
}

impl FrameKind {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Data => 1,
            Self::Ack => 2,
        }
    }

    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Data),
            2 => Some(Self::Ack),
            _ => None,
        }
    }
}

/// Complete, checksum-valid frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) kind: FrameKind,
    pub(crate) seq: u64,
    pub(crate) payload: Vec<u8>,
}

impl Frame {
    /// Total on-disk length of this frame.
    pub(crate) fn encoded_len(&self) -> u64 {
        u64::try_from(self.payload.len())
            .unwrap_or(u64::MAX)
            .saturating_add(FRAME_OVERHEAD)
    }
}

/// Result of reading one frame at an offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadOutcome {
    /// Complete frame with a valid checksum.
    Valid(Frame),
    /// Fewer bytes remain than the frame needs.
    Incomplete,
    /// Kind byte is unknown.
    BadKind,
    /// Declared payload length exceeds [`MAX_FRAME_PAYLOAD`].
    Oversized,
    /// Checksum does not match.
    BadChecksum,
}

/// Build the 16-byte file header.
pub(crate) fn header() -> [u8; 16] {
    let mut out = [0u8; 16];
    let (magic, rest) = out.split_at_mut(8);
    magic.copy_from_slice(MAGIC);
    let (version, _reserved) = rest.split_at_mut(4);
    version.copy_from_slice(&VERSION.to_le_bytes());
    out
}

fn checksum(head: &[u8], payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(head);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    for (dst, src) in out.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    out
}

fn head_bytes(kind: FrameKind, len: u32, seq: u64) -> [u8; HEAD_LEN] {
    let mut head = [0u8; HEAD_LEN];
    let (k, rest) = head.split_at_mut(1);
    k.copy_from_slice(&[kind.to_u8()]);
    let (l, s) = rest.split_at_mut(4);
    l.copy_from_slice(&len.to_le_bytes());
    s.copy_from_slice(&seq.to_le_bytes());
    head
}

/// Encode a frame; `payload.len()` must already be checked against [`MAX_FRAME_PAYLOAD`].
pub(crate) fn encode(kind: FrameKind, seq: u64, payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame payload too large"))?;
    let head = head_bytes(kind, len, seq);
    let mut out = Vec::with_capacity(payload.len().saturating_add(HEAD_LEN + CHECKSUM_LEN));
    out.extend_from_slice(&head);
    out.extend_from_slice(payload);
    out.extend_from_slice(&checksum(&head, payload));
    Ok(out)
}

/// Read exactly `buf.len()` bytes at `offset`.
pub(crate) fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut handle = file;
    handle.seek(SeekFrom::Start(offset))?;
    handle.read_exact(buf)
}

/// Read and verify the frame at `offset` within a file of `end` bytes.
///
/// The declared length is checked before the payload buffer is allocated.
pub(crate) fn read_frame(file: &File, offset: u64, end: u64) -> io::Result<ReadOutcome> {
    let remaining = end.saturating_sub(offset);
    if remaining < FRAME_OVERHEAD {
        return Ok(ReadOutcome::Incomplete);
    }
    let mut head = [0u8; HEAD_LEN];
    read_at(file, offset, &mut head)?;
    let (kind_raw, rest) = head.split_at(1);
    let (len_raw, seq_raw) = rest.split_at(4);
    let Some(kind) = kind_raw.first().copied().and_then(FrameKind::from_u8) else {
        return Ok(ReadOutcome::BadKind);
    };
    let len = u32::from_le_bytes(len_raw.try_into().map_err(io::Error::other)?);
    let seq = u64::from_le_bytes(seq_raw.try_into().map_err(io::Error::other)?);
    if len > MAX_FRAME_PAYLOAD {
        return Ok(ReadOutcome::Oversized);
    }
    if remaining.saturating_sub(FRAME_OVERHEAD) < u64::from(len) {
        return Ok(ReadOutcome::Incomplete);
    }
    let payload_len = usize::try_from(len).map_err(io::Error::other)?;
    let mut body = vec![0u8; payload_len.saturating_add(CHECKSUM_LEN)];
    // The cursor already sits just past the head, so the body needs no second seek.
    let mut handle = file;
    handle.read_exact(&mut body)?;
    let Some((payload, stored)) = body.split_at_checked(payload_len) else {
        return Ok(ReadOutcome::Incomplete);
    };
    if stored != checksum(&head, payload).as_slice() {
        return Ok(ReadOutcome::BadChecksum);
    }
    body.truncate(payload_len);
    Ok(ReadOutcome::Valid(Frame {
        kind,
        seq,
        payload: body,
    }))
}

/// Return the first offset in `start..end` holding a complete, checksum-valid frame.
///
/// Scans byte by byte; bounded by `end - start` frame-head reads.
pub(crate) fn find_valid_frame(file: &File, start: u64, end: u64) -> io::Result<Option<u64>> {
    let mut offset = start;
    while end.saturating_sub(offset) >= FRAME_OVERHEAD {
        if matches!(read_frame(file, offset, end)?, ReadOutcome::Valid(_)) {
            return Ok(Some(offset));
        }
        offset = offset.saturating_add(1);
    }
    Ok(None)
}
