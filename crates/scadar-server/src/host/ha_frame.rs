//! Frames of the `mtls` pair link.
//!
//! One frame is a `u32` big-endian payload length followed by that many bytes of JSON:
//! `{"v": 1, "msg": {"type": "...", ...}}`. A frame longer than [`MAX_FRAME`], another
//! `v`, or an unknown `type` is refused and the link is closed. New message types bump
//! nothing: a peer that does not know a type refuses it, so a sender only sends types the
//! `Hello` exchange showed the peer supports.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::ha_wire::LeaseMessage;
use crate::engine::{AlarmStateDelta, AlarmStateRecord};

/// Envelope version of every pair frame.
pub(super) const PAIR_WIRE_VERSION: u32 = 1;
/// Largest accepted frame payload, in bytes.
pub(super) const MAX_FRAME: usize = 64 * 1_024;
/// Capability of the alarm state replication messages.
pub(super) const ALARM_STATE_CAP: &str = "alarm-state-v1";
/// Bytes of the length prefix.
const HEADER: usize = 4;
/// Bytes read from the socket per call.
const CHUNK: usize = 4_096;

/// One pair link message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PairMessage {
    /// First message each way: who is speaking and which envelope version it speaks.
    Hello {
        /// Sender `node.id`.
        node_id: String,
        /// Sender [`PAIR_WIRE_VERSION`].
        wire_version: u32,
        /// Optional message sets the sender speaks; a responder lists only those the
        /// requester listed too. Left out when empty, so peers without it still parse.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
    },
    /// Standby to leader: send the whole alarm state, then every change (`alarm-state-v1`).
    AlarmSyncRequest,
    /// One chunk of the leader's alarm state; chunks are numbered from 0 (`alarm-state-v1`).
    AlarmSnapshot {
        /// Leader term.
        term: u64,
        /// Replication sequence the snapshot reflects.
        seq: u64,
        /// Leader time the snapshot was taken, Unix milliseconds.
        at_ms: i64,
        /// Chunk number.
        part: u32,
        /// True on the final chunk.
        last: bool,
        /// Records of this chunk.
        records: Vec<AlarmStateRecord>,
    },
    /// Alarm state changes in sequence order (`alarm-state-v1`).
    AlarmDeltas {
        /// Leader term.
        term: u64,
        /// The changes.
        deltas: Vec<AlarmStateDelta>,
    },
    /// Ask for the responder's lease.
    LeaseRequest {
        /// Random nonce the lease must echo.
        nonce: String,
    },
    /// The responder's lease, term and view included.
    Lease(LeaseMessage),
    /// The sender closes the link.
    Bye,
}

#[derive(Serialize)]
struct EnvelopeOut<'a> {
    v: u32,
    msg: &'a PairMessage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeIn {
    v: u32,
    msg: serde_json::Value,
}

/// Why a frame could not be sent or received.
#[derive(Debug, Error)]
pub(super) enum FrameError {
    /// The payload is longer than [`MAX_FRAME`].
    #[error("frame of {len} bytes exceeds {MAX_FRAME}")]
    TooLarge {
        /// Announced or encoded payload length.
        len: usize,
    },
    /// The envelope version is not [`PAIR_WIRE_VERSION`].
    #[error("frame version {0} is not supported")]
    Version(u32),
    /// The payload is not JSON, or names an unknown message type.
    #[error("malformed or unknown message: {0}")]
    Malformed(String),
    /// The peer closed the connection.
    #[error("peer closed the link")]
    Closed,
    /// No whole frame arrived before the deadline.
    #[error("no frame before the deadline")]
    Timeout,
    /// The local node is stopping.
    #[error("stopping")]
    Stopped,
    /// The socket or TLS layer failed.
    #[error("io: {0}")]
    Io(#[from] io::Error),
}

/// Length-prefixed bytes of `msg`.
pub(super) fn encode(msg: &PairMessage) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(&EnvelopeOut {
        v: PAIR_WIRE_VERSION,
        msg,
    })
    .map_err(|e| FrameError::Malformed(e.to_string()))?;
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|_| payload.len() <= MAX_FRAME)
        .ok_or(FrameError::TooLarge { len: payload.len() })?;
    let mut out = Vec::with_capacity(payload.len().saturating_add(HEADER));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Message of one frame payload.
pub(super) fn decode(payload: &[u8]) -> Result<PairMessage, FrameError> {
    let envelope: EnvelopeIn =
        serde_json::from_slice(payload).map_err(|e| FrameError::Malformed(e.to_string()))?;
    if envelope.v != PAIR_WIRE_VERSION {
        return Err(FrameError::Version(envelope.v));
    }
    serde_json::from_value(envelope.msg).map_err(|e| FrameError::Malformed(e.to_string()))
}

/// Send one message and flush it through the TLS layer.
pub(super) fn send<W: Write>(w: &mut W, msg: &PairMessage) -> Result<(), FrameError> {
    let bytes = encode(msg)?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

/// Reassembles frames from a socket whose read timeout is short, so the deadline and the
/// stop flag are checked between reads. Holds at most one frame plus one read chunk.
#[derive(Debug, Default)]
pub(super) struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    /// The next whole frame already buffered; refuses an oversized length at once.
    fn take(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let Some(head) = self.buf.get(..HEADER) else {
            return Ok(None);
        };
        let mut prefix = [0_u8; HEADER];
        prefix.copy_from_slice(head);
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap_or(usize::MAX);
        if len > MAX_FRAME {
            return Err(FrameError::TooLarge { len });
        }
        let end = len.saturating_add(HEADER);
        if self.buf.len() < end {
            return Ok(None);
        }
        let payload = self.buf.get(HEADER..end).map(<[u8]>::to_vec);
        self.buf.drain(..end);
        Ok(payload)
    }

    /// Read until one message arrives, `deadline` passes, or `stop` is set.
    pub(super) fn read<R: Read>(
        &mut self,
        r: &mut R,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> Result<PairMessage, FrameError> {
        let mut chunk = [0_u8; CHUNK];
        loop {
            if let Some(payload) = self.take()? {
                return decode(&payload);
            }
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(FrameError::Stopped);
            }
            if Instant::now() >= deadline {
                return Err(FrameError::Timeout);
            }
            match r.read(&mut chunk) {
                Ok(0) => return Err(FrameError::Closed),
                Ok(n) => self
                    .buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(e) if is_retry(&e) => {}
                Err(e) => return Err(FrameError::Io(e)),
            }
        }
    }
}

/// True for the errors a socket read timeout or a signal produces.
pub(super) fn is_retry(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}
