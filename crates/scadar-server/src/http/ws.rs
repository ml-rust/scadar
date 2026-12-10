use std::io::{BufReader, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use scadar_core::{Permission, VtqSample};
use scadar_hmi::{BinaryDelta, encode_batch};
use sha1::{Digest, Sha1};
use thiserror::Error;

use super::auth::{self, TokenSource};
use super::base64;
use super::error::ApiError;
use super::request::Request;
use super::response::{HSTS, push_security_headers};
use super::state::ApiBackend;
use super::stream::HttpStream;
use super::ws_alarms::AlarmWatch;

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Largest client frame payload accepted, in bytes.
pub const MAX_CLIENT_PAYLOAD: usize = 4_096;
const MAX_FRAME_HEAD: usize = 14;
const POLL: Duration = Duration::from_millis(50);

pub(super) const OP_CONTINUATION: u8 = 0x0;
pub(super) const OP_TEXT: u8 = 0x1;
pub(super) const OP_BINARY: u8 = 0x2;
pub(super) const OP_CLOSE: u8 = 0x8;
pub(super) const OP_PING: u8 = 0x9;
pub(super) const OP_PONG: u8 = 0xA;

/// Close code: normal closure.
pub(super) const CLOSE_NORMAL: u16 = 1000;
/// Close code: server going away.
pub(super) const CLOSE_GOING_AWAY: u16 = 1001;
/// Close code: protocol error.
pub(super) const CLOSE_PROTOCOL: u16 = 1002;
/// Close code: policy violation, used when the feed dropped a slow client.
pub(super) const CLOSE_POLICY: u16 = 1008;
/// Close code: message too big.
pub(super) const CLOSE_TOO_BIG: u16 = 1009;

/// Client frame protocol violations.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub(super) enum WsError {
    /// Client frames must be masked.
    #[error("unmasked client frame")]
    Unmasked,
    /// Reserved bits or opcode set.
    #[error("reserved bits or opcode")]
    Reserved,
    /// Control frame fragmented, longer than 125 bytes, or a 1-byte close.
    #[error("invalid control frame")]
    BadControl,
    /// Payload exceeds [`MAX_CLIENT_PAYLOAD`].
    #[error("frame too large")]
    TooLarge,
}

impl WsError {
    const fn close_code(self) -> u16 {
        match self {
            Self::TooLarge => CLOSE_TOO_BIG,
            Self::Unmasked | Self::Reserved | Self::BadControl => CLOSE_PROTOCOL,
        }
    }
}

/// Decoded client frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClientFrame {
    /// Ping with its payload.
    Ping(Vec<u8>),
    /// Close with an optional status code.
    Close(Option<u16>),
    /// Text, binary, continuation, or pong; ignored.
    Ignored,
}

/// `Sec-WebSocket-Accept` for a client key.
pub(super) fn accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(GUID.as_bytes());
    base64::encode(hasher.finalize().as_slice())
}

fn has_token(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

/// Validate an upgrade request, authenticate it, and subscribe; returns the accept key and feed.
pub(super) fn prepare(
    backend: &dyn ApiBackend,
    req: &Request,
) -> Result<(String, Receiver<Vec<VtqSample>>), ApiError> {
    if req.method != "GET" {
        return Err(ApiError::MethodNotAllowed);
    }
    let bad = |m: &str| ApiError::BadRequest(m.to_owned());
    if !has_token(req.header("upgrade"), "websocket")
        || !has_token(req.header("connection"), "upgrade")
    {
        return Err(bad("websocket upgrade required"));
    }
    if req.header("sec-websocket-version") != Some("13") {
        return Err(bad("sec-websocket-version must be 13"));
    }
    let key = req
        .header("sec-websocket-key")
        .ok_or_else(|| bad("missing sec-websocket-key"))?;
    if key.len() != 24 || !key.ends_with("==") {
        return Err(bad("invalid sec-websocket-key"));
    }
    if let Some(origin) = req.header("origin") {
        let host = req.header("host").unwrap_or_default();
        let same = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            == Some(host);
        if !same {
            return Err(ApiError::Forbidden("cross-origin websocket".into()));
        }
    }
    auth::require(
        backend,
        req,
        TokenSource::WithQuery,
        Permission::ViewTelemetry,
    )?;
    let feed = backend
        .subscribe()
        .ok_or_else(|| ApiError::Unavailable("subscriber limit reached".into()))?;
    Ok((accept_key(key), feed))
}

/// `101 Switching Protocols` head; `hsts` adds `Strict-Transport-Security` for TLS.
pub(super) fn upgrade_head(accept: &str, hsts: bool) -> String {
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    push_security_headers(&mut head);
    if hsts {
        head.push_str(HSTS.0);
        head.push_str(": ");
        head.push_str(HSTS.1);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head
}

/// Unmasked server frame with FIN set.
pub(super) fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len().saturating_add(10));
    out.push(0x80 | (opcode & 0x0f));
    match u8::try_from(payload.len()) {
        Ok(len) if len <= 125 => out.push(len),
        _ => match u16::try_from(payload.len()) {
            Ok(len) => {
                out.push(126);
                out.extend_from_slice(&len.to_be_bytes());
            }
            Err(_) => {
                out.push(127);
                let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
                out.extend_from_slice(&len.to_be_bytes());
            }
        },
    }
    out.extend_from_slice(payload);
    out
}

/// Close frame carrying `code`.
pub(super) fn close_frame(code: u16) -> Vec<u8> {
    encode_frame(OP_CLOSE, &code.to_be_bytes())
}

fn be_len(bytes: Option<&[u8]>) -> Option<u64> {
    bytes.map(|b| b.iter().fold(0_u64, |acc, &x| (acc << 8) | u64::from(x)))
}

/// Parse one masked client frame from the front of `buf`.
///
/// Returns the frame and the bytes consumed, or `None` when more bytes are needed.
pub(super) fn parse_frame(buf: &[u8]) -> Result<Option<(ClientFrame, usize)>, WsError> {
    let (Some(&b0), Some(&b1)) = (buf.first(), buf.get(1)) else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(WsError::Reserved);
    }
    if b1 & 0x80 == 0 {
        return Err(WsError::Unmasked);
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0f;
    let (len, mut at): (Option<u64>, usize) = match b1 & 0x7f {
        126 => (be_len(buf.get(2..4)), 4),
        127 => (be_len(buf.get(2..10)), 10),
        n => (Some(u64::from(n)), 2),
    };
    let Some(len) = len else {
        return Ok(None);
    };
    let is_control = opcode & 0x08 != 0;
    if is_control && (!fin || len > 125) {
        return Err(WsError::BadControl);
    }
    let len = usize::try_from(len).map_err(|_| WsError::TooLarge)?;
    if len > MAX_CLIENT_PAYLOAD {
        return Err(WsError::TooLarge);
    }
    let Some(mask) = buf.get(at..at.saturating_add(4)) else {
        return Ok(None);
    };
    at = at.saturating_add(4);
    let end = at.saturating_add(len);
    let Some(masked) = buf.get(at..end) else {
        return Ok(None);
    };
    let payload: Vec<u8> = masked
        .iter()
        .zip(mask.iter().cycle())
        .map(|(b, k)| b ^ k)
        .collect();
    let frame = match opcode {
        OP_PING => ClientFrame::Ping(payload),
        OP_CLOSE => match payload.as_slice() {
            [] => ClientFrame::Close(None),
            [_] => return Err(WsError::BadControl),
            [hi, lo, ..] => ClientFrame::Close(Some(u16::from_be_bytes([*hi, *lo]))),
        },
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_PONG => ClientFrame::Ignored,
        _ => return Err(WsError::Reserved),
    };
    Ok(Some((frame, end)))
}

/// Concatenated 13-byte deltas for a batch; non-finite values are skipped.
pub(super) fn delta_payload(batch: &[VtqSample]) -> Vec<u8> {
    let deltas: Vec<BinaryDelta> = batch
        .iter()
        .filter_map(|s| BinaryDelta::from_vtq(s).ok())
        .collect();
    encode_batch(&deltas)
}

/// Session loop control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Continue,
    Done,
}

fn send<W: Write>(out: &mut W, frame: &[u8]) -> Next {
    match out.write_all(frame).and_then(|()| out.flush()) {
        Ok(()) => Next::Continue,
        Err(_) => Next::Done,
    }
}

fn pump_feed<W: Write>(out: &mut W, feed: &Receiver<Vec<VtqSample>>) -> Next {
    loop {
        match feed.try_recv() {
            Ok(batch) => {
                let payload = delta_payload(&batch);
                if !payload.is_empty()
                    && send(out, &encode_frame(OP_BINARY, &payload)) == Next::Done
                {
                    return Next::Done;
                }
            }
            Err(TryRecvError::Empty) => return Next::Continue,
            Err(TryRecvError::Disconnected) => {
                send(out, &close_frame(CLOSE_POLICY));
                return Next::Done;
            }
        }
    }
}

/// Close code to echo: the peer's when RFC 6455 allows it on the wire, else normal closure.
const fn echo_code(code: Option<u16>) -> u16 {
    match code {
        Some(c @ (1000..=1003 | 1007..=1011 | 3000..=4999)) => c,
        _ => CLOSE_NORMAL,
    }
}

fn handle_frames<W: Write>(out: &mut W, buf: &mut Vec<u8>, last_rx: &mut Instant) -> Next {
    loop {
        match parse_frame(buf) {
            Ok(None) => return Next::Continue,
            Ok(Some((frame, used))) => {
                buf.drain(..used.min(buf.len()));
                *last_rx = Instant::now();
                match frame {
                    ClientFrame::Ping(payload) => {
                        if send(out, &encode_frame(OP_PONG, &payload)) == Next::Done {
                            return Next::Done;
                        }
                    }
                    ClientFrame::Close(code) => {
                        send(out, &close_frame(echo_code(code)));
                        return Next::Done;
                    }
                    ClientFrame::Ignored => {}
                }
            }
            Err(err) => {
                send(out, &close_frame(err.close_code()));
                return Next::Done;
            }
        }
    }
}

/// Ping on schedule; `Done` after closing a peer silent for two intervals.
fn keepalive<W: Write>(
    out: &mut W,
    ping: Duration,
    last_rx: Instant,
    next_ping: &mut Instant,
) -> Next {
    let now = Instant::now();
    if now.saturating_duration_since(last_rx) >= ping.saturating_mul(2) {
        send(out, &close_frame(CLOSE_GOING_AWAY));
        return Next::Done;
    }
    if now >= *next_ping {
        *next_ping = now.checked_add(ping).unwrap_or(now);
        return send(out, &encode_frame(OP_PING, &[]));
    }
    Next::Continue
}

/// Run an upgraded session until close, error, a dropped feed, silence, or `stop`.
///
/// Sends the current snapshot first, then one binary frame per feed batch, and a ping
/// every `ping`; closes with 1001 when no client frame arrives within two intervals.
/// With `alarms` set, also sends a text notice on each alarm list change.
///
/// Frames go out through `reader.get_mut()`, so one stream serves both directions.
pub(super) fn serve(
    reader: &mut BufReader<HttpStream>,
    backend: &dyn ApiBackend,
    feed: &Receiver<Vec<VtqSample>>,
    ping: Duration,
    stop: &AtomicBool,
    mut alarms: Option<AlarmWatch>,
) {
    if reader.get_ref().set_read_timeout(POLL).is_err() {
        return;
    }
    let snapshot = delta_payload(&backend.snapshot());
    if !snapshot.is_empty()
        && send(reader.get_mut(), &encode_frame(OP_BINARY, &snapshot)) == Next::Done
    {
        return;
    }
    let mut buf = Vec::with_capacity(MAX_CLIENT_PAYLOAD.saturating_add(MAX_FRAME_HEAD));
    let mut chunk = [0_u8; 1_024];
    let mut last_rx = Instant::now();
    let mut next_ping = last_rx.checked_add(ping).unwrap_or(last_rx);
    loop {
        if stop.load(Ordering::Relaxed) {
            send(reader.get_mut(), &close_frame(CLOSE_GOING_AWAY));
            return;
        }
        let notice = alarms.as_mut().and_then(|w| w.due(backend));
        if pump_feed(reader.get_mut(), feed) == Next::Done
            || notice.is_some_and(|f| send(reader.get_mut(), &f) == Next::Done)
            || keepalive(reader.get_mut(), ping, last_rx, &mut next_ping) == Next::Done
        {
            return;
        }
        match reader.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if handle_frames(reader.get_mut(), &mut buf, &mut last_rx) == Next::Done {
                    return;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}
