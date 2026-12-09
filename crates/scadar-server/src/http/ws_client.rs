//! Minimal blocking WebSocket client for the `/ws` live feed, used by external tools such
//! as `scadar-fat`. Client frames are masked as RFC 6455 requires; server pings are
//! answered with pongs so the session stays open.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use scadar_hmi::{BinaryDelta, decode_batch};

use super::base64;
use super::client::{
    ClientError, connect, deadline_after, io, is_token_text, parse_head, remaining,
};
use super::ws::{
    CLOSE_NORMAL, OP_BINARY, OP_CLOSE, OP_CONTINUATION, OP_PING, OP_PONG, OP_TEXT, accept_key,
    encode_frame,
};

/// Longest upgrade response head accepted, in bytes.
const MAX_UPGRADE_HEAD: usize = 8_192;
/// Largest server frame payload accepted, in bytes.
pub const MAX_SERVER_PAYLOAD: usize = 16 * 1_024 * 1_024;

/// One message from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    /// Binary payload: concatenated 13-byte deltas on the `scadar` feed.
    Binary(Vec<u8>),
    /// Text payload.
    Text(Vec<u8>),
    /// The server closed the session with this code, if it sent one.
    Close(Option<u16>),
}

/// Mask `payload` with `mask` into one FIN client frame with `opcode`.
#[must_use]
pub fn encode_masked_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let plain = encode_frame(opcode, payload);
    let head_len = plain.len().saturating_sub(payload.len());
    let mut out = Vec::with_capacity(plain.len().saturating_add(4));
    out.extend_from_slice(plain.get(..head_len).unwrap_or_default());
    if let Some(len_byte) = out.get_mut(1) {
        *len_byte |= 0x80;
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, k)| b ^ k));
    out
}

/// Parse one unmasked server frame from the front of `buf`.
///
/// Returns opcode, payload, and bytes consumed, or `None` when more bytes are needed.
///
/// # Errors
///
/// [`ClientError::Protocol`] for reserved bits, a masked or fragmented frame, or a payload
/// above [`MAX_SERVER_PAYLOAD`].
pub fn parse_server_frame(buf: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, ClientError> {
    let (Some(&b0), Some(&b1)) = (buf.first(), buf.get(1)) else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(ClientError::Protocol("reserved bits set"));
    }
    if b1 & 0x80 != 0 {
        return Err(ClientError::Protocol("masked server frame"));
    }
    if b0 & 0x80 == 0 {
        return Err(ClientError::Protocol("fragmented server frame"));
    }
    let (len_bytes, at): (Option<&[u8]>, usize) = match b1 & 0x7f {
        126 => (buf.get(2..4), 4),
        127 => (buf.get(2..10), 10),
        _ => (Some(&[][..]), 2),
    };
    let Some(len_bytes) = len_bytes else {
        return Ok(None);
    };
    let len = if at == 2 {
        u64::from(b1 & 0x7f)
    } else {
        len_bytes
            .iter()
            .fold(0_u64, |acc, &x| (acc << 8) | u64::from(x))
    };
    let len = usize::try_from(len)
        .ok()
        .filter(|l| *l <= MAX_SERVER_PAYLOAD)
        .ok_or(ClientError::Protocol("server frame too large"))?;
    let end = at.saturating_add(len);
    let Some(payload) = buf.get(at..end) else {
        return Ok(None);
    };
    Ok(Some((b0 & 0x0f, payload.to_vec(), end)))
}

/// Decode a binary feed payload into its 13-byte deltas.
///
/// # Errors
///
/// [`ClientError::Protocol`] when the payload is not a whole number of valid deltas.
pub fn decode_deltas(payload: &[u8]) -> Result<Vec<BinaryDelta>, ClientError> {
    decode_batch(payload).map_err(|_| ClientError::Protocol("invalid delta payload"))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], ClientError> {
    let mut buf = [0_u8; N];
    getrandom::fill(&mut buf).map_err(|e| ClientError::Io(format!("random: {e}")))?;
    Ok(buf)
}

/// An open WebSocket session.
#[derive(Debug)]
pub struct WsClient {
    stream: TcpStream,
    buf: Vec<u8>,
    closed: bool,
}

impl WsClient {
    /// Upgrade `GET path` on `authority` (`HOST:PORT`), sending `bearer` as
    /// `Authorization: Bearer`. The whole handshake runs under `timeout`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on an unsafe path or token, a socket failure or timeout, a refused
    /// upgrade, or a wrong `Sec-WebSocket-Accept`.
    pub fn connect(
        authority: &str,
        path: &str,
        bearer: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        if !is_token_text(path) {
            return Err(ClientError::InvalidRequest("path"));
        }
        if bearer.is_some_and(|t| !is_token_text(t)) {
            return Err(ClientError::InvalidRequest("bearer token"));
        }
        let deadline = deadline_after(timeout)?;
        let mut stream = connect(authority, deadline)?;
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|e| io(&e))?;
        let key = base64::encode(&random_bytes::<16>()?);
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
        );
        if let Some(token) = bearer {
            req.push_str("Authorization: Bearer ");
            req.push_str(token);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).map_err(|e| io(&e))?;
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 1_024];
        let split = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if raw.len() > MAX_UPGRADE_HEAD {
                return Err(ClientError::TooLarge {
                    limit: MAX_UPGRADE_HEAD,
                });
            }
            stream
                .set_read_timeout(Some(remaining(deadline)?))
                .map_err(|e| io(&e))?;
            let n = stream.read(&mut chunk).map_err(|e| io(&e))?;
            if n == 0 {
                return Err(ClientError::Malformed("connection closed during upgrade"));
            }
            raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
        };
        let head = raw
            .get(..split)
            .and_then(|h| std::str::from_utf8(h).ok())
            .ok_or(ClientError::Malformed("head is not UTF-8"))?;
        let (status, headers) = parse_head(head)?;
        if status != 101 {
            return Err(ClientError::Upgrade(format!("status {status}")));
        }
        let expected = accept_key(&key);
        let accepted = headers
            .iter()
            .any(|(n, v)| n == "sec-websocket-accept" && *v == expected);
        if !accepted {
            return Err(ClientError::Upgrade(
                "wrong sec-websocket-accept".to_owned(),
            ));
        }
        let buf = raw
            .get(split.saturating_add(4)..)
            .unwrap_or_default()
            .to_vec();
        Ok(Self {
            stream,
            buf,
            closed: false,
        })
    }

    fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), ClientError> {
        let frame = encode_masked_frame(opcode, payload, random_bytes::<4>()?);
        self.stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| io(&e))?;
        self.stream.write_all(&frame).map_err(|e| io(&e))
    }

    /// Next data or close message within `timeout`; `Ok(None)` when none arrived in time.
    ///
    /// Pings are answered with pongs and pongs are skipped. A server close is echoed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] on a socket failure, a protocol violation, or a closed session.
    pub fn next_message(&mut self, timeout: Duration) -> Result<Option<WsMessage>, ClientError> {
        let deadline = deadline_after(timeout)?;
        let mut chunk = [0_u8; 4_096];
        loop {
            if let Some((opcode, payload, used)) = parse_server_frame(&self.buf)? {
                self.buf.drain(..used.min(self.buf.len()));
                match opcode {
                    OP_BINARY => return Ok(Some(WsMessage::Binary(payload))),
                    OP_TEXT => return Ok(Some(WsMessage::Text(payload))),
                    OP_PING => self.send(OP_PONG, &payload)?,
                    OP_PONG => {}
                    OP_CLOSE => {
                        let code = match payload.as_slice() {
                            [hi, lo, ..] => Some(u16::from_be_bytes([*hi, *lo])),
                            _ => None,
                        };
                        if !self.closed {
                            self.closed = true;
                            let _ = self.send(OP_CLOSE, &CLOSE_NORMAL.to_be_bytes());
                        }
                        return Ok(Some(WsMessage::Close(code)));
                    }
                    OP_CONTINUATION => {
                        return Err(ClientError::Protocol("unexpected continuation"));
                    }
                    _ => return Err(ClientError::Protocol("reserved opcode")),
                }
                continue;
            }
            if self.closed {
                return Err(ClientError::Io("session closed".to_owned()));
            }
            let Some(left) = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
            else {
                return Ok(None);
            };
            self.stream
                .set_read_timeout(Some(left))
                .map_err(|e| io(&e))?;
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    self.closed = true;
                    return Err(ClientError::Io("connection closed".to_owned()));
                }
                Ok(n) => self
                    .buf
                    .extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(io(&e)),
            }
        }
    }

    /// Send a normal-closure frame and drop the connection.
    pub fn close(mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.send(OP_CLOSE, &CLOSE_NORMAL.to_be_bytes());
        }
    }
}
