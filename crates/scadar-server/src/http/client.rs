//! Minimal blocking HTTP/1.1 client over `std::net::TcpStream`, used by the HA peer poll and
//! by external tools such as `scadar-fat`. One request per connection; the whole exchange
//! runs under one deadline.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use thiserror::Error;

/// Most header fields read from one response.
const MAX_RESPONSE_HEADERS: usize = 32;

/// Failure of one client exchange.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The authority did not resolve to any address.
    #[error("cannot resolve '{authority}': {reason}")]
    Resolve {
        /// `HOST:PORT` requested.
        authority: String,
        /// Resolver detail.
        reason: String,
    },
    /// Connect, write, or read failed or timed out.
    #[error("io: {0}")]
    Io(String),
    /// The response is longer than allowed.
    #[error("response exceeds {limit} bytes")]
    TooLarge {
        /// Byte limit.
        limit: usize,
    },
    /// The response is not well-formed HTTP/1.x.
    #[error("malformed response: {0}")]
    Malformed(&'static str),
    /// The request would put a control character or space where none is allowed.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    /// The server refused a WebSocket upgrade.
    #[error("websocket upgrade refused: {0}")]
    Upgrade(String),
    /// A WebSocket frame from the server broke RFC 6455.
    #[error("websocket protocol: {0}")]
    Protocol(&'static str),
}

/// Status, lowercase-named headers, and body of one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientResponse {
    /// Status code.
    pub status: u16,
    /// Header fields with lowercase names.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl ClientResponse {
    /// First value of header `name`, compared case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One request for [`send_request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientRequest<'a> {
    /// Method, such as `GET` or `POST`.
    pub method: &'a str,
    /// Origin-form target with optional query, such as `/api/audit?from=0`.
    pub path: &'a str,
    /// Session token sent as `Authorization: Bearer`; never logged.
    pub bearer: Option<&'a str>,
    /// Body sent as `application/json` with a `Content-Length`.
    pub json_body: Option<&'a [u8]>,
}

impl<'a> ClientRequest<'a> {
    /// `GET path` without a session.
    #[must_use]
    pub const fn get(path: &'a str) -> Self {
        Self {
            method: "GET",
            path,
            bearer: None,
            json_body: None,
        }
    }
}

pub(super) fn io(e: &std::io::Error) -> ClientError {
    ClientError::Io(e.to_string())
}

/// Open a TCP connection to `authority` before `deadline`.
pub(super) fn connect(authority: &str, deadline: Instant) -> Result<TcpStream, ClientError> {
    let addrs = authority
        .to_socket_addrs()
        .map_err(|e| ClientError::Resolve {
            authority: authority.to_owned(),
            reason: e.to_string(),
        })?;
    let mut last = ClientError::Resolve {
        authority: authority.to_owned(),
        reason: "no address".to_owned(),
    };
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, remaining(deadline)?) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = io(&e),
        }
    }
    Err(last)
}

/// Time left before `deadline`; an elapsed deadline is a timeout error.
pub(super) fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| ClientError::Io("deadline elapsed".to_owned()))
}

/// `Instant::now() + timeout`, refusing an overflow.
pub(super) fn deadline_after(timeout: Duration) -> Result<Instant, ClientError> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| ClientError::Io("timeout overflow".to_owned()))
}

/// True when `text` is safe inside a request line or header value.
pub(super) fn is_token_text(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic())
}

/// `GET path` from `authority` (`HOST:PORT`) with `Connection: close`.
///
/// # Errors
///
/// [`ClientError`] on resolution, socket, timeout, size, or framing failure.
pub(crate) fn get(
    authority: &str,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<ClientResponse, ClientError> {
    send_request(authority, &ClientRequest::get(path), timeout, max_bytes)
}

/// Send `request` to `authority` (`HOST:PORT`) with `Connection: close` and read the reply.
///
/// Connect, write, and the whole read share one `timeout`; a response longer than
/// `max_bytes` is refused. Chunked replies are refused; the `scadar` API never sends them.
///
/// # Errors
///
/// [`ClientError`] on an unsafe method, path, or token, and on resolution, socket,
/// timeout, size, or framing failure.
pub fn send_request(
    authority: &str,
    request: &ClientRequest<'_>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<ClientResponse, ClientError> {
    if !is_token_text(request.method) || !is_token_text(request.path) {
        return Err(ClientError::InvalidRequest("method or path"));
    }
    if request.bearer.is_some_and(|t| !is_token_text(t)) {
        return Err(ClientError::InvalidRequest("bearer token"));
    }
    let deadline = deadline_after(timeout)?;
    let mut stream = connect(authority, deadline)?;
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| io(&e))?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nConnection: close\r\n",
        request.method, request.path
    );
    if let Some(token) = request.bearer {
        head.push_str("Authorization: Bearer ");
        head.push_str(token);
        head.push_str("\r\n");
    }
    if let Some(body) = request.json_body {
        let _ = write!(
            head,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    head.push_str("\r\n");
    let mut wire = head.into_bytes();
    wire.extend_from_slice(request.json_body.unwrap_or_default());
    stream.write_all(&wire).map_err(|e| io(&e))?;
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4_096];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| io(&e))?;
        let n = stream.read(&mut chunk).map_err(|e| io(&e))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if raw.len() > max_bytes {
            return Err(ClientError::TooLarge { limit: max_bytes });
        }
    }
    parse(&raw)
}

/// Split a response head into status and lowercase-named headers.
pub(super) fn parse_head(head: &str) -> Result<(u16, Vec<(String, String)>), ClientError> {
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split(' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(ClientError::Malformed("bad status line"));
    }
    let status = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or(ClientError::Malformed("bad status code"))?;
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_RESPONSE_HEADERS {
            return Err(ClientError::Malformed("too many headers"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(ClientError::Malformed("bad header line"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok((status, headers))
}

/// Split a complete `Connection: close` response into status, headers, and body.
pub(crate) fn parse(raw: &[u8]) -> Result<ClientResponse, ClientError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ClientError::Malformed("no end of head"))?;
    let head = raw
        .get(..split)
        .and_then(|h| std::str::from_utf8(h).ok())
        .ok_or(ClientError::Malformed("head is not UTF-8"))?;
    let body = raw.get(split.saturating_add(4)..).unwrap_or_default();
    let (status, headers) = parse_head(head)?;
    let response = ClientResponse {
        status,
        headers,
        body: body.to_vec(),
    };
    if response.header("transfer-encoding").is_some() {
        return Err(ClientError::Malformed("transfer-encoding is not supported"));
    }
    if let Some(length) = response.header("content-length") {
        let length = length
            .parse::<usize>()
            .map_err(|_| ClientError::Malformed("bad content-length"))?;
        if length != response.body.len() {
            return Err(ClientError::Malformed(
                "body length differs from content-length",
            ));
        }
    }
    Ok(response)
}
