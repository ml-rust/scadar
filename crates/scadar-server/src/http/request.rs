use std::io::{BufRead, Read};

use super::error::ApiError;
use super::server::HttpLimits;

/// Most header fields accepted in one request.
pub(super) const MAX_HEADERS: usize = 64;

/// Parsed HTTP/1.x request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Request {
    /// Method token, such as `GET`.
    pub method: String,
    /// Path without the query.
    pub path: String,
    /// Raw query string without `?`.
    pub query: String,
    /// Header fields with lowercase names.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
    /// True when the request arrived over TLS; set by the server after parsing.
    pub secure: bool,
}

impl Request {
    /// First header value for a lowercase `name`.
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// First query parameter value for `key`, undecoded.
    pub(super) fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }
}

fn io_err(err: &std::io::Error) -> ApiError {
    ApiError::Io(err.to_string())
}

/// Read one CRLF or LF terminated line, charging it to the remaining head `budget`.
fn read_line<R: BufRead>(
    reader: &mut R,
    budget: &mut usize,
    limit: usize,
) -> Result<String, ApiError> {
    let mut buf = Vec::new();
    let cap = u64::try_from(budget.saturating_add(1)).unwrap_or(u64::MAX);
    let n = reader
        .by_ref()
        .take(cap)
        .read_until(b'\n', &mut buf)
        .map_err(|e| io_err(&e))?;
    if n == 0 {
        return Err(ApiError::Io("connection closed".into()));
    }
    if n > *budget {
        return Err(ApiError::HeaderTooLarge { limit });
    }
    if buf.last() != Some(&b'\n') {
        return Err(ApiError::BadRequest("truncated request head".into()));
    }
    *budget = budget.saturating_sub(n);
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(ApiError::BadRequest(
            "control character in request head".into(),
        ));
    }
    String::from_utf8(buf).map_err(|_| ApiError::BadRequest("request head is not UTF-8".into()))
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn parse_request_line(line: &str) -> Result<(String, String, String), ApiError> {
    let bad = || ApiError::BadRequest("malformed request line".into());
    let mut parts = line.split(' ');
    let method = parts.next().ok_or_else(bad)?;
    let target = parts.next().ok_or_else(bad)?;
    let version = parts.next().ok_or_else(bad)?;
    if parts.next().is_some() || !is_token(method) || !target.starts_with('/') {
        return Err(bad());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ApiError::BadRequest("unsupported HTTP version".into()));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    Ok((method.to_owned(), path.to_owned(), query.to_owned()))
}

fn parse_header(line: &str) -> Result<(String, String), ApiError> {
    if line.starts_with([' ', '\t']) {
        return Err(ApiError::BadRequest("folded header line".into()));
    }
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| ApiError::BadRequest("malformed header line".into()))?;
    if !is_token(name) {
        return Err(ApiError::BadRequest("invalid header name".into()));
    }
    Ok((name.to_ascii_lowercase(), value.trim().to_owned()))
}

fn content_length(headers: &[(String, String)], limits: &HttpLimits) -> Result<usize, ApiError> {
    if headers.iter().any(|(n, _)| n == "transfer-encoding") {
        return Err(ApiError::BadRequest(
            "transfer-encoding is not supported".into(),
        ));
    }
    let mut values = headers.iter().filter(|(n, _)| n == "content-length");
    let Some((_, first)) = values.next() else {
        return Ok(0);
    };
    if values.next().is_some() {
        return Err(ApiError::BadRequest("duplicate content-length".into()));
    }
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest("invalid content-length".into()));
    }
    let len = first
        .parse::<usize>()
        .map_err(|_| ApiError::PayloadTooLarge {
            limit: limits.max_body_bytes,
        })?;
    if len > limits.max_body_bytes {
        return Err(ApiError::PayloadTooLarge {
            limit: limits.max_body_bytes,
        });
    }
    Ok(len)
}

/// Read and validate one request within `limits`.
///
/// Returns [`ApiError::Io`] when the peer closed or timed out; send no response then.
pub(super) fn read_request<R: BufRead>(
    reader: &mut R,
    limits: &HttpLimits,
) -> Result<Request, ApiError> {
    let limit = limits.max_header_bytes;
    let mut budget = limit;
    let line = read_line(reader, &mut budget, limit)?;
    let (method, path, query) = parse_request_line(&line)?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader, &mut budget, limit)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ApiError::HeaderTooLarge { limit });
        }
        headers.push(parse_header(&line)?);
    }
    let len = content_length(&headers, limits)?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(|e| io_err(&e))?;
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
        secure: false,
    })
}
