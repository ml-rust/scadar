use std::io::{self, Write};

use serde::Serialize;

use super::error::ApiError;

/// JSON content type.
pub(super) const JSON: &str = "application/json";
/// Plain text content type.
pub(super) const TEXT: &str = "text/plain; charset=utf-8";
/// HTML content type.
pub(super) const HTML: &str = "text/html; charset=utf-8";
/// Prometheus text exposition content type.
pub(super) const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";
/// JSON lines content type.
pub(super) const NDJSON: &str = "application/x-ndjson";

/// Sent on every response over TLS: browsers then refuse clear text for a year.
pub(super) const HSTS: (&str, &str) = ("Strict-Transport-Security", "max-age=31536000");

/// Headers sent on every response.
const SECURITY_HEADERS: [(&str, &str); 3] = [
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
];

/// Buffered HTTP/1.1 response, always sent with `Connection: close`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Response {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    no_store: bool,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl Response {
    /// Response with a body.
    pub(super) fn new(
        status: (u16, &'static str),
        content_type: &'static str,
        body: Vec<u8>,
    ) -> Self {
        Self {
            status: status.0,
            reason: status.1,
            content_type,
            headers: Vec::new(),
            body,
            no_store: false,
        }
    }

    /// `200 OK` with a body.
    pub(super) fn ok(content_type: &'static str, body: Vec<u8>) -> Self {
        Self::new((200, "OK"), content_type, body)
    }

    /// JSON body; a serialization failure becomes a 500.
    pub(super) fn json<T: Serialize>(status: (u16, &'static str), value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self::new(status, JSON, body),
            Err(_) => Self::new(
                (500, "Internal Server Error"),
                TEXT,
                b"encode failed".to_vec(),
            ),
        }
    }

    /// Error response with a JSON `{"error": ...}` body.
    pub(super) fn error(err: &ApiError) -> Self {
        let message = err.to_string();
        let resp = Self::json(err.status(), &ErrorBody { error: &message });
        if matches!(err, ApiError::Unauthorized) {
            resp.with_header("WWW-Authenticate", "Bearer".into())
        } else {
            resp
        }
    }

    /// Add a header.
    pub(super) fn with_header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Mark the response `Cache-Control: no-store`.
    pub(super) fn no_store(mut self) -> Self {
        self.no_store = true;
        self
    }

    /// Status code.
    #[cfg(test)]
    pub(super) const fn status(&self) -> u16 {
        self.status
    }

    /// Body bytes.
    #[cfg(test)]
    pub(super) fn body(&self) -> &[u8] {
        &self.body
    }

    /// Value of an extra header set on this response.
    #[cfg(test)]
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Serialize status line, headers, and body.
    pub(super) fn write_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\n",
            self.status, self.reason, self.content_type
        );
        // A `304` must not claim a length other than the full representation's, so it
        // carries none; `Connection: close` still frames it.
        if self.status != 304 {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("Connection: close\r\n");
        push_security_headers(&mut head);
        if self.no_store {
            head.push_str("Cache-Control: no-store\r\n");
        }
        for (name, value) in &self.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        out.write_all(head.as_bytes())?;
        out.write_all(&self.body)?;
        out.flush()
    }
}

/// Write the security headers into a raw head, such as a `101` upgrade.
pub(super) fn push_security_headers(head: &mut String) {
    for (name, value) in SECURITY_HEADERS {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
}
