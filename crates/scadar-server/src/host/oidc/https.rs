//! Small blocking HTTPS client for the identity provider: TLS 1.2 or 1.3 over rustls, one
//! request per connection, hard timeouts, a response size cap, and no redirects.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use super::error::OidcError;
use crate::config::HttpsUrl;
use crate::host::tls_files::provider;
use crate::http::parse_head;

/// Longest wait for one TCP connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest whole exchange: connect, handshake, request, and response.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest accepted response, head included.
pub(crate) const MAX_RESPONSE: usize = 1_024 * 1_024;

/// Status and body of one provider response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    /// HTTP status.
    pub(crate) status: u16,
    /// Body, de-chunked.
    pub(crate) body: Vec<u8>,
}

/// Client trusting either the configured CA certificates or the operating system store.
#[derive(Debug, Clone)]
pub(crate) struct HttpsClient {
    tls: Arc<ClientConfig>,
}

fn unreachable(what: &str, e: &dyn std::fmt::Display) -> OidcError {
    OidcError::Unreachable(format!("{what}: {e}"))
}

impl HttpsClient {
    /// Client trusting `ca` when given, else the operating system's root store.
    ///
    /// # Errors
    ///
    /// A reason when no root certificate can be loaded or rustls refuses the setup.
    pub(crate) fn new(ca: Option<Vec<CertificateDer<'static>>>) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        match ca {
            Some(certs) => {
                for cert in certs {
                    roots.add(cert).map_err(|e| format!("ca: {e}"))?;
                }
            }
            None => {
                let native = rustls_native_certs::load_native_certs();
                let _ = roots.add_parsable_certificates(native.certs);
            }
        }
        if roots.is_empty() {
            return Err("no trusted CA certificate: set auth.oidc.ca".to_owned());
        }
        let tls = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("tls: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self { tls: Arc::new(tls) })
    }

    /// `GET url`.
    pub(crate) fn get(&self, url: &HttpsUrl) -> Result<Reply, OidcError> {
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: scadar\r\nConnection: close\r\n\r\n",
            url.target,
            url.host_header()
        );
        self.exchange(url, head.as_bytes())
    }

    /// `POST url` with a form body and an optional `Authorization: Basic` credential.
    /// The request bytes are wiped after sending.
    pub(crate) fn post_form(
        &self,
        url: &HttpsUrl,
        body: &str,
        basic: Option<&str>,
    ) -> Result<Reply, OidcError> {
        let mut wire = Zeroizing::new(format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: scadar\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            url.target,
            url.host_header(),
            body.len()
        ));
        if let Some(basic) = basic {
            wire.push_str("Authorization: Basic ");
            wire.push_str(basic);
            wire.push_str("\r\n");
        }
        wire.push_str("\r\n");
        wire.push_str(body);
        self.exchange(url, wire.as_bytes())
    }

    fn exchange(&self, url: &HttpsUrl, request: &[u8]) -> Result<Reply, OidcError> {
        let deadline = Instant::now()
            .checked_add(TOTAL_TIMEOUT)
            .ok_or_else(|| OidcError::Unreachable("timeout overflow".to_owned()))?;
        let sock = connect(url, deadline)?;
        let name = ServerName::try_from(url.host.clone()).map_err(|e| unreachable("host", &e))?;
        let conn = ClientConnection::new(Arc::clone(&self.tls), name)
            .map_err(|e| unreachable("tls", &e))?;
        let mut tls = StreamOwned::new(conn, sock);
        tls.sock
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|e| unreachable("socket", &e))?;
        tls.write_all(request)
            .and_then(|()| tls.flush())
            .map_err(|e| unreachable("send", &e))?;
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 8_192];
        loop {
            tls.sock
                .set_read_timeout(Some(remaining(deadline)?))
                .map_err(|e| unreachable("socket", &e))?;
            match tls.read(&mut chunk) {
                Ok(0) => return framed(&raw)?.map_or_else(|| unframed(&raw), Ok),
                Ok(n) => {
                    raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
                    if raw.len() > MAX_RESPONSE {
                        return Err(OidcError::Unreachable("response exceeds 1 MiB".to_owned()));
                    }
                    if let Some(reply) = framed(&raw)? {
                        return Ok(reply);
                    }
                }
                // A peer closing without close_notify: only a fully framed reply counts.
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return framed(&raw)?
                        .ok_or_else(|| OidcError::Unreachable("truncated response".to_owned()));
                }
                Err(e) => return Err(unreachable("receive", &e)),
            }
        }
    }
}

fn remaining(deadline: Instant) -> Result<Duration, OidcError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| OidcError::Unreachable("timed out".to_owned()))
}

fn connect(url: &HttpsUrl, deadline: Instant) -> Result<TcpStream, OidcError> {
    let addrs = url
        .socket_authority()
        .to_socket_addrs()
        .map_err(|e| unreachable("resolve", &e))?;
    let addrs: Vec<_> = addrs.collect();
    let mut last = OidcError::Unreachable("resolve: no address".to_owned());
    for (tried, addr) in addrs.iter().enumerate() {
        // Share the time left among the addresses not yet tried, so one address that
        // never answers cannot use it all.
        let left = u32::try_from(addrs.len().saturating_sub(tried)).unwrap_or(u32::MAX);
        let wait = (remaining(deadline)? / left.max(1)).min(CONNECT_TIMEOUT);
        match TcpStream::connect_timeout(addr, wait) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = unreachable("connect", &e),
        }
    }
    Err(last)
}

/// Status, lowercase-named headers, and the body bytes received so far.
type Split<'a> = (u16, Vec<(String, String)>, &'a [u8]);

/// Status, headers, and body bytes once the head is complete.
fn split(raw: &[u8]) -> Result<Option<Split<'_>>, OidcError> {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = raw
        .get(..end)
        .and_then(|h| std::str::from_utf8(h).ok())
        .ok_or(OidcError::Malformed("response head"))?;
    let (status, headers) = parse_head(head).map_err(|_| OidcError::Malformed("response head"))?;
    Ok(Some((
        status,
        headers,
        raw.get(end.saturating_add(4)..).unwrap_or_default(),
    )))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// The reply once its `Content-Length` or chunked framing is complete.
fn framed(raw: &[u8]) -> Result<Option<Reply>, OidcError> {
    let Some((status, headers, body)) = split(raw)? else {
        return Ok(None);
    };
    if let Some(te) = header(&headers, "transfer-encoding") {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(OidcError::Malformed("transfer encoding"));
        }
        return Ok(dechunk(body)?.map(|body| Reply { status, body }));
    }
    let Some(length) = header(&headers, "content-length") else {
        return Ok(None);
    };
    let length = length
        .parse::<usize>()
        .map_err(|_| OidcError::Malformed("content length"))?;
    Ok(body.get(..length).map(|b| Reply {
        status,
        body: b.to_vec(),
    }))
}

/// A reply without framing, complete at a clean close. A reply that declared
/// `Content-Length` or chunked framing but closed before it was complete is truncated.
fn unframed(raw: &[u8]) -> Result<Reply, OidcError> {
    let (status, headers, body) = split(raw)?.ok_or(OidcError::Malformed("response head"))?;
    if header(&headers, "content-length").is_some()
        || header(&headers, "transfer-encoding").is_some()
    {
        return Err(OidcError::Unreachable("truncated response".to_owned()));
    }
    Ok(Reply {
        status,
        body: body.to_vec(),
    })
}

/// Decode a chunked body; `None` until the last chunk has arrived.
fn dechunk(mut rest: &[u8]) -> Result<Option<Vec<u8>>, OidcError> {
    let bad = OidcError::Malformed("chunked body");
    let mut out = Vec::new();
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = rest
            .get(..line_end)
            .and_then(|l| std::str::from_utf8(l).ok())
            .ok_or_else(|| bad.clone())?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| bad.clone())?;
        rest = rest.get(line_end.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            // Trailers are ignored; the body ends at the blank line.
            let done = rest.starts_with(b"\r\n") || rest.windows(4).any(|w| w == b"\r\n\r\n");
            return Ok(done.then_some(out));
        }
        let Some(data) = rest.get(..size) else {
            return Ok(None);
        };
        out.extend_from_slice(data);
        let after = rest.get(size..).unwrap_or_default();
        if after.len() < 2 {
            return Ok(None);
        }
        if !after.starts_with(b"\r\n") {
            return Err(bad);
        }
        rest = after.get(2..).unwrap_or_default();
    }
}
