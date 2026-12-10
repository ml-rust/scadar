//! HTTPS client of the node under directory sign-in tests.

use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::config::{form_encode, pct_decode};
use crate::host::tls_files::provider;

type BoxResult<T> = Result<T, Box<dyn Error>>;

/// Reply of the node under test.
pub(crate) struct Reply {
    /// Status code.
    pub(crate) status: u16,
    /// Head text.
    pub(crate) head: String,
    /// Body text.
    pub(crate) body: String,
}

impl Reply {
    /// Values of `Set-Cookie` headers named `name`.
    pub(crate) fn cookie(&self, name: &str) -> Option<String> {
        self.head
            .lines()
            .filter_map(|l| l.strip_prefix("Set-Cookie: "))
            .filter_map(|c| c.split(';').next())
            .filter_map(|c| c.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_owned())
    }

    /// Value of header `name`.
    pub(crate) fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{}: ", name.to_ascii_lowercase());
        self.head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with(&prefix))
            .and_then(|l| l.get(prefix.len()..))
            .map(str::to_owned)
    }
}

/// HTTPS request to the node at `addr`, trusting `der`.
pub(crate) fn https(
    addr: SocketAddr,
    der: &CertificateDer<'static>,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> BoxResult<Reply> {
    let mut roots = RootCertStore::empty();
    roots.add(der.clone())?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sock = TcpStream::connect(addr)?;
    sock.set_read_timeout(Some(Duration::from_secs(20)))?;
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let mut tls = StreamOwned::new(conn, sock);
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body.unwrap_or_default());
    tls.write_all(req.as_bytes())?;
    let mut out = String::new();
    tls.read_to_string(&mut out)?;
    let (head, body) = out.split_once("\r\n\r\n").ok_or("no head")?;
    let status = head.split(' ').nth(1).ok_or("no status")?.parse::<u16>()?;
    Ok(Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

/// Query parameter `key` of a URL, decoded.
pub(crate) fn query_param(url: &str, key: &str) -> Option<String> {
    url.split_once('?')?
        .1
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| pct_decode(v))
}

/// Form-encode for building callback queries.
pub(crate) fn query(pairs: &[(&str, &str)]) -> String {
    form_encode(pairs)
}
