//! Blocking LDAPv3 connection: `ldaps://` or `ldap://` upgraded with StartTLS, every
//! read and write bounded by one deadline per exchange, messages capped at 1 MiB, and
//! response message ids checked. Referrals are never followed.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use super::ber::header;
use super::error::LdapError;
use super::proto::{
    Attribute, Response, bind_request, decode, search_request, starttls_request, unbind_request,
};
use crate::config::{Filter, LdapUrl};
use crate::host::ha_allow::resolve_within;
use crate::host::tls_files::provider;

/// Result code `success`.
const SUCCESS: u32 = 0;
/// Result code `sizeLimitExceeded`: more entries matched than the size limit.
const SIZE_LIMIT_EXCEEDED: u32 = 4;
/// Entries asked for: two, so an ambiguous filter is noticed.
const SIZE_LIMIT: i64 = 2;

fn unreachable(what: &str, e: &dyn std::fmt::Display) -> LdapError {
    LdapError::Unreachable(format!("{what}: {e}"))
}

/// Where and how to reach the directory.
#[derive(Debug, Clone)]
pub(crate) struct Directory {
    url: LdapUrl,
    starttls: bool,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

/// Entries of one search: at most two kept, and how many arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// DN and attributes of the first entries.
    pub(crate) entries: Vec<(String, Vec<Attribute>)>,
    /// Entries received in all.
    pub(crate) count: usize,
}

impl Directory {
    /// Directory at `url`, upgraded with StartTLS when `starttls`, trusting `ca` when given
    /// else the operating system's roots, with `timeout` for each whole exchange.
    ///
    /// # Errors
    ///
    /// A reason when no root certificate can be loaded or rustls refuses the setup.
    pub(crate) fn new(
        url: LdapUrl,
        starttls: bool,
        ca: Option<Vec<CertificateDer<'static>>>,
        timeout: Duration,
    ) -> Result<Self, String> {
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
            return Err("no trusted CA certificate: set auth.ldap.ca".to_owned());
        }
        let tls = ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("tls: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            url,
            starttls,
            tls: Arc::new(tls),
            timeout,
        })
    }

    /// Open an encrypted connection: TLS at once for `ldaps://`, else StartTLS first.
    ///
    /// # Errors
    ///
    /// [`LdapError::Unreachable`] for resolution, connect, TLS, or timeout failures;
    /// [`LdapError::StartTls`] when the directory refuses the upgrade.
    pub(crate) fn connect(&self) -> Result<Session, LdapError> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| LdapError::Unreachable("timeout overflow".to_owned()))?;
        if !self.url.ldaps && !self.starttls {
            return Err(LdapError::Unreachable(
                "plain ldap:// without starttls is refused".to_owned(),
            ));
        }
        let sock = connect(&self.url, deadline)?;
        let mut session = Session {
            stream: Stream::Plain(sock),
            next_id: 1,
            deadline,
        };
        if !self.url.ldaps {
            let id = session.send(&starttls_request(session.next_id))?;
            match session.receive(id)? {
                Response::Extended(SUCCESS) => {}
                Response::Extended(code) => return Err(LdapError::StartTls(code)),
                _ => return Err(LdapError::Protocol("reply to StartTLS".to_owned())),
            }
        }
        session.stream = match session.stream {
            Stream::Plain(sock) => {
                let name = ServerName::try_from(self.url.host.clone())
                    .map_err(|e| unreachable("host", &e))?;
                let conn = ClientConnection::new(Arc::clone(&self.tls), name)
                    .map_err(|e| unreachable("tls", &e))?;
                Stream::Tls(Box::new(StreamOwned::new(conn, sock)))
            }
            tls @ Stream::Tls(_) => tls,
        };
        Ok(session)
    }
}

fn remaining(deadline: Instant) -> Result<Duration, LdapError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| LdapError::Unreachable("timed out".to_owned()))
}

/// Resolve under the exchange deadline, so a hanging resolver cannot stall a sign-in.
fn connect(url: &LdapUrl, deadline: Instant) -> Result<TcpStream, LdapError> {
    let addrs = resolve_within(&url.authority(), remaining(deadline)?)
        .map_err(|e| unreachable("resolve", &e))?;
    let addrs: Vec<_> = addrs.into_iter().collect();
    let mut last = LdapError::Unreachable("resolve: no address".to_owned());
    for (tried, addr) in addrs.iter().enumerate() {
        // Share the time left among the addresses not yet tried, so one address that
        // never answers (an IPv6 loopback nobody listens on, say) cannot use it all.
        let left = u32::try_from(addrs.len().saturating_sub(tried)).unwrap_or(u32::MAX);
        let wait = remaining(deadline)? / left.max(1);
        match TcpStream::connect_timeout(addr, wait) {
            Ok(sock) => return Ok(sock),
            Err(e) => last = unreachable("connect", &e),
        }
    }
    Err(last)
}

/// Plain TCP before StartTLS, or TLS.
enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Stream {
    fn sock(&self) -> &TcpStream {
        match self {
            Self::Plain(sock) => sock,
            Self::Tls(tls) => &tls.sock,
        }
    }
}

/// One open, encrypted connection.
pub(crate) struct Session {
    stream: Stream,
    next_id: i32,
    deadline: Instant,
}

impl Session {
    /// Send `bytes` as message `next_id` and return that id. Both socket timeouts are set:
    /// the first write over TLS runs the handshake, which reads too.
    fn send(&mut self, bytes: &[u8]) -> Result<i32, LdapError> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        let left = remaining(self.deadline)?;
        let sock = self.stream.sock();
        sock.set_write_timeout(Some(left))
            .and_then(|()| sock.set_read_timeout(Some(left)))
            .map_err(|e| unreachable("socket", &e))?;
        let sent = match &mut self.stream {
            Stream::Plain(sock) => sock.write_all(bytes).and_then(|()| sock.flush()),
            Stream::Tls(tls) => tls.write_all(bytes).and_then(|()| tls.flush()),
        };
        sent.map_err(|e| unreachable("send", &e))?;
        Ok(id)
    }

    /// Fill `buf` before the deadline.
    fn read_full(&mut self, buf: &mut [u8]) -> Result<(), LdapError> {
        let mut filled = 0;
        while let Some(rest) = buf.get_mut(filled..).filter(|r| !r.is_empty()) {
            self.stream
                .sock()
                .set_read_timeout(Some(remaining(self.deadline)?))
                .map_err(|e| unreachable("socket", &e))?;
            let n = match &mut self.stream {
                Stream::Plain(sock) => sock.read(rest),
                Stream::Tls(tls) => tls.read(rest),
            };
            match n {
                Ok(0) => return Err(LdapError::Unreachable("connection closed".to_owned())),
                Ok(n) => filled = filled.saturating_add(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(unreachable("receive", &e)),
            }
        }
        Ok(())
    }

    /// Read one whole message, its size checked from the header before reading the rest.
    fn read_message(&mut self) -> Result<Zeroizing<Vec<u8>>, LdapError> {
        let mut head = Zeroizing::new(vec![0_u8; 2]);
        self.read_full(&mut head)?;
        let (head_len, content_len) = loop {
            if let Some(found) = header(&head)? {
                break found;
            }
            let at = head.len();
            head.push(0);
            self.read_full(head.get_mut(at..).unwrap_or_default())?;
        };
        let mut message = Zeroizing::new(vec![0_u8; head_len.saturating_add(content_len)]);
        let at = head.len();
        if let Some(start) = message.get_mut(..at) {
            start.copy_from_slice(&head);
        }
        self.read_full(message.get_mut(at..).unwrap_or_default())?;
        Ok(message)
    }

    /// The next response to message `id`. Id 0 is an unsolicited notice that the
    /// directory is closing the connection.
    fn receive(&mut self, id: i32) -> Result<Response, LdapError> {
        let message = self.read_message()?;
        match decode(&message)? {
            (0, _) => Err(LdapError::Disconnected),
            (got, response) if got == id => Ok(response),
            (got, _) => Err(LdapError::Protocol(format!(
                "reply to message {got}, expected {id}"
            ))),
        }
    }

    /// Simple bind as `dn` with `password`; returns the result code. An empty password is
    /// refused here so it can never become an unauthenticated bind.
    ///
    /// # Errors
    ///
    /// [`LdapError::EmptyPassword`], or an exchange failure.
    pub(crate) fn bind(&mut self, dn: &str, password: &[u8]) -> Result<u32, LdapError> {
        if password.is_empty() {
            return Err(LdapError::EmptyPassword);
        }
        let id = self.send(&bind_request(self.next_id, dn, password))?;
        match self.receive(id)? {
            Response::Bind(code) => Ok(code),
            _ => Err(LdapError::Protocol("reply to bind".to_owned())),
        }
    }

    /// Whole-subtree search of `base` for `filter` with a size limit of two, returning
    /// `attributes` of each entry. References are counted out, not followed. A size limit
    /// exceeded counts as at least two entries, even when the directory's own lower limit
    /// sent only one.
    ///
    /// # Errors
    ///
    /// [`LdapError::Search`] for any result but success or size limit exceeded, or an
    /// exchange failure.
    pub(crate) fn search(
        &mut self,
        base: &str,
        filter: &Filter,
        attributes: &[&str],
    ) -> Result<Found, LdapError> {
        let time_limit = i64::try_from(remaining(self.deadline)?.as_secs())
            .unwrap_or(i64::MAX)
            .max(1);
        let request = search_request(
            self.next_id,
            base,
            filter,
            SIZE_LIMIT,
            time_limit,
            attributes,
        );
        let id = self.send(&request)?;
        let mut found = Found {
            entries: Vec::new(),
            count: 0,
        };
        loop {
            match self.receive(id)? {
                Response::Entry { dn, attributes } => {
                    found.count = found.count.saturating_add(1);
                    if found.entries.len() < 2 {
                        found.entries.push((dn, attributes));
                    }
                }
                Response::Reference => {}
                Response::SearchDone(SUCCESS) => return Ok(found),
                Response::SearchDone(SIZE_LIMIT_EXCEEDED) => {
                    // More entries matched than were sent, whatever limit cut them off.
                    found.count = found.count.max(2);
                    return Ok(found);
                }
                Response::SearchDone(code) => return Err(LdapError::Search(code)),
                _ => return Err(LdapError::Protocol("reply to search".to_owned())),
            }
        }
    }

    /// Send an unbind and close; failures are ignored, as the work is done.
    pub(crate) fn unbind(mut self) {
        let request = unbind_request(self.next_id);
        let _ = self.send(&request);
        if let Stream::Tls(tls) = &mut self.stream {
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    }
}
