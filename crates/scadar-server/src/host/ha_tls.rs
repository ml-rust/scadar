//! TLS 1.3 setup of the `mtls` pair link: certificate loading, client and server
//! configurations with mutual authentication, the peer name check, and a blocking stream.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, Connection, DigitallySignedStruct, DistinguishedName,
    RootCertStore, ServerConfig, SignatureScheme,
};
use thiserror::Error;

use super::ha_frame::is_retry;
use crate::config::read_secret_file;

/// Longest accepted certificate file.
const MAX_CERT_FILE: u64 = 1_024 * 1_024;

/// Why the pair TLS material could not be loaded or generated. Never carries key bytes.
#[derive(Debug, Error)]
pub enum PairTlsError {
    /// A certificate or key file could not be read.
    #[error("{path}: {reason}")]
    Read {
        /// File path.
        path: String,
        /// Why it failed.
        reason: String,
    },
    /// A file holds no usable PEM item of the expected kind.
    #[error("{path}: {reason}")]
    Pem {
        /// File path.
        path: String,
        /// What is missing or malformed.
        reason: String,
    },
    /// The peer certificate name is not a DNS name.
    #[error("peer name '{0}' is not a DNS name")]
    PeerName(String),
    /// The TLS library refused the configuration.
    #[error("tls configuration: {0}")]
    Config(String),
    /// Certificate generation failed.
    #[error("certificate generation: {0}")]
    Generate(String),
}

/// Certificate files with relative paths already resolved.
#[derive(Debug, Clone)]
pub(super) struct TlsPaths {
    /// Own chain, leaf first.
    pub(super) cert: PathBuf,
    /// Own private key.
    pub(super) key: PathBuf,
    /// CA certificates that sign the peer.
    pub(super) peer_ca: PathBuf,
}

/// Client and server sides of one node's pair link.
#[derive(Debug, Clone)]
pub(super) struct PairTls {
    /// Accepts only a peer certificate from `peer_ca` that names the peer.
    pub(super) server: Arc<ServerConfig>,
    /// Presents the own certificate and checks the peer's against `peer_ca` and the name.
    pub(super) client: Arc<ClientConfig>,
    /// Name the peer certificate must carry.
    pub(super) peer_name: ServerName<'static>,
}

fn pem_error(path: &Path, reason: impl ToString) -> PairTlsError {
    PairTlsError::Pem {
        path: path.display().to_string(),
        reason: reason.to_string(),
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, PairTlsError> {
    let err = |e: io::Error| PairTlsError::Read {
        path: path.display().to_string(),
        reason: e.to_string(),
    };
    let mut out = Vec::new();
    File::open(path)
        .map_err(err)?
        .take(MAX_CERT_FILE)
        .read_to_end(&mut out)
        .map_err(err)?;
    Ok(out)
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, PairTlsError> {
    let pem = read_bounded(path)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error(path, e))?;
    if certs.is_empty() {
        return Err(pem_error(path, "no CERTIFICATE item"));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, PairTlsError> {
    let pem = read_secret_file(path).map_err(|e| PairTlsError::Read {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    // The parse error names the PEM structure only, never key bytes.
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| pem_error(path, e))
}

/// The *ring* provider: pure Rust and assembly, no C toolchain. rustls marks it deprecated
/// for lacking post-quantum key exchange; the pair link is a private LAN link between two
/// nodes that share a CA, and X25519 with TLS 1.3 stays the key exchange.
#[expect(
    deprecated,
    reason = "ring has no post-quantum key exchange; see above"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn config_error(e: impl ToString) -> PairTlsError {
    PairTlsError::Config(e.to_string())
}

/// Load the files and build both TLS 1.3 configurations for a peer named `peer_name`.
pub(super) fn load(paths: &TlsPaths, peer_name: &str) -> Result<PairTls, PairTlsError> {
    let name = ServerName::try_from(peer_name.to_owned())
        .ok()
        .filter(|n| matches!(n, ServerName::DnsName(_)))
        .ok_or_else(|| PairTlsError::PeerName(peer_name.to_owned()))?;
    let chain = load_certs(&paths.cert)?;
    let key = load_key(&paths.key)?;
    let mut roots = RootCertStore::empty();
    for ca in load_certs(&paths.peer_ca)? {
        roots.add(ca).map_err(|e| pem_error(&paths.peer_ca, e))?;
    }
    let roots = Arc::new(roots);
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), provider())
        .build()
        .map_err(config_error)?;
    let verifier = Arc::new(PeerNameVerifier {
        inner,
        name: name.clone(),
    });
    let mut server = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain.clone(), key.clone_key())
        .map_err(config_error)?;
    server.send_tls13_tickets = 0;
    let mut client = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(config_error)?;
    client.resumption = rustls::client::Resumption::disabled();
    Ok(PairTls {
        server: Arc::new(server),
        client: Arc::new(client),
        peer_name: name,
    })
}

/// Chain check against `peer_ca`, then a name check of the leaf against the peer name.
#[derive(Debug)]
struct PeerNameVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    name: ServerName<'static>,
}

impl ClientCertVerifier for PeerNameVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?
            .verify_is_valid_for_subject_name(&self.name)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::NotValidForName))?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The TLS error inside `e`, if the failure came from the TLS layer rather than the socket.
pub(super) fn tls_cause(e: &io::Error) -> Option<String> {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .map(ToString::to_string)
}

/// Blocking TLS stream over a socket with a short read timeout.
pub(super) struct TlsStream {
    conn: Connection,
    sock: TcpStream,
}

impl TlsStream {
    /// Wrap a connection; nothing is exchanged yet.
    pub(super) fn new(conn: impl Into<Connection>, sock: TcpStream) -> Self {
        Self {
            conn: conn.into(),
            sock,
        }
    }

    /// Run the handshake until done, `deadline` passes, or `stop` is set.
    pub(super) fn handshake(
        &mut self,
        deadline: Instant,
        stop: Option<&AtomicBool>,
    ) -> io::Result<()> {
        while self.conn.is_handshaking() {
            if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "stopped during tls handshake",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tls handshake timed out",
                ));
            }
            match self.conn.complete_io(&mut self.sock) {
                Ok((0, 0)) if self.conn.wants_read() => {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(_) => {}
                Err(e) if is_retry(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Send close_notify, best effort.
    pub(super) fn close(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush();
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.conn.wants_write() {
            self.conn.complete_io(&mut self.sock)?;
        }
        while self.conn.wants_read() {
            if self.conn.complete_io(&mut self.sock)?.0 == 0 {
                break;
            }
        }
        self.conn.reader().read(buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.conn.writer().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.conn.writer().flush()?;
        while self.conn.wants_write() {
            self.conn.complete_io(&mut self.sock)?;
        }
        Ok(())
    }
}
