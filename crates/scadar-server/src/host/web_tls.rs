//! HTTPS for the web API, WebSocket feed, and operator screens: server configuration from
//! `http.tls`, and the certificate expiry watch.

use std::path::Path;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, PoisonError};

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use scadar_core::CertEntry;
use thiserror::Error;

use super::cert_validity::not_after_ms;
use super::health::HealthState;
use super::tls_files::{TlsFileError, load_certs, load_key, provider};
use crate::engine::EngineInput;

/// Certificate id in expiry security events.
pub(super) const CERT_ID: &str = "http.tls";
/// A leaf expiring within this many days raises a warning.
pub(super) const EXPIRY_WARN_DAYS: i64 = 30;
/// Milliseconds in a day; the expiry is re-checked this often.
const DAY_MS: i64 = 86_400_000;
/// ALPN protocol offered to browsers.
const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Why the HTTPS certificate or key could not be used. Never carries key bytes.
#[derive(Debug, Error)]
pub enum WebTlsError {
    /// A certificate or key file could not be read, or the key file is readable by others.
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
    /// The leaf certificate's validity could not be read.
    #[error("{0}: leaf certificate validity is unreadable")]
    Validity(String),
    /// The TLS library refused the certificate and key.
    #[error("tls configuration: {0}")]
    Config(String),
}

impl From<TlsFileError> for WebTlsError {
    fn from(e: TlsFileError) -> Self {
        match e {
            TlsFileError::Read { path, reason } => Self::Read { path, reason },
            TlsFileError::Pem { path, reason } => Self::Pem { path, reason },
        }
    }
}

/// Loaded HTTPS material.
#[derive(Debug, Clone)]
pub(super) struct WebTls {
    /// TLS 1.3 server configuration.
    pub(super) config: Arc<ServerConfig>,
    /// End of validity of the leaf certificate, Unix milliseconds.
    pub(super) not_after_ms: i64,
}

/// TLS 1.3 only, ALPN `http/1.1`, no client certificates.
///
/// # Errors
///
/// [`WebTlsError::Config`] when rustls refuses the chain or key.
pub(crate) fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, WebTlsError> {
    let config_error = |e: rustls::Error| WebTlsError::Config(e.to_string());
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(config))
}

/// Load the chain and key files and build the server configuration.
///
/// # Errors
///
/// [`WebTlsError`] when a file is unreadable, malformed, or refused.
pub(super) fn load(cert: &Path, key: &Path) -> Result<WebTls, WebTlsError> {
    let chain = load_certs(cert)?;
    let key = load_key(key)?;
    let not_after_ms = chain
        .first()
        .and_then(|leaf| not_after_ms(leaf))
        .ok_or_else(|| WebTlsError::Validity(cert.display().to_string()))?;
    Ok(WebTls {
        config: server_config(chain, key)?,
        not_after_ms,
    })
}

/// Whole days from `now_ms` until `not_after_ms`, negative once expired.
pub(super) const fn days_left(not_after_ms: i64, now_ms: i64) -> i64 {
    not_after_ms.saturating_sub(now_ms).div_euclid(DAY_MS)
}

/// Feeds the HTTPS leaf expiry to the engine's certificate watcher at start and daily,
/// so it seals and forwards a `security.cert_expiry` event when a tier is crossed, and
/// keeps `http.tls_expiring` in health current.
pub(super) struct ExpiryWatch {
    not_after_ms: i64,
    inputs: SyncSender<EngineInput>,
    state: Arc<HealthState>,
    next_ms: i64,
}

impl ExpiryWatch {
    /// Watch a leaf valid until `not_after_ms`; the first [`ExpiryWatch::poll`] checks it.
    pub(super) const fn new(
        not_after_ms: i64,
        inputs: SyncSender<EngineInput>,
        state: Arc<HealthState>,
    ) -> Self {
        Self {
            not_after_ms,
            inputs,
            state,
            next_ms: i64::MIN,
        }
    }

    /// Check now when a day has passed since the last check; a full engine queue retries
    /// at the next call.
    pub(super) fn poll(&mut self, now_ms: i64) {
        if now_ms < self.next_ms {
            return;
        }
        let entry = CertEntry {
            id: CERT_ID.to_owned(),
            not_after_ms: self.not_after_ms,
        };
        if self
            .inputs
            .try_send(EngineInput::Certificates(vec![entry]))
            .is_err()
        {
            return;
        }
        self.next_ms = now_ms.saturating_add(DAY_MS);
        let days = days_left(self.not_after_ms, now_ms);
        let expiring = days < EXPIRY_WARN_DAYS;
        self.state
            .http
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tls_expiring = expiring;
        if expiring {
            eprintln!(
                "scadar: warning: the http.tls certificate expires in {days} days; install a renewed certificate and restart the node"
            );
        }
    }
}
