//! PEM certificate and key loading and the TLS crypto provider, shared by the HA pair link
//! and the HTTPS web front end.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;

use crate::config::read_secret_file;

/// Longest accepted certificate file.
const MAX_CERT_FILE: u64 = 1_024 * 1_024;

/// Why a certificate or key file could not be used. Never carries key bytes.
#[derive(Debug, Error)]
pub(super) enum TlsFileError {
    /// The file could not be read, or a key file is readable by others.
    #[error("{path}: {reason}")]
    Read {
        /// File path.
        path: String,
        /// Why it failed.
        reason: String,
    },
    /// The file holds no usable PEM item of the expected kind.
    #[error("{path}: {reason}")]
    Pem {
        /// File path.
        path: String,
        /// What is missing or malformed.
        reason: String,
    },
}

/// PEM error for `path`.
pub(super) fn pem_error(path: &Path, reason: impl ToString) -> TlsFileError {
    TlsFileError::Pem {
        path: path.display().to_string(),
        reason: reason.to_string(),
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, TlsFileError> {
    let err = |e: io::Error| TlsFileError::Read {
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

/// Every `CERTIFICATE` item of a PEM file, in file order; at least one.
pub(super) fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsFileError> {
    let pem = read_bounded(path)?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error(path, e))?;
    if certs.is_empty() {
        return Err(pem_error(path, "no CERTIFICATE item"));
    }
    Ok(certs)
}

/// The first private key of a PEM file, read through the secret-file reader, so a key file
/// readable by group or others is refused on unix.
pub(super) fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsFileError> {
    let pem = read_secret_file(path).map_err(|e| TlsFileError::Read {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    // The parse error names the PEM structure only, never key bytes.
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| pem_error(path, e))
}

/// The *ring* provider: pure Rust and assembly, no C toolchain. rustls marks it deprecated
/// for lacking post-quantum key exchange; X25519 with TLS 1.3 stays the key exchange.
#[expect(
    deprecated,
    reason = "ring has no post-quantum key exchange; see above"
)]
pub(super) fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}
