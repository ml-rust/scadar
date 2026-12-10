//! IEC 62351-3 TLS client setup: TLS 1.2 and 1.3 with the *ring* provider, trusting the
//! configured CA (else the operating system's roots) and presenting a client certificate.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, ring};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::DriverError;
use crate::spec::{Iec104Tls, read_secret_file};

/// Longest accepted certificate file.
const MAX_CERT_FILE: u64 = 1_024 * 1_024;

fn tls_err(msg: impl Into<String>) -> DriverError {
    DriverError::Config(format!("iec104.tls: {}", msg.into()))
}

/// The *ring* provider: pure Rust and assembly, no C toolchain.
#[expect(
    deprecated,
    reason = "ring has no post-quantum key exchange; X25519 with TLS 1.3 stays the key exchange"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, DriverError> {
    let shown = path.display();
    let mut pem = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_CERT_FILE).read_to_end(&mut pem))
        .map_err(|e| tls_err(format!("{shown}: {e}")))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| tls_err(format!("{shown}: {e}")))?;
    if certs.is_empty() {
        return Err(tls_err(format!("{shown}: no CERTIFICATE item")));
    }
    Ok(certs)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, DriverError> {
    let shown = path.display();
    let pem = read_secret_file(path).map_err(|e| tls_err(e.to_string()))?;
    // The parse error names the PEM structure only, never key bytes.
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| tls_err(format!("{shown}: {e}")))
}

/// Client config for `tls`.
///
/// # Errors
///
/// [`DriverError::Config`] when a file cannot be used, no root is trusted, or rustls refuses
/// the setup.
pub(super) fn client_config(tls: &Iec104Tls) -> Result<Arc<ClientConfig>, DriverError> {
    let mut roots = RootCertStore::empty();
    match &tls.ca {
        Some(path) => {
            for cert in load_certs(path)? {
                roots.add(cert).map_err(|e| tls_err(format!("ca: {e}")))?;
            }
        }
        None => {
            let native = rustls_native_certs::load_native_certs();
            let _ = roots.add_parsable_certificates(native.certs);
        }
    }
    if roots.is_empty() {
        return Err(tls_err("no trusted CA certificate: set iec104.tls.ca"));
    }
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| tls_err(e.to_string()))?
        .with_root_certificates(roots);
    let config = match (&tls.cert, &tls.key) {
        (Some(cert), Some(key)) => builder
            .with_client_auth_cert(load_certs(cert)?, load_key(key)?)
            .map_err(|e| tls_err(format!("cert: {e}")))?,
        (None, None) => builder.with_no_client_auth(),
        _ => return Err(tls_err("set cert and key together")),
    };
    Ok(Arc::new(config))
}
