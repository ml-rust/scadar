//! The outbound TLS client configuration shared by the LDAP, OIDC, and Sparkplug clients.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use super::tls_files::provider;

/// Error wording that differs between the callers' configuration fields.
pub(super) struct ClientTlsLabels<'a> {
    /// Prefix of a rejected CA certificate, such as `ca`.
    pub(super) ca: &'a str,
    /// Prefix of a rejected client certificate or key, such as `tls.cert`.
    pub(super) cert: &'a str,
    /// Whole message when no root is trusted.
    pub(super) no_root: &'a str,
}

/// A TLS 1.2 and 1.3 client config trusting `ca` (else the operating system's roots) and
/// presenting `client` as its certificate chain and key when given.
///
/// # Errors
///
/// A reason when a certificate is rejected, no root is trusted, or rustls refuses the setup.
pub(super) fn client_config(
    ca: Option<Vec<CertificateDer<'static>>>,
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    labels: &ClientTlsLabels<'_>,
) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    match ca {
        Some(certs) => {
            for cert in certs {
                roots.add(cert).map_err(|e| format!("{}: {e}", labels.ca))?;
            }
        }
        None => {
            let native = rustls_native_certs::load_native_certs();
            let _ = roots.add_parsable_certificates(native.certs);
        }
    }
    if roots.is_empty() {
        return Err(labels.no_root.to_owned());
    }
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(roots);
    let config = match client {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| format!("{}: {e}", labels.cert))?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}
