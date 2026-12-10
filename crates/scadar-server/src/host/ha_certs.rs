//! `scadar pair-certs`: a small private CA and one certificate and key per pair node, for
//! sites without their own PKI.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::ServerName;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use super::error::HostError;
use super::ha_tls::PairTlsError;

/// Validity of the generated CA.
const CA_DAYS: i64 = 3_650;
/// Validity of each generated node certificate.
const NODE_DAYS: i64 = 1_825;
/// Back-dating of `not_before`, so a node with a slow clock accepts a fresh certificate.
const BACKDATE_DAYS: i64 = 1;

/// Files written by [`generate_pair_certs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCertFiles {
    /// CA certificate: `ha.tls.peer_ca` on every node.
    pub ca_cert: PathBuf,
    /// CA private key (mode 0600); keep it offline, it signs new node certificates.
    pub ca_key: PathBuf,
    /// Per node: node id, certificate (`ha.tls.cert`), and key (`ha.tls.key`, mode 0600).
    pub nodes: Vec<(String, PathBuf, PathBuf)>,
}

fn gen_err(e: impl ToString) -> HostError {
    HostError::PairTls(PairTlsError::Generate(e.to_string()))
}

/// Create `path` with `contents`; refuses to overwrite and makes keys mode 0600 on unix.
fn write_new(path: &Path, contents: &str, secret: bool) -> Result<(), HostError> {
    let io = |source| HostError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options.open(path).map_err(io)?;
    file.write_all(contents.as_bytes()).map_err(io)?;
    file.sync_all().map_err(io)
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::from(SystemTime::now());
    params.not_before = now.saturating_sub(Duration::days(BACKDATE_DAYS));
    params.not_after = now.saturating_add(Duration::days(days));
}

/// Write `ca.pem`, `ca.key`, and `<node>.pem` / `<node>.key` for every node into `out`.
///
/// Keys are ECDSA P-256. Each node certificate names the node id as its DNS subject
/// alternative name and common name and is valid for both TLS server and client use, so
/// one file pair serves both directions of the pair link. Existing files are never
/// overwritten.
///
/// # Errors
///
/// [`HostError::PairTls`] when a node id is not a DNS name, is repeated, or no node is
/// given, or generation fails; [`HostError::Io`] when a file exists or cannot be written.
pub fn generate_pair_certs(out: &Path, nodes: &[String]) -> Result<PairCertFiles, HostError> {
    if nodes.is_empty() {
        return Err(gen_err("name at least one node"));
    }
    for (i, node) in nodes.iter().enumerate() {
        let dns =
            ServerName::try_from(node.as_str()).is_ok_and(|n| matches!(n, ServerName::DnsName(_)));
        if !dns {
            return Err(HostError::PairTls(PairTlsError::PeerName(node.clone())));
        }
        if node == "ca" {
            return Err(gen_err("node id 'ca' would overwrite the CA files"));
        }
        if nodes.iter().take(i).any(|n| n == node) {
            return Err(gen_err(format!("node '{node}' is listed twice")));
        }
    }
    fs::create_dir_all(out).map_err(|source| HostError::Io {
        path: out.display().to_string(),
        source,
    })?;
    let ca_key = KeyPair::generate().map_err(gen_err)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(gen_err)?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "scadar pair CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    validity(&mut ca_params, CA_DAYS);
    let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).map_err(gen_err)?;
    let files = PairCertFiles {
        ca_cert: out.join("ca.pem"),
        ca_key: out.join("ca.key"),
        nodes: nodes
            .iter()
            .map(|n| {
                (
                    n.clone(),
                    out.join(format!("{n}.pem")),
                    out.join(format!("{n}.key")),
                )
            })
            .collect(),
    };
    let mut pending = vec![
        (files.ca_cert.clone(), Zeroizing::new(ca.pem()), false),
        (files.ca_key.clone(), ca_key_pem, true),
    ];
    for (node, cert_path, key_path) in &files.nodes {
        let key = KeyPair::generate().map_err(gen_err)?;
        let mut params = CertificateParams::new(vec![node.clone()]).map_err(gen_err)?;
        params
            .distinguished_name
            .push(DnType::CommonName, node.as_str());
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        validity(&mut params, NODE_DAYS);
        let cert = params.signed_by(&key, &ca).map_err(gen_err)?;
        pending.push((cert_path.clone(), Zeroizing::new(cert.pem()), false));
        pending.push((key_path.clone(), Zeroizing::new(key.serialize_pem()), true));
    }
    if let Some((path, _, _)) = pending.iter().find(|(p, _, _)| p.exists()) {
        return Err(HostError::Io {
            path: path.display().to_string(),
            source: std::io::ErrorKind::AlreadyExists.into(),
        });
    }
    for (path, contents, secret) in &pending {
        write_new(path, contents, *secret)?;
    }
    Ok(files)
}
