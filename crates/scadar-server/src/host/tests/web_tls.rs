//! HTTPS front end of a host: certificate loading, health, expiry warning, and the
//! certificate date walk.

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration as StdDuration, SystemTime};

use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use time::{Duration, OffsetDateTime};

use super::api::eventually;
use super::support::{TempDir, TestResult, loaded, options, stored_chain, wait_for};
use crate::config::{HttpConfig, HttpTlsFiles, validate};
use crate::host::cert_validity::not_after_ms;
use crate::host::web_tls::days_left;
use crate::host::{Host, HostError};

const DAY_MS: i64 = 86_400_000;

#[expect(deprecated, reason = "the server uses the ring provider too")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Self-signed `localhost` certificate valid until `not_after`; returns its DER.
fn write_cert(
    dir: &Path,
    not_after: OffsetDateTime,
) -> Result<CertificateDer<'static>, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
    params.not_before = OffsetDateTime::now_utc().saturating_sub(Duration::days(1));
    params.not_after = not_after;
    let cert = params.self_signed(&key)?;
    fs::write(dir.join("web.pem"), cert.pem())?;
    fs::write(dir.join("web.key"), key.serialize_pem())?;
    // The key goes through the secret-file reader: mode 0600 on unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.join("web.key"), fs::Permissions::from_mode(0o600))?;
    }
    Ok(cert.der().clone())
}

fn unix_ms(t: OffsetDateTime) -> i64 {
    t.unix_timestamp().saturating_mul(1_000)
}

fn https_get(
    addr: std::net::SocketAddr,
    der: CertificateDer<'static>,
) -> Result<String, Box<dyn Error>> {
    let mut roots = RootCertStore::empty();
    roots.add(der)?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sock = TcpStream::connect(addr)?;
    sock.set_read_timeout(Some(StdDuration::from_secs(3)))?;
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost")?)?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")?;
    let mut out = String::new();
    tls.read_to_string(&mut out)?;
    Ok(out)
}

#[test]
fn https_node_reports_tls_and_warns_of_a_certificate_expiring_in_ten_days() -> TestResult {
    let dir = TempDir::new("web-tls")?;
    let not_after = OffsetDateTime::from(SystemTime::now()).saturating_add(Duration::days(10));
    let der = write_cert(&dir.0, not_after)?;
    let mut loaded = loaded(&dir, 1_000)?;
    // Relative paths resolve against the config directory.
    loaded.config.http.tls = Some(HttpTlsFiles {
        cert: "web.pem".into(),
        key: "web.key".into(),
    });
    let mut options = options(&dir);
    options.serve_http = true;
    options.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, options)?;
    let addr = host.http_addr().ok_or("http not served")?;
    let health = host.health();
    assert!(health.http.tls);
    assert!(health.http.tls_expiring);
    assert!(!health.http.cleartext_remote);
    let reported = health.http.tls_not_after_ms.ok_or("no not_after")?;
    assert!((reported - unix_ms(not_after)).abs() < 2_000, "{reported}");
    let reply = eventually("https healthz 200", || {
        let reply = https_get(addr, der.clone())?;
        Ok(reply.starts_with("HTTP/1.1 200 ").then_some(reply))
    })?;
    assert!(reply.contains("Strict-Transport-Security: max-age=31536000"));
    assert!(reply.contains("\"tls_expiring\":true"), "{reply}");
    wait_for(&host, "engine ticks", |r| r.ticks > 2)?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let chain = stored_chain(&dir.db())?;
    let event = chain
        .iter()
        .find(|r| r.event_type == "security.cert_expiry")
        .ok_or("no cert expiry event sealed")?;
    assert!(event.payload.contains("http.tls"), "{}", event.payload);
    assert!(event.payload.contains("30d"), "{}", event.payload);
    Ok(())
}

#[test]
fn unreadable_tls_files_refuse_to_start() -> TestResult {
    let dir = TempDir::new("web-tls-missing")?;
    let mut loaded = loaded(&dir, 1_000)?;
    loaded.config.http.tls = Some(HttpTlsFiles {
        cert: "missing.pem".into(),
        key: "missing.key".into(),
    });
    let mut options = options(&dir);
    options.serve_http = true;
    options.http_bind = Some("127.0.0.1:0".to_owned());
    match Host::build(loaded, options) {
        Err(HostError::WebTls(e)) => assert!(e.to_string().contains("missing.pem")),
        other => return Err(format!("expected WebTls error, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn cleartext_warning_applies_to_non_loopback_binds_only() {
    let mut http = HttpConfig {
        bind: "0.0.0.0:8080".to_owned(),
        max_clients: 4,
        tick_ms: 250,
        tls: None,
    };
    assert!(http.cleartext_warning("0.0.0.0:8080").is_some());
    assert!(http.cleartext_warning("10.0.0.5:80").is_some());
    assert!(http.cleartext_warning("127.0.0.1:0").is_none());
    assert!(http.cleartext_warning("[::1]:8080").is_none());
    assert!(http.cleartext_warning("localhost:8080").is_none());
    http.tls = Some(HttpTlsFiles {
        cert: "c.pem".into(),
        key: "k.pem".into(),
    });
    assert!(http.cleartext_warning("0.0.0.0:8080").is_none());
}

#[test]
fn https_with_an_hmac_pair_is_refused() -> TestResult {
    let dir = TempDir::new("web-tls-hmac")?;
    let mut loaded = loaded(&dir, 1_000)?;
    loaded.config.http.tls = Some(HttpTlsFiles {
        cert: "".into(),
        key: "k.pem".into(),
    });
    loaded.config.ha.mode = crate::config::HaMode::Pair;
    let issues = validate(&loaded.config, &loaded.catalog);
    assert!(issues.iter().any(|i| i.path == "http.tls.cert"));
    assert!(
        issues
            .iter()
            .any(|i| i.path == "http.tls" && i.message.contains("mtls"))
    );
    Ok(())
}

#[test]
fn not_after_reads_utc_and_generalized_times() -> TestResult {
    for year in [2031, 2061] {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
        let when = OffsetDateTime::from_unix_timestamp(0)?
            .replace_year(year)?
            .saturating_add(Duration::seconds(3_723));
        params.not_after = when;
        let cert = params.self_signed(&key)?;
        assert_eq!(not_after_ms(cert.der()), Some(unix_ms(when)), "{year}");
    }
    Ok(())
}

#[test]
fn not_after_refuses_malformed_input() -> TestResult {
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    let der: &[u8] = cert.der();
    assert_eq!(not_after_ms(&[]), None);
    assert_eq!(not_after_ms(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    assert_eq!(not_after_ms(&[0x02, 0x01, 0x00]), None);
    for cut in [1, 10, 100] {
        let short = der.get(..der.len().saturating_sub(cut)).ok_or("short")?;
        assert_eq!(not_after_ms(short), None, "cut {cut}");
    }
    Ok(())
}

#[test]
fn days_left_rounds_down_and_goes_negative() {
    assert_eq!(days_left(10 * DAY_MS, 0), 10);
    assert_eq!(days_left(10 * DAY_MS - 1, 0), 9);
    assert_eq!(days_left(0, 1), -1);
}
