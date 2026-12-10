use super::tests::{BASE, TestResult, has, issues_for};
use super::*;

const MTLS: &str = "\
ha:
  mode: pair
  transport: mtls
  pair_bind: '0.0.0.0:7400'
  peer_addr: '10.0.0.2:7400'
  peer_id: m
  tls: { cert: pki/n.pem, key: pki/n.key, peer_ca: pki/ca.pem }
";

#[test]
fn mtls_pair_needs_no_url_or_secret() -> TestResult {
    let yaml = format!("{BASE}{MTLS}");
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let cfg = parse(&yaml)?;
    assert_eq!(cfg.ha.transport, HaTransport::Mtls);
    assert_eq!(cfg.ha.expected_peer_name(), Some("m"));
    // Existing configs without `transport` keep the hmac link.
    assert_eq!(parse(BASE)?.ha.transport, HaTransport::Hmac);
    Ok(())
}

#[test]
fn mtls_pair_requires_its_fields() -> TestResult {
    let issues = issues_for(&format!(
        "{BASE}ha: {{ mode: pair, transport: mtls, peer_id: m }}\n"
    ))?;
    for path in ["ha.pair_bind", "ha.peer_addr", "ha.tls"] {
        assert!(has(&issues, path), "missing {path}: {issues:?}");
    }
    assert!(!has(&issues, "ha.peer_url") && !has(&issues, "ha.peer_secret"));
    Ok(())
}

#[test]
fn mtls_pair_rejects_bad_values() -> TestResult {
    for (from, to, path) in [
        (
            "pair_bind: '0.0.0.0:7400'",
            "pair_bind: '0.0.0.0'",
            "ha.pair_bind",
        ),
        (
            "peer_addr: '10.0.0.2:7400'",
            "peer_addr: '10.0.0.2:0'",
            "ha.peer_addr",
        ),
        (
            "peer_id: m",
            "peer_id: m\n  peer_name: 'not a name'",
            "ha.peer_name",
        ),
    ] {
        let issues = issues_for(&format!("{BASE}{}", MTLS.replace(from, to)))?;
        assert!(has(&issues, path), "{to}: {issues:?}");
    }
    Ok(())
}
