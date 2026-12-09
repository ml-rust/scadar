use super::tests::{BASE, TestResult, has, issues_for};
use super::*;

fn opcua_driver(opcua: &str) -> String {
    format!(
        "{BASE}drivers:
  - id: ua
    kind: opcua
    endpoint: opc.tcp://plc:4840
    poll_ms: 100
    timeout_ms: 1000
    watchdog_timeout_ms: 5000
    opcua:
{opcua}"
    )
}

const SECURE: &str = "      security_policy: basic256sha256
      security_mode: sign_and_encrypt
      pki_dir: pki
";

#[test]
fn secure_opcua_driver_is_valid() -> TestResult {
    let yaml = opcua_driver(&format!(
        "{SECURE}      auth: {{ username: op, password: 'env:UA_PASS' }}
      points:
        - {{ tag: A, node: 'ns=2;s=Tank1.Level', sampling_ms: 250 }}
        - {{ tag: B, node: 'ns=3;i=1001', writable: true }}
"
    ));
    assert_eq!(issues_for(&yaml)?, Vec::new());
    let cfg = parse(&yaml)?;
    let ua = cfg
        .drivers
        .first()
        .and_then(|d| d.opcua.as_ref())
        .ok_or("no opcua section")?;
    assert!(matches!(&ua.auth, OpcUaAuth::User(u) if u.username == "op"));
    assert_eq!(ua.publish_interval_ms, 500);
    Ok(())
}

#[test]
fn anonymous_keyword_parses() -> TestResult {
    let cfg = parse(&opcua_driver(&format!("{SECURE}      auth: anonymous\n")))?;
    let ua = cfg.drivers.first().and_then(|d| d.opcua.as_ref());
    assert_eq!(ua.map(|u| &u.auth), Some(&OpcUaAuth::default()));
    Ok(())
}

#[test]
fn insecure_policy_needs_opt_in() -> TestResult {
    let none = "      security_policy: none\n      security_mode: none\n      pki_dir: pki\n";
    let issues = issues_for(&opcua_driver(none))?;
    assert!(has(&issues, "drivers[0].opcua.security_policy"));
    let opted = format!("{none}      allow_insecure: true\n");
    assert!(issues_for(&opcua_driver(&opted))?.is_empty());
    let pass = format!("{opted}      auth: {{ username: u, password: 'env:P' }}\n");
    assert!(has(
        &issues_for(&opcua_driver(&pass))?,
        "drivers[0].opcua.auth"
    ));
    let mixed =
        "      security_policy: basic256sha256\n      security_mode: none\n      pki_dir: pki\n";
    assert!(has(
        &issues_for(&opcua_driver(mixed))?,
        "drivers[0].opcua.security_mode"
    ));
    Ok(())
}

#[test]
fn points_are_cross_checked() -> TestResult {
    let yaml = opcua_driver(&format!(
        "{SECURE}      points:
        - {{ tag: A, node: 'ns=2;s=x' }}
        - {{ tag: A, node: 'ns=2;s=y' }}
        - {{ tag: Z, node: 'ns=2;s=z' }}
        - {{ tag: B, node: 'ns=99999;i=1' }}
        - {{ tag: B, node: 'q=1', sampling_ms: 0 }}
"
    ));
    let issues = issues_for(&yaml)?;
    assert!(has(&issues, "drivers[0].opcua.points[1].tag"));
    assert!(has(&issues, "drivers[0].opcua.points[2].tag"));
    assert!(has(&issues, "drivers[0].opcua.points[3].node"));
    assert!(has(&issues, "drivers[0].opcua.points[4].node"));
    assert!(has(&issues, "drivers[0].opcua.points[4].sampling_ms"));
    assert!(!has(&issues, "drivers[0].opcua.points[0].node"));
    Ok(())
}

#[test]
fn pair_writes_need_unfenced_opt_in() -> TestResult {
    let pts = "      points:\n        - { tag: B, node: 'i=2258', writable: true }\n";
    let yaml = opcua_driver(&format!("{SECURE}{pts}")).replace(
        "drivers:",
        "ha: { mode: pair, peer_url: 'http://p:1', peer_id: m, peer_secret: 'env:S' }\ndrivers:",
    );
    assert!(has(&issues_for(&yaml)?, "drivers[0].opcua.unfenced_writes"));
    let opted = yaml.replace(
        "pki_dir: pki\n",
        "pki_dir: pki\n      unfenced_writes: true\n",
    );
    assert!(!has(
        &issues_for(&opted)?,
        "drivers[0].opcua.unfenced_writes"
    ));
    Ok(())
}

#[test]
fn kind_and_section_must_agree() -> TestResult {
    let missing = opcua_driver("").replace("    opcua:\n", "");
    assert!(has(&issues_for(&missing)?, "drivers[0].opcua"));
    let unit = opcua_driver(SECURE).replace("    opcua:\n", "    unit_id: 1\n    opcua:\n");
    assert!(has(&issues_for(&unit)?, "drivers[0].unit_id"));
    let modbus = opcua_driver(SECURE)
        .replace("kind: opcua", "kind: modbus_tcp")
        .replace("opc.tcp://plc:4840", "plc:502");
    let issues = issues_for(&modbus)?;
    assert!(has(&issues, "drivers[0].opcua"));
    assert!(has(&issues, "drivers[0].unit_id"));
    let bad_url = opcua_driver(SECURE).replace("opc.tcp://plc:4840", "plc:4840");
    assert!(has(&issues_for(&bad_url)?, "drivers[0].endpoint"));
    Ok(())
}

#[test]
fn node_id_syntax() {
    for ok in [
        "i=2258",
        "ns=2;s=Tank1.Level",
        "ns=1;g=09087e75-8e5e-499b-954f-f2a9603db28a",
        "ns=4;b=YWJj",
    ] {
        assert!(node_id_is_valid(ok), "{ok}");
    }
    for bad in [
        "",
        "ns=;i=1",
        "ns=2;",
        "i=x",
        "s=",
        "g=1234",
        "ns=70000;i=1",
        "x=1",
    ] {
        assert!(!node_id_is_valid(bad), "{bad}");
    }
}

fn ua_server(section: &str) -> String {
    format!("{BASE}opcua_server:\n{section}")
}

#[test]
fn opcua_server_defaults_to_disabled_and_secure() -> TestResult {
    let cfg = parse(BASE)?;
    let ua = &cfg.opcua_server;
    assert!(!ua.enabled && !ua.allow_anonymous && !ua.allow_insecure);
    assert_eq!(ua.bind, "0.0.0.0:4840");
    assert_eq!(
        ua.security,
        vec![OpcUaServerSecurity {
            policy: OpcUaSecurityPolicy::Basic256Sha256,
            mode: OpcUaSecurityMode::SignAndEncrypt,
        }]
    );
    assert_eq!(ua.namespace("n"), "urn:scadar:n");
    Ok(())
}

#[cfg(feature = "opcua")]
#[test]
fn enabled_opcua_server_is_valid() -> TestResult {
    let yaml = ua_server("  enabled: true\n  bind: '127.0.0.1:4840'\n  namespace_uri: urn:site\n");
    assert_eq!(issues_for(&yaml)?, Vec::new());
    assert_eq!(parse(&yaml)?.opcua_server.namespace("n"), "urn:site");
    Ok(())
}

#[cfg(not(feature = "opcua"))]
#[test]
fn enabled_opcua_server_needs_the_feature() -> TestResult {
    let issues = issues_for(&ua_server("  enabled: true\n"))?;
    assert!(has(&issues, "opcua_server.enabled"));
    assert!(issues_for(&ua_server("  enabled: false\n"))?.is_empty());
    Ok(())
}

#[test]
fn opcua_server_rules_are_checked() -> TestResult {
    let yaml = ua_server(
        "  enabled: true
  bind: nowhere
  endpoint_path: tags
  max_sessions: 0
  security:
    - { policy: none, mode: none }
    - { policy: basic256sha256, mode: none }
    - { policy: none, mode: none }
",
    );
    let issues = issues_for(&yaml)?;
    for path in [
        "opcua_server.bind",
        "opcua_server.endpoint_path",
        "opcua_server.max_sessions",
        "opcua_server.security[0].policy",
        "opcua_server.security[1].mode",
        "opcua_server.security[2]",
    ] {
        assert!(has(&issues, path), "{path} missing from {issues:?}");
    }
    let empty = issues_for(&ua_server("  enabled: true\n  security: []\n"))?;
    assert!(has(&empty, "opcua_server.security"));
    let insecure = ua_server(
        "  enabled: true\n  allow_insecure: true\n  security: [{ policy: none, mode: none }]\n",
    );
    assert!(!has(
        &issues_for(&insecure)?,
        "opcua_server.security[0].policy"
    ));
    Ok(())
}
