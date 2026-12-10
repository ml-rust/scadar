use super::sparkplug::{BrokerUrl, sparkplug_id_is_valid};
use super::tests::{BASE, TestResult, has, issues_for};
use super::*;

fn with(section: &str) -> String {
    format!("{BASE}sparkplug:\n{section}")
}

const GOOD: &str = "  broker: mqtts://broker.plant:8883
  group_id: plant1
  edge_node_id: scadar-a
  username: edge
  password: 'env:MQTT_PASS'
  tls: { ca: ca.pem }
  publish_ms: 500
  tags: [A]
";

/// Issues on `sparkplug` paths only, so the feature-off finding does not interfere.
fn sparkplug_issues(yaml: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(issues_for(yaml)?
        .into_iter()
        .filter(|i| i.path != "sparkplug")
        .map(|i| i.path)
        .collect())
}

#[test]
fn secure_section_is_valid() -> TestResult {
    assert_eq!(sparkplug_issues(&with(GOOD))?, Vec::<String>::new());
    let cfg = parse(&with(GOOD))?;
    let sp = cfg.sparkplug.ok_or("no sparkplug section")?;
    assert_eq!(sp.publish_ms, 500);
    assert_eq!(sp.client_id(), "scadar-plant1-scadar-a");
    assert_eq!(sp.password, Some(SecretSource::Env("MQTT_PASS".to_owned())));
    Ok(())
}

#[test]
fn feature_state_decides_the_build_finding() -> TestResult {
    let issues = issues_for(&with(GOOD))?;
    assert_eq!(has(&issues, "sparkplug"), !cfg!(feature = "sparkplug"));
    Ok(())
}

#[test]
fn absent_section_is_off() -> TestResult {
    assert_eq!(parse(BASE)?.sparkplug, None);
    Ok(())
}

#[test]
fn plain_mqtt_only_to_loopback() -> TestResult {
    let remote = "  broker: mqtt://broker.plant\n  group_id: g\n  edge_node_id: e\n";
    assert!(sparkplug_issues(&with(remote))?.contains(&"sparkplug.broker".to_owned()));
    for host in ["127.0.0.1:1883", "localhost", "[::1]:1883"] {
        let local = format!("  broker: mqtt://{host}\n  group_id: g\n  edge_node_id: e\n");
        assert_eq!(
            sparkplug_issues(&with(&local))?,
            Vec::<String>::new(),
            "{host}"
        );
    }
    let tls = "  broker: mqtt://127.0.0.1\n  group_id: g\n  edge_node_id: e\n  tls: {}\n";
    assert!(sparkplug_issues(&with(tls))?.contains(&"sparkplug.tls".to_owned()));
    let bad = "  broker: http://broker\n  group_id: g\n  edge_node_id: e\n";
    assert!(sparkplug_issues(&with(bad))?.contains(&"sparkplug.broker".to_owned()));
    Ok(())
}

#[test]
fn ids_follow_topic_rules() -> TestResult {
    for id in ["a+b", "a#", "a/b", "''"] {
        let yaml = format!("  broker: mqtts://b\n  group_id: {id}\n  edge_node_id: {id}\n");
        let issues = sparkplug_issues(&with(&yaml))?;
        assert!(issues.contains(&"sparkplug.group_id".to_owned()), "{id}");
        assert!(
            issues.contains(&"sparkplug.edge_node_id".to_owned()),
            "{id}"
        );
    }
    let empty_client = "  broker: mqtts://b\n  group_id: g\n  edge_node_id: e\n  client_id: ''\n";
    assert!(sparkplug_issues(&with(empty_client))?.contains(&"sparkplug.client_id".to_owned()));
    Ok(())
}

#[test]
fn password_is_a_secret_source_and_needs_a_user() -> TestResult {
    let plain = "  broker: mqtts://b\n  group_id: g\n  edge_node_id: e\n  username: u\n  password: hunter2\n";
    assert!(parse(&with(plain)).is_err());
    let alone = "  broker: mqtts://b\n  group_id: g\n  edge_node_id: e\n  password: 'file:/p'\n";
    assert!(sparkplug_issues(&with(alone))?.contains(&"sparkplug.password".to_owned()));
    Ok(())
}

#[test]
fn tags_publish_ms_and_client_cert_are_checked() -> TestResult {
    let yaml = "  broker: mqtts://b\n  group_id: g\n  edge_node_id: e\n  publish_ms: 1
  tags: [A, Z, A]\n  tls: { cert: c.pem }\n";
    let issues = sparkplug_issues(&with(yaml))?;
    for path in [
        "sparkplug.publish_ms",
        "sparkplug.tags[1]",
        "sparkplug.tags[2]",
        "sparkplug.tls",
    ] {
        assert!(issues.contains(&path.to_owned()), "{path}: {issues:?}");
    }
    let empty = "  broker: mqtts://b\n  group_id: g\n  edge_node_id: e\n  tags: []\n";
    assert!(sparkplug_issues(&with(empty))?.contains(&"sparkplug.tags".to_owned()));
    Ok(())
}

#[test]
fn broker_url_parts() -> TestResult {
    let url = BrokerUrl::parse("mqtts://[::1]")?;
    assert!(url.tls && url.is_loopback());
    assert_eq!(url.authority(), "[::1]:8883");
    assert_eq!(BrokerUrl::parse("mqtt://h:99/")?.authority(), "h:99");
    assert!(BrokerUrl::parse("mqtts://u@h").is_err());
    assert!(sparkplug_id_is_valid("Plant 1") && !sparkplug_id_is_valid("x\n"));
    Ok(())
}
