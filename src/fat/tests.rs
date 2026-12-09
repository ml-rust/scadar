use std::error::Error;

use scadar_core::TagCatalogConfig;

use super::checks_audit::flip_payload_byte;
use super::config::{NodeSpec, PeerSpec, catalog_yaml, node_yaml};
use super::process::random_hex;
use super::report::{FatCheckResult, FatReport, parse_seed_hex};
use super::sim_link::term_words;

type TestResult = Result<(), Box<dyn Error>>;

fn check(id: &str, passed: bool) -> FatCheckResult {
    FatCheckResult {
        id: id.to_owned(),
        name: format!("check {id}"),
        passed,
        duration_ms: 3,
        evidence: "seen | twice\nok".to_owned(),
    }
}

fn report() -> FatReport {
    FatReport::new(
        1_700_000_000_000,
        "scadar".to_owned(),
        "scadar-sim".to_owned(),
        "work".to_owned(),
        vec![check("FAT-02", false), check("FAT-01", true)],
    )
}

#[test]
fn report_sorts_counts_and_renders() -> TestResult {
    let r = report();
    assert_eq!(
        r.checks.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        ["FAT-01", "FAT-02"]
    );
    assert!(!r.all_passed);
    assert_eq!(
        (r.total_checks, r.passed_checks, r.failed_checks),
        (2, 1, 1)
    );
    let back: FatReport = serde_json::from_str(&r.to_json()?)?;
    assert_eq!(back, r);
    let md = r.to_markdown();
    assert!(md.contains("Overall result: **FAIL**"));
    assert!(md.contains("seen \\| twice ok"));
    let empty = FatReport::new(0, String::new(), String::new(), String::new(), Vec::new());
    assert!(!empty.all_passed, "an empty report never passes");
    Ok(())
}

#[test]
fn signed_report_verifies_and_detects_changes() -> TestResult {
    let seed = parse_seed_hex(&"11".repeat(32))?;
    let mut r = report();
    r.sign("fat-signer", seed)?;
    let key = r
        .signature
        .as_ref()
        .map(|s| s.public_key_hex.clone())
        .ok_or("unsigned")?;
    r.verify_signature(&key)?;
    let back: FatReport = serde_json::from_str(&r.to_json()?)?;
    back.verify_signature(&key)?;
    let mut altered = back.clone();
    if let Some(c) = altered.checks.get_mut(1) {
        c.passed = true;
    }
    assert!(altered.verify_signature(&key).is_err());
    let other = parse_seed_hex(&"22".repeat(32))?;
    let mut resigned = back;
    resigned.sign("other", other)?;
    assert!(
        resigned.verify_signature(&key).is_err(),
        "pinned key differs"
    );
    assert!(report().verify_signature(&key).is_err(), "unsigned");
    assert!(parse_seed_hex("abc").is_err());
    Ok(())
}

#[test]
fn payload_flip_keeps_json_valid_and_changes_one_byte() -> TestResult {
    let json = br#"{"records":[{"payload":"{}"},{"payload":"{\"tag\":\"A1\"}"}]}"#;
    assert!(flip_payload_byte(json, 0).is_none(), "no alphanumeric byte");
    let (out, offset) = flip_payload_byte(json, 1).ok_or("no flip")?;
    assert_eq!(out.len(), json.len());
    let changed: Vec<usize> = (0..json.len())
        .filter(|i| out.get(*i) != json.get(*i))
        .collect();
    assert_eq!(changed, [offset]);
    serde_json::from_slice::<serde_json::Value>(&out)?;
    assert!(flip_payload_byte(json, 2).is_none());
    Ok(())
}

#[test]
fn generated_configs_pass_validation() -> TestResult {
    let catalog = TagCatalogConfig::from_yaml_str(&catalog_yaml())?;
    let standalone = NodeSpec {
        id: "n".to_owned(),
        http_port: 18_080,
        sim_port: 15_020,
        peer: None,
    };
    let pair = NodeSpec {
        peer: Some(PeerSpec {
            id: "m".to_owned(),
            http_port: 18_081,
            priority: 2,
        }),
        ..standalone.clone()
    };
    for spec in [standalone, pair] {
        let cfg = scadar_server::parse(&node_yaml(&spec))?;
        let issues = scadar_server::validate(&cfg, &catalog);
        assert!(issues.is_empty(), "{issues:?}");
    }
    Ok(())
}

#[test]
fn helpers_produce_expected_shapes() -> TestResult {
    let hex = random_hex(32)?;
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(hex, random_hex(32)?);
    assert_eq!(term_words(0x0001_0002_0003_0004), [1, 2, 3, 4]);
    Ok(())
}
