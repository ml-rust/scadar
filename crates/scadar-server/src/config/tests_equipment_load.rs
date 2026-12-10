//! Equipment type pack files, the example configuration, and diffs of expanded equipment.

use std::error::Error;
use std::fs;
use std::path::Path;

use super::equipment_load::read_packs_capped;
use super::tests::{TestResult, temp_dir};
use super::tests_equipment::{CATALOG, PACK, config, findings, load_eq};
use super::*;

const ONE: &str =
    "equipment:\n  - { id: P1, type: pump, driver: d, tag_base: 10, params: { base: 4 } }\n";

#[test]
fn example_expands_to_the_hand_written_layout() -> TestResult {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/server/scadar.yaml");
    let loaded = load(&path)?;
    assert_eq!(loaded.config.equipment.len(), 3);
    assert!(loaded.source.equipment_sha.is_some());
    let ids: Vec<_> = ["PUMP_01.RUN", "PUMP_01.FLOW", "VALVE_01.POSITION"]
        .into_iter()
        .map(|n| loaded.catalog.find_by_name(n).map(|t| t.id))
        .collect();
    assert_eq!(ids, [Some(1), Some(2), Some(3)]);
    let level = loaded
        .config
        .alarms
        .iter()
        .find(|a| a.tag == "TANK_01.LEVEL")
        .ok_or("no tank alarm")?;
    assert_eq!((level.hi, level.lo), (Some(4.5), Some(0.5)));
    assert_eq!(level.flood_group.as_deref(), Some("tank-01"));
    let driver = loaded.config.drivers.first().ok_or("no driver")?;
    let point = |tag: &str| driver.points.iter().find(|p| p.tag == tag);
    let valve = point("VALVE_01.POSITION").ok_or("no valve point")?;
    assert_eq!((valve.address, valve.scale), (10, 0.1));
    let tank = point("TANK_01.LEVEL").ok_or("no tank point")?;
    assert_eq!((tank.address, tank.word_order), (2, WordOrder::Little));
    assert!(point("BREAKER_01.CLOSED").is_some());
    Ok(())
}

#[test]
fn scoped_load_keeps_packs_inside_the_config_dir() -> TestResult {
    let dir = temp_dir("eq-scope")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    let mut found = Vec::new();
    for pack in ["../pack.yaml", "/etc/pack.yaml"] {
        let text = config("").replace("[pack.yaml]", &format!("['{pack}']"));
        found.extend(findings(load_text_scoped(&text, &dir)));
    }
    fs::remove_dir_all(dir)?;
    assert_eq!(
        found,
        [
            "equipment_types[0]: must be relative and stay inside the config directory",
            "equipment_types[0]: must be relative and stay inside the config directory",
        ]
    );
    Ok(())
}

#[test]
fn unreadable_or_invalid_packs_are_findings() -> TestResult {
    let dir = temp_dir("eq-missing")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    let found = findings(load_text(&config(""), &dir));
    fs::remove_dir_all(dir)?;
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("equipment_types[0]: cannot read")),
        "{found:?}"
    );

    let wrong = PACK.replace("schema_version: 1", "schema_version: 2");
    let found = findings(load_eq("eq-schema", &wrong, &config(""))?);
    assert_eq!(
        found,
        ["equipment_types[0]: schema_version: unsupported 2; expected 1"]
    );
    let found = findings(load_eq(
        "eq-unknown-key",
        &format!("{PACK}bogus: 1\n"),
        &config(""),
    )?);
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("equipment_types[0]: invalid type pack")),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn misspelt_pack_tag_key_is_a_finding() -> TestResult {
    let typo = PACK.replace(
        "data_type: float, faceplate: flow",
        "data_type: float, unti: m3/h",
    );
    let found = findings(load_eq("eq-tag-typo", &typo, &config(""))?);
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("equipment_types[0]: invalid type pack") && f.contains("unti")),
        "{found:?}"
    );
    let full = PACK.replace(
        "data_type: float, faceplate: flow",
        "data_type: float, unit: m3/h, max_age_ms: 5000, write_policy: single, class: telemetry",
    );
    let loaded = loaded("eq-tag-full", &full, &config(ONE))?;
    let flow = loaded.catalog.find_by_name("P1.FLOW").ok_or("no P1.FLOW")?;
    assert_eq!(
        (flow.unit.as_deref(), flow.max_age_ms),
        (Some("m3/h"), Some(5000))
    );
    Ok(())
}

/// Load `text` against `pack` in a fresh directory, keeping the result.
fn loaded(name: &str, pack: &str, text: &str) -> Result<LoadedConfig, Box<dyn Error>> {
    Ok(load_eq(name, pack, text)??)
}

#[test]
fn instance_change_shows_as_expanded_changes() -> TestResult {
    let old = loaded("eq-diff-old", PACK, &config(ONE))?;
    let new = loaded(
        "eq-diff-new",
        PACK,
        &config(&ONE.replace("base: 4", "base: 5")),
    )?;
    let diff = ConfigDiff::between(&old, &new);
    let fields: Vec<_> = diff
        .changes
        .iter()
        .map(|c| (c.subject.as_str(), c.field.as_deref(), c.class))
        .collect();
    assert_eq!(
        fields,
        [
            ("d", Some("points[P1.FLOW].address"), ChangeClass::Sensitive),
            ("d", Some("points[P1.RUN].address"), ChangeClass::Sensitive),
        ]
    );
    assert_eq!(old.source.equipment_sha, new.source.equipment_sha);
    Ok(())
}

#[test]
fn type_change_shows_as_expanded_changes_and_new_digest() -> TestResult {
    let old = loaded("eq-type-old", PACK, &config(ONE))?;
    let pack = PACK.replace("low: { default: 2.5 }", "low: { default: 3.0 }");
    let new = loaded("eq-type-new", &pack, &config(ONE))?;
    let diff = ConfigDiff::between(&old, &new);
    let change = diff.changes.first().ok_or("no change")?;
    assert_eq!(diff.changes.len(), 1);
    assert_eq!(change.group, ChangeGroup::Alarm);
    assert_eq!(change.subject, "P1.FLOW");
    assert_eq!(change.field.as_deref(), Some("lo"));
    assert_eq!(
        (change.old.as_deref(), change.new.as_deref()),
        (Some("2.5"), Some("3.0"))
    );
    assert_ne!(old.source.equipment_sha, new.source.equipment_sha);
    Ok(())
}

#[test]
fn oversized_pack_is_refused_before_reading() -> TestResult {
    let dir = temp_dir("eq-cap")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    fs::write(dir.join("pack.yaml"), PACK)?;
    let cfg = parse(&config(""))?;
    let small = u64::try_from(PACK.len())?.saturating_sub(1);
    let refused = read_packs_capped(&cfg, &dir, false, small);
    let allowed = read_packs_capped(&cfg, &dir, false, u64::try_from(PACK.len())?);
    fs::remove_dir_all(dir)?;
    let issues = refused.err().ok_or("cap not enforced")?;
    assert!(
        issues.iter().any(|i| i.to_string().contains("larger than")),
        "{issues:?}"
    );
    assert!(allowed.is_ok());
    Ok(())
}
