//! Equipment expansion and its findings.

use std::error::Error;
use std::fs;

use super::equipment_expr::{parse_ref, text_ref};
use super::tests::{BASE, TestResult, temp_dir};
use super::*;

pub(super) const CATALOG: &str =
    "schema_version: 1\ntags:\n  - { id: 1, name: A, data_type: float }\n";

pub(super) const PACK: &str = r#"
schema_version: 1
types:
  - id: pump
    description: test pump
    faceplate: pump
    params:
      base: {}
      low: { default: 2.5 }
      group: { default: g }
      order: { default: big }
    tags:
      - { id: 0, name: RUN, data_type: bool }
      - { id: 1, name: FLOW, data_type: float, faceplate: flow }
    alarms:
      - { tag: FLOW, lo: "${low}", deadband: 0.5, priority: high, flood_group: "${group}" }
    points:
      - { tag: RUN, area: coil, address: "${base}", data: u16 }
      - { tag: FLOW, area: input, address: "${base} + 2", data: f32, word_order: "${order}" }
"#;

pub(super) const DRIVER: &str = "\
drivers:
  - id: d
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 100
    timeout_ms: 100
    watchdog_timeout_ms: 1000
";

/// Configuration text with `extra` sections, the test pack, and one driver.
pub(super) fn config(extra: &str) -> String {
    format!("{BASE}equipment_types: [pack.yaml]\n{DRIVER}{extra}")
}

/// Write the catalog and `pack` into a fresh directory and load `text`.
pub(super) fn load_eq(
    name: &str,
    pack: &str,
    text: &str,
) -> Result<ServerResult<LoadedConfig>, Box<dyn Error>> {
    let dir = temp_dir(name)?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    fs::write(dir.join("pack.yaml"), pack)?;
    let result = load_text(text, &dir);
    fs::remove_dir_all(dir)?;
    Ok(result)
}

/// Findings of a failed load as `path: message`; empty when it loaded.
pub(super) fn findings(result: ServerResult<LoadedConfig>) -> Vec<String> {
    match result {
        Err(ServerError::Validation { issues }) => issues.iter().map(ToString::to_string).collect(),
        Err(other) => vec![other.to_string()],
        Ok(_) => Vec::new(),
    }
}

fn instance(params: &str) -> String {
    format!("equipment:\n  - {{ id: P1, type: pump, driver: d, tag_base: 10, params: {params} }}\n")
}

fn starts(found: &[String], prefix: &str) -> bool {
    found.iter().any(|f| f.starts_with(prefix))
}

#[test]
fn expands_tags_alarms_and_points() -> TestResult {
    let text = config(&instance("{ base: 4, order: little }"));
    let loaded = load_eq("eq-expand", PACK, &text)??;
    let run = loaded.catalog.find_by_name("P1.RUN").ok_or("no P1.RUN")?;
    let flow = loaded.catalog.find_by_name("P1.FLOW").ok_or("no P1.FLOW")?;
    assert_eq!((run.id, flow.id), (10, 11));
    assert_eq!(run.faceplate.as_deref(), Some("pump"));
    assert_eq!(flow.faceplate.as_deref(), Some("flow"));
    let alarm = loaded.config.alarms.first().ok_or("no alarm")?;
    assert_eq!(alarm.tag, "P1.FLOW");
    assert_eq!((alarm.lo, alarm.hi, alarm.deadband), (Some(2.5), None, 0.5));
    assert_eq!(alarm.flood_group.as_deref(), Some("g"));
    let points = &loaded.config.drivers.first().ok_or("no driver")?.points;
    let summary: Vec<_> = points
        .iter()
        .map(|p| (p.tag.as_str(), p.area, p.address, p.word_order))
        .collect();
    assert_eq!(
        summary,
        [
            ("P1.RUN", DriverArea::Coil, 4, WordOrder::Big),
            ("P1.FLOW", DriverArea::Input, 6, WordOrder::Little),
        ]
    );
    Ok(())
}

#[test]
fn reference_syntax() -> TestResult {
    let r = parse_ref("${base} + 2")?;
    assert_eq!((r.name, r.offset), ("base", 2));
    assert_eq!(parse_ref(" ${x}")?.offset, 0);
    for bad in [
        "${base} - 2",
        "${base} * 2",
        "${} + 1",
        "base + 1",
        "${a b}",
        "${base",
        "${base} + +2",
        "${base} +",
        "${base} + 4294967296",
        "${${base}}",
        "${base}} + 1",
        "${bäse}",
    ] {
        assert!(parse_ref(bad).is_err(), "{bad}");
    }
    assert_eq!(text_ref("plain")?, None);
    assert!(text_ref("${g} + 1").is_err());
    Ok(())
}

#[test]
fn instance_findings_name_their_path() -> TestResult {
    let text = config(
        "equipment:
  - { id: P1, type: pump, driver: d, tag_base: 10, params: { bogus: 1 } }
  - { id: P2, type: blower, tag_base: 20 }
  - { id: P3, type: pump, driver: nope, tag_base: 30, params: { base: 0 } }
  - { id: 'bad id', type: pump, driver: d, tag_base: 40, params: { base: 8 } }
  - { id: P5, type: pump, tag_base: 50, params: { base: 12 } }
",
    );
    let found = findings(load_eq("eq-instance", PACK, &text)?);
    for want in [
        "equipment[0].params.bogus: unknown param 'bogus' for type 'pump'",
        "equipment[0].params.base: required by type 'pump'",
        "equipment[1].type: unknown type 'blower'",
        "equipment[2].driver: unknown driver 'nope'",
        "equipment[3].id: must be 1..=64",
        "equipment[4].driver: required: type 'pump' has driver points",
    ] {
        assert!(starts(&found, want), "{want} not in {found:?}");
    }
    Ok(())
}

#[test]
fn bad_substitution_names_the_param() -> TestResult {
    let found = findings(load_eq(
        "eq-subst",
        PACK,
        &config(&instance("{ base: 70000, low: x, order: middle }")),
    )?);
    for want in [
        "equipment[0].params.base: address 70002 is outside 0..=65535 (used by equipment_types[0]: types[0].points[1].address)",
        "equipment[0].params.low: 'x' is not a number (used by equipment_types[0]: types[0].alarms[0].lo)",
        "equipment[0].params.order: word order 'middle' must be big or little",
    ] {
        assert!(starts(&found, want), "{want} not in {found:?}");
    }
    Ok(())
}

#[test]
fn type_findings_name_pack_and_field() -> TestResult {
    let pack = PACK
        .replace("lo: \"${low}\"", "hi: \"${high}\"")
        .replace("tag: RUN, area", "tag: STOP, area")
        .replace("\"${base} + 2\"", "\"${base} - 2\"");
    let found = findings(load_eq(
        "eq-type",
        &pack,
        &config(&instance("{ base: 0 }")),
    )?);
    for want in [
        "equipment_types[0]: types[0].alarms[0].hi: unknown param 'high'",
        "equipment_types[0]: types[0].points[0].tag: 'STOP' is not one of the type's tags",
        "equipment_types[0]: types[0].points[1].address: must be a number",
    ] {
        assert!(starts(&found, want), "{want} not in {found:?}");
    }
    Ok(())
}

#[test]
fn duplicate_type_across_packs_is_refused() -> TestResult {
    let dir = temp_dir("eq-dup-type")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    fs::write(dir.join("a.yaml"), PACK)?;
    fs::write(dir.join("b.yaml"), PACK)?;
    let text = format!("{BASE}equipment_types: [a.yaml, b.yaml]\n");
    let found = findings(load_text(&text, &dir));
    fs::remove_dir_all(dir)?;
    assert!(starts(
        &found,
        "equipment_types[1]: types[0].id: duplicate of equipment_types[0]: types[0] ('pump')"
    ));
    Ok(())
}

#[test]
fn collisions_with_hand_written_items_name_both() -> TestResult {
    let catalog_clash = config(
        "equipment:
  - { id: P1, type: pump, driver: d, tag_base: 1, params: { base: 0 } }
  - { id: P2, type: pump, driver: d, tag_base: 20, params: { base: 10 } }
  - { id: P3, type: pump, driver: d, tag_base: 21, params: { base: 20 } }
",
    );
    let found = findings(load_eq("eq-clash-id", PACK, &catalog_clash)?);
    assert!(starts(
        &found,
        "equipment[0].tag_base: tag id 1 of 'P1.RUN' collides with tag id 1 of the catalog"
    ));
    assert!(starts(
        &found,
        "equipment[2].tag_base: tag id 21 of 'P3.RUN' collides with tag id 21 of equipment[1]"
    ));

    let dir = temp_dir("eq-clash-name")?;
    fs::write(
        dir.join("catalog.yaml"),
        "schema_version: 1\ntags:\n  - { id: 1, name: P1.RUN, data_type: bool }\n",
    )?;
    fs::write(dir.join("pack.yaml"), PACK)?;
    let found = findings(load_text(&config(&instance("{ base: 0 }")), &dir));
    fs::remove_dir_all(dir)?;
    assert!(starts(
        &found,
        "equipment[0].id: tag 'P1.RUN' collides with tag 'P1.RUN' of the catalog"
    ));
    Ok(())
}

#[test]
fn hand_written_alarm_and_point_on_equipment_tags_collide() -> TestResult {
    let text = format!(
        "{BASE}equipment_types: [pack.yaml]\n{DRIVER}    points:\n      - {{ tag: P1.RUN, area: coil, address: 9, data: u16 }}\n      - {{ tag: A, area: input, address: 7, data: u16 }}\nalarms:\n  - {{ tag: P1.FLOW, hi: 1.0, deadband: 0.0, priority: low }}\n{}",
        instance("{ base: 6 }")
    );
    let found = findings(load_eq("eq-clash-items", PACK, &text)?);
    assert!(starts(
        &found,
        "equipment[0].alarms[0]: alarm on 'P1.FLOW' collides with alarms[0]"
    ));
    assert!(starts(
        &found,
        "equipment[0].points[0]: point of 'P1.RUN' collides with drivers[0].points[0]"
    ));
    Ok(())
}

#[test]
fn address_overlap_names_the_instance() -> TestResult {
    let text = format!(
        "{BASE}equipment_types: [pack.yaml]\n{DRIVER}    points:\n      - {{ tag: A, area: input, address: 4, data: u16 }}\n{}",
        instance("{ base: 1 }")
    );
    let found = findings(load_eq("eq-overlap", PACK, &text)?);
    assert_eq!(
        found,
        ["equipment[0].points[1].address: overlaps drivers[0].points[0] in the same area"]
    );
    Ok(())
}

#[test]
fn type_with_two_alarms_or_points_on_one_tag_is_refused() -> TestResult {
    let pack = PACK
        .replace(
            "    points:",
            "      - { tag: FLOW, hi: 9.0, deadband: 0.5, priority: high }\n    points:",
        )
        .replace(
            "data: f32, word_order: \"${order}\" }",
            "data: f32, word_order: \"${order}\" }\n      - { tag: FLOW, area: input, address: 9, data: f32 }",
        );
    let found = findings(load_eq(
        "eq-dup-tag",
        &pack,
        &config(&instance("{ base: 0 }")),
    )?);
    for want in [
        "equipment_types[0]: types[0].alarms[1].tag: duplicate of alarms[0] ('FLOW')",
        "equipment_types[0]: types[0].points[2].tag: duplicate of points[1] ('FLOW')",
    ] {
        assert!(starts(&found, want), "{want} not in {found:?}");
    }
    Ok(())
}

#[test]
fn duplicate_alarm_tags_are_a_validation_finding() -> TestResult {
    let alarm = "  - { tag: A, hi: 1.0, deadband: 0.0, priority: high }\n";
    let text = config(&format!("alarms:\n{alarm}{alarm}"));
    let found = findings(load_eq("eq-dup-alarm", PACK, &text)?);
    assert!(
        starts(&found, "alarms[1].tag: duplicate of alarms[0] ('A')"),
        "{found:?}"
    );
    Ok(())
}

#[test]
fn integer_limits_beyond_i32_are_accepted() -> TestResult {
    let pack = PACK.replace("lo: \"${low}\"", "hi: 3000000000");
    let found = findings(load_eq(
        "eq-big-int",
        &pack,
        &config(&instance("{ base: 0 }")),
    )?);
    assert!(
        found
            .iter()
            .all(|f| !f.contains("out of range") && !f.contains("representable")),
        "{found:?}"
    );
    let pack = PACK.replace("lo: \"${low}\"", "hi: 9007199254740993");
    let found = findings(load_eq(
        "eq-huge-int",
        &pack,
        &config(&instance("{ base: 0 }")),
    )?);
    assert!(
        found
            .iter()
            .any(|f| f.contains("not exactly representable")),
        "{found:?}"
    );
    Ok(())
}
