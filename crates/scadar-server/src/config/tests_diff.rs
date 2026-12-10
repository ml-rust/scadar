//! Classification of configuration changes by [`ConfigDiff`].

use std::error::Error;
use std::path::PathBuf;

use scadar_core::TagCatalogConfig;

use super::{
    ApplyMode, ChangeClass, ChangeGroup, ChangeKind, ConfigDiff, ConfigSource, LoadedConfig, parse,
};

type TestResult = Result<(), Box<dyn Error>>;

const CATALOG: &str = "\
schema_version: 1
tags:
  - { id: 1, name: LEVEL, data_type: float, unit: m }
  - { id: 2, name: VALVE, data_type: float, write_policy: single }
";

const CONFIG: &str = "\
schema_version: 1
node: { id: node-a, site: s }
http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }
catalog: catalog.yaml
alarms:
  - { tag: LEVEL, hi: 4.5, deadband: 0.1, priority: high, flood_group: tank }
drivers:
  - id: plc-1
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 100
    timeout_ms: 100
    watchdog_timeout_ms: 1000
    points:
      - { tag: LEVEL, area: input, address: 0, data: u16 }
      - { tag: VALVE, area: holding, address: 1, data: u16 }
storage:
  db_path: db
  spill: { path: spill, max_bytes: 1024, sync: every_append }
  memory_capacity: 10
  sdt_defaults: { deviation: 0.1, max_interval_ms: 1000 }
audit:
  signer: { kid: k, seed: 'env:SEED' }
auth: { store_path: users }
";

fn loaded(config: &str, catalog: &str) -> Result<LoadedConfig, Box<dyn Error>> {
    Ok(LoadedConfig {
        config: parse(config)?,
        catalog: TagCatalogConfig::from_yaml_str(catalog)?,
        catalog_path: PathBuf::from("catalog.yaml"),
        source: ConfigSource::default(),
        mimics: Vec::new(),
    })
}

fn diff(config: &str, catalog: &str) -> Result<ConfigDiff, Box<dyn Error>> {
    Ok(ConfigDiff::between(
        &loaded(CONFIG, CATALOG)?,
        &loaded(config, catalog)?,
    ))
}

#[test]
fn identical_configs_have_no_changes() -> TestResult {
    let d = diff(CONFIG, CATALOG)?;
    assert!(d.is_empty());
    assert!(!d.sensitive());
    assert_eq!(d.render(), "no changes\n");
    Ok(())
}

#[test]
fn descriptive_and_tuning_changes_are_safe() -> TestResult {
    let config = CONFIG
        .replace("flood_group: tank", "flood_group: tank-2")
        .replace("poll_ms: 100", "poll_ms: 250");
    let catalog = CATALOG.replace("unit: m", "unit: cm");
    let d = diff(&config, &catalog)?;
    assert_eq!(d.changes.len(), 3);
    assert!(!d.sensitive());
    assert_eq!(d.needs_node_restart().count(), 0);
    assert!(d.restarted_drivers().contains("plc-1"));
    let groups: Vec<ChangeGroup> = d.changes.iter().map(|c| c.group).collect();
    assert_eq!(
        groups,
        vec![ChangeGroup::Tag, ChangeGroup::Alarm, ChangeGroup::Driver]
    );
    Ok(())
}

#[test]
fn limits_scaling_addresses_and_write_policy_are_sensitive() -> TestResult {
    let config = CONFIG
        .replace("hi: 4.5", "hi: 4.8")
        .replace("address: 1, data: u16", "address: 7, data: u16");
    let catalog = CATALOG.replace("write_policy: single", "write_policy: sbo");
    let d = diff(&config, &catalog)?;
    assert!(d.sensitive());
    assert!(d.changes.iter().all(|c| c.class == ChangeClass::Sensitive));
    let hi = d
        .changes
        .iter()
        .find(|c| c.field.as_deref() == Some("hi"))
        .ok_or("no hi change")?;
    assert_eq!(
        (hi.old.as_deref(), hi.new.as_deref()),
        (Some("4.5"), Some("4.8"))
    );
    assert_eq!(hi.apply, ApplyMode::Hot);
    let address = d
        .changes
        .iter()
        .find(|c| c.field.as_deref() == Some("points[VALVE].address"))
        .ok_or("no address change")?;
    assert_eq!(address.apply, ApplyMode::DriverRestart);
    assert!(
        d.changes
            .iter()
            .any(|c| c.group == ChangeGroup::WritePolicy && c.apply == ApplyMode::Hot)
    );
    let text = d.render();
    assert!(text.contains("[write-policy]"));
    assert!(text.contains("~ LEVEL hi: 4.5 -> 4.8  [sensitive]"));
    Ok(())
}

#[test]
fn alarm_added_and_removed_are_reported() -> TestResult {
    let config = CONFIG.replace(
        "  - { tag: LEVEL, hi: 4.5, deadband: 0.1, priority: high, flood_group: tank }",
        "  - { tag: VALVE, lo: 1.0, deadband: 0.1, priority: low }",
    );
    let d = diff(&config, CATALOG)?;
    let kinds: Vec<(&str, ChangeKind)> = d
        .changes
        .iter()
        .map(|c| (c.subject.as_str(), c.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![("LEVEL", ChangeKind::Removed), ("VALVE", ChangeKind::Added)]
    );
    Ok(())
}

#[test]
fn bind_storage_ha_and_new_tags_need_a_node_restart() -> TestResult {
    let config = CONFIG
        .replace("127.0.0.1:8080", "127.0.0.1:9090")
        .replace("db_path: db", "db_path: db2");
    let catalog = format!("{CATALOG}  - {{ id: 3, name: PUMP, data_type: bool }}\n");
    let d = diff(&config, &catalog)?;
    let restart: Vec<&str> = d.needs_node_restart().map(|c| c.subject.as_str()).collect();
    assert_eq!(restart, vec!["PUMP", "http", "storage"]);
    assert!(d.render().contains("require a node restart"));
    Ok(())
}
