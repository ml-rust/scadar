use std::fs;
use std::path::{Path, PathBuf};

use scadar_core::TagCatalogConfig;

use super::*;

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

const CATALOG: &str = "schema_version: 1\ntags:\n  - { id: 1, name: A, data_type: float }\n  - { id: 2, name: B, data_type: bool }\n";

pub(super) const BASE: &str = "\
schema_version: 1
node: { id: n, site: s }
http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }
catalog: catalog.yaml
storage:
  db_path: db
  spill: { path: spill, max_bytes: 1024, sync: every_n(4) }
  memory_capacity: 10
  sdt_defaults: { deviation: 0.1, max_interval_ms: 1000 }
audit:
  signer: { kid: k, seed: 'env:SEED' }
auth: { store_path: users }
";

const DRIVER: &str = "\
drivers:
  - id: d
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 100
    timeout_ms: 100
    watchdog_timeout_ms: 1000
";

fn catalog() -> Result<TagCatalogConfig, scadar_core::CoreError> {
    TagCatalogConfig::from_yaml_str(CATALOG)
}

pub(super) fn issues_for(yaml: &str) -> Result<Vec<ConfigIssue>, Box<dyn std::error::Error>> {
    Ok(validate(&parse(yaml)?, &catalog()?))
}

pub(super) fn has(issues: &[ConfigIssue], path: &str) -> bool {
    issues.iter().any(|i| i.path == path)
}

fn driver_with(points: &str, extra: &str) -> String {
    format!("{BASE}{DRIVER}{extra}    points:\n{points}")
}

pub(super) fn temp_dir(name: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!("scadar-server-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn golden_example_loads() -> TestResult {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/server/scadar.yaml");
    let loaded = load(&path)?;
    assert_eq!(loaded.config.drivers.len(), 1);
    assert_eq!(loaded.catalog.tags.len(), 6);
    assert!(
        loaded
            .catalog_path
            .ends_with("examples/server/catalog.yaml")
    );
    Ok(())
}

#[test]
fn minimal_config_is_valid() -> TestResult {
    assert!(issues_for(BASE)?.is_empty());
    Ok(())
}

#[test]
fn unknown_field_rejected() {
    let yaml = format!("{BASE}bogus: 1\n");
    assert!(matches!(parse(&yaml), Err(ServerError::Parse { .. })));
}

#[test]
fn schema_version_mismatch_rejected() {
    let yaml = BASE.replace("schema_version: 1", "schema_version: 2");
    assert!(matches!(
        parse(&yaml),
        Err(ServerError::UnsupportedSchemaVersion {
            expected: 1,
            found: 2
        })
    ));
}

fn with_epoch(value: &str) -> String {
    BASE.replace(
        "seed: 'env:SEED' }",
        &format!("seed: 'env:SEED' }}\n  epoch: {value}"),
    )
}

#[test]
fn epoch_accepts_number_and_secret() -> TestResult {
    let numeric = parse(&with_epoch("7"))?;
    assert_eq!(numeric.audit.epoch, EpochSource::Fixed(7));
    let secret = parse(&with_epoch("'env:EP'"))?;
    assert_eq!(
        secret.audit.epoch,
        EpochSource::Secret(SecretSource::Env("EP".to_owned()))
    );
    Ok(())
}

#[test]
fn bad_secret_source_rejected() {
    let yaml = BASE.replace("env:SEED", "plain-text");
    assert!(parse(&yaml).is_err());
}

#[test]
fn tick_out_of_range_rejected() -> TestResult {
    let issues = issues_for(&BASE.replace("tick_ms: 250", "tick_ms: 100"))?;
    assert!(has(&issues, "http.tick_ms"));
    Ok(())
}

#[test]
fn unknown_tags_rejected_with_paths() -> TestResult {
    let yaml = format!(
        "{}alarms:\n  - {{ tag: NOPE, hi: 1.0, deadband: 0.0, priority: high }}\n",
        driver_with(
            "      - { tag: A, area: input, address: 0, data: u16 }\n      - { tag: NOPE, area: input, address: 1, data: u16 }\n",
            ""
        )
    );
    let issues = issues_for(&yaml)?;
    assert!(has(&issues, "alarms[0].tag"));
    assert!(has(&issues, "drivers[0].points[1].tag"));
    assert!(!has(&issues, "drivers[0].points[0].tag"));
    Ok(())
}

#[test]
fn duplicate_and_overlapping_points_rejected() -> TestResult {
    let pts = "      - { tag: A, area: input, address: 4, data: f32 }\n      - { tag: A, area: input, address: 5, data: u16 }\n      - { tag: A, area: input, address: 4, data: u16 }\n      - { tag: A, area: holding, address: 4, data: u16 }\n";
    let issues = issues_for(&driver_with(pts, ""))?;
    assert!(has(&issues, "drivers[0].points[1].address"));
    assert!(has(&issues, "drivers[0].points[2].address"));
    assert!(!has(&issues, "drivers[0].points[3].address"));
    Ok(())
}

#[test]
fn fence_register_collision_and_shadow() -> TestResult {
    let pts = "      - { tag: A, area: holding, address: 9, data: f32 }\n";
    let issues = issues_for(&driver_with(pts, "    fence_register: 10\n"))?;
    assert!(has(&issues, "drivers[0].fence_register"));
    let shadow =
        driver_with(pts, "    fence_register: 20\n").replace("node:", "mode: shadow\nnode:");
    assert!(has(&issues_for(&shadow)?, "drivers[0].fence_register"));
    Ok(())
}

#[test]
fn shadow_forbids_ha_pair() -> TestResult {
    let yaml = format!("mode: shadow\n{BASE}ha: {{ mode: pair, peer_url: 'http://p' }}\n");
    assert!(has(&issues_for(&yaml)?, "ha.mode"));
    Ok(())
}

#[test]
fn storage_rules() -> TestResult {
    let yaml = BASE
        .replace("db_path: db", "db_path: ''")
        .replace("deviation: 0.1", "deviation: -1.0")
        .replace("every_n(4)", "every_n(0)");
    let issues = issues_for(&yaml)?;
    assert!(has(&issues, "storage.db_path"));
    assert!(has(&issues, "storage.sdt_defaults"));
    assert!(has(&issues, "storage.spill.sync"));
    Ok(())
}

#[test]
fn duplicate_driver_ids_rejected() -> TestResult {
    let second = DRIVER.trim_start_matches("drivers:\n");
    let yaml = format!("{BASE}{DRIVER}{second}");
    assert!(has(&issues_for(&yaml)?, "drivers[1].id"));
    Ok(())
}

#[test]
fn all_errors_reported_together() -> TestResult {
    let yaml = BASE
        .replace("tick_ms: 250", "tick_ms: 9")
        .replace("max_clients: 4", "max_clients: 0");
    assert!(issues_for(&yaml)?.len() >= 2);
    Ok(())
}

#[test]
fn secret_parse_rules() -> TestResult {
    assert_eq!(
        SecretSource::parse("env:A_1")?,
        SecretSource::Env("A_1".into())
    );
    assert_eq!(
        SecretSource::parse("file:/x/y")?,
        SecretSource::File(PathBuf::from("/x/y"))
    );
    for bad in ["", "env:", "env:A B", "file:", "literal", "ENV:A"] {
        assert!(SecretSource::parse(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn secret_env_resolution() -> TestResult {
    assert!(!SecretSource::Env("PATH".into()).resolve()?.is_empty());
    let missing = SecretSource::Env("SCADAR_SERVER_TEST_SURELY_UNSET".into());
    assert!(matches!(
        missing.resolve(),
        Err(ServerError::SecretEnvUnavailable { .. })
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn secret_file_permissions() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("secret")?;
    let file = dir.join("seed");
    fs::write(&file, "abc123\n")?;
    let src = SecretSource::File(file.clone());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        src.resolve(),
        Err(ServerError::SecretFileInsecure { mode: 0o644, .. })
    ));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    assert_eq!(src.resolve()?.as_str(), "abc123");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn relative_catalog_resolves_against_config_dir() -> TestResult {
    let dir = temp_dir("rel")?;
    fs::create_dir_all(dir.join("sub"))?;
    fs::write(dir.join("sub/catalog.yaml"), CATALOG)?;
    fs::write(
        dir.join("cfg.yaml"),
        BASE.replace("catalog.yaml", "sub/catalog.yaml"),
    )?;
    let loaded = load(&dir.join("cfg.yaml"))?;
    assert_eq!(loaded.catalog_path, dir.join("sub/catalog.yaml"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn load_reports_validation_list() -> TestResult {
    let dir = temp_dir("val")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    fs::write(
        dir.join("cfg.yaml"),
        BASE.replace("tick_ms: 250", "tick_ms: 9"),
    )?;
    match load(&dir.join("cfg.yaml")) {
        Err(ServerError::Validation { issues }) => assert!(has(&issues, "http.tick_ms")),
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn partial_auth_config_parses() -> TestResult {
    let yaml = BASE.replace(
        "auth: { store_path: users }",
        "auth: { store_path: users, config: { idle_timeout_ms: 60000 } }",
    );
    let cfg = parse(&yaml)?;
    assert_eq!(cfg.auth.config.idle_timeout_ms, 60_000);
    assert!(validate(&cfg, &catalog()?).is_empty());
    Ok(())
}

const PAIR: &str = "\
ha:
  mode: pair
  peer_url: 'http://10.0.0.2:8080'
  peer_id: m
  peer_secret: 'env:PAIR_SECRET'
  poll_ms: 500
  priority: 10
  config: { node_id: n, lease_duration_ms: 1500, clock_skew_margin_ms: 200, min_plc_reachability_pct: 50, require_witness: false }
";

#[test]
fn pair_config_is_valid() -> TestResult {
    let yaml = format!("{BASE}{PAIR}");
    assert!(issues_for(&yaml)?.is_empty(), "{:?}", issues_for(&yaml)?);
    let cfg = parse(&yaml)?;
    assert_eq!(cfg.ha.priority, 10);
    assert_eq!(cfg.ha.peer_id.as_deref(), Some("m"));
    Ok(())
}

#[test]
fn pair_defaults_need_no_witness_and_standalone_ignores_peer_fields() -> TestResult {
    let pair = format!(
        "{BASE}ha: {{ mode: pair, peer_url: 'http://p:1', peer_id: m, peer_secret: 'env:S' }}\n"
    );
    assert!(issues_for(&pair)?.is_empty(), "{:?}", issues_for(&pair)?);
    let cfg = parse(&pair)?;
    assert!(!cfg.ha_config().require_witness);
    assert_eq!(cfg.ha.poll_ms, DEFAULT_HA_POLL_MS);
    let standalone =
        format!("{BASE}ha: {{ mode: standalone, peer_url: 'nonsense', poll_ms: 0, peer_id: n }}\n");
    assert!(issues_for(&standalone)?.is_empty());
    assert!(parse(BASE)?.ha_config().require_witness);
    Ok(())
}

#[test]
fn pair_requires_peer_fields() -> TestResult {
    let issues = issues_for(&format!("{BASE}ha: {{ mode: pair }}\n"))?;
    for path in ["ha.peer_url", "ha.peer_id", "ha.peer_secret"] {
        assert!(has(&issues, path), "missing {path}: {issues:?}");
    }
    Ok(())
}

#[test]
fn pair_rejects_bad_values() -> TestResult {
    let cases = [
        (
            "peer_url: 'http://10.0.0.2:8080'",
            "peer_url: 'https://p:1'",
            "ha.peer_url",
        ),
        (
            "peer_url: 'http://10.0.0.2:8080'",
            "peer_url: 'http://p'",
            "ha.peer_url",
        ),
        (
            "peer_url: 'http://10.0.0.2:8080'",
            "peer_url: 'http://p:1/x'",
            "ha.peer_url",
        ),
        ("peer_id: m", "peer_id: n", "ha.peer_id"),
        ("peer_id: m", "peer_id: ' '", "ha.peer_id"),
        ("poll_ms: 500", "poll_ms: 0", "ha.poll_ms"),
        (
            "poll_ms: 500",
            "poll_ms: 501",
            "ha.config.lease_duration_ms",
        ),
        ("node_id: n,", "node_id: other,", "ha.config.node_id"),
        (
            "require_witness: false",
            "require_witness: true",
            "ha.config.require_witness",
        ),
    ];
    for (from, to, path) in cases {
        let yaml = format!("{BASE}{}", PAIR.replace(from, to));
        let issues = issues_for(&yaml)?;
        assert!(has(&issues, path), "{to}: expected {path}, got {issues:?}");
    }
    Ok(())
}

#[test]
fn pair_peer_secret_must_be_a_source() {
    let yaml = format!("{BASE}{}", PAIR.replace("'env:PAIR_SECRET'", "plain-text"));
    assert!(parse(&yaml).is_err());
}

#[test]
fn scoped_load_refuses_catalog_outside_config_dir() -> TestResult {
    let dir = temp_dir("scope")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    for bad in ["../catalog.yaml", "/etc/catalog.yaml", "a/../catalog.yaml"] {
        let text = BASE.replace("catalog.yaml", bad);
        match load_text_scoped(&text, &dir) {
            Err(ServerError::CatalogScope) => {}
            other => return Err(format!("{bad}: unexpected {other:?}").into()),
        }
    }
    assert!(load_text_scoped(BASE, &dir).is_ok());
    // Startup load of a trusted file keeps resolving any path.
    let outside = BASE.replace("catalog.yaml", "../catalog.yaml");
    assert!(!matches!(
        load_text(&outside, &dir),
        Err(ServerError::CatalogScope)
    ));
    fs::remove_dir_all(dir)?;
    Ok(())
}
