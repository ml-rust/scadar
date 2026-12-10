//! Shared fixtures for engine tests.

use std::error::Error;
use std::path::PathBuf;

use scadar_core::{
    AuthConfig, AuthSession, CredentialStore, IngestTier, LoginChannel, PasswordHasherPolicy,
    Quality, Role, TagCatalogConfig, TagId, TagValue, VtqSample,
};
use scadar_store::IngestItem;
use scadar_worm::{Ed25519SoftwareSigner, WormRecord};

use crate::config::{LoadedConfig, parse};
use crate::engine::{AuditSetup, Engine, EngineInput, OperatorAction, OperatorCommand, Outputs};

pub(super) type TestResult = Result<(), Box<dyn Error>>;

pub(super) const LEVEL: u32 = 1;
pub(super) const VALVE: u32 = 2;
pub(super) const PUMP: u32 = 3;
pub(super) const FLOW: u32 = 4;
pub(super) const DRIVER: &str = "plc-1";

const CATALOG: &str = "\
schema_version: 1
tags:
  - { id: 1, name: LEVEL, data_type: float, max_age_ms: 1000 }
  - { id: 2, name: VALVE, data_type: float, write_policy: single }
  - { id: 3, name: PUMP, data_type: bool, write_policy: sbo }
  - { id: 4, name: FLOW, data_type: float, class: compliance }
";

fn config_yaml(mode: &str) -> String {
    format!(
        "\
schema_version: 1
node: {{ id: node-a, site: s }}
mode: {mode}
http: {{ bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }}
catalog: catalog.yaml
alarms:
  - {{ tag: LEVEL, hi: 4.5, lo: 0.5, deadband: 0.1, priority: high, flood_group: tank }}
drivers:
  - id: {DRIVER}
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 100
    timeout_ms: 100
    watchdog_timeout_ms: 1000
    points:
      - {{ tag: LEVEL, area: input, address: 0, data: f32 }}
      - {{ tag: VALVE, area: holding, address: 10, data: f32 }}
      - {{ tag: PUMP, area: coil, address: 0, data: u16 }}
      - {{ tag: FLOW, area: input, address: 2, data: f32 }}
storage:
  db_path: db
  spill: {{ path: spill, max_bytes: 1024, sync: every_append }}
  memory_capacity: 10
  sdt_defaults: {{ deviation: 0.1, max_interval_ms: 1000 }}
audit:
  signer: {{ kid: k, seed: 'env:SEED' }}
auth: {{ store_path: users }}
"
    )
}

pub(super) fn loaded(mode: &str) -> Result<LoadedConfig, Box<dyn Error>> {
    Ok(LoadedConfig {
        config: parse(&config_yaml(mode))?,
        catalog: TagCatalogConfig::from_yaml_str(CATALOG)?,
        catalog_path: PathBuf::from("catalog.yaml"),
        source: crate::config::ConfigSource::default(),
        mimics: Vec::new(),
    })
}

pub(super) fn setup() -> AuditSetup {
    AuditSetup {
        signer: Box::new(Ed25519SoftwareSigner::from_seed("k", [7; 32])),
        epoch: 1,
        head: None,
    }
}

pub(super) fn engine(mode: &str) -> Result<Engine, Box<dyn Error>> {
    Ok(Engine::new(&loaded(mode)?, setup())?)
}

/// Log in `user` (`operator` or `engineer` role by name) at time zero.
pub(super) fn session(user: &str) -> Result<AuthSession, Box<dyn Error>> {
    let mut store = CredentialStore::new(AuthConfig {
        hasher: PasswordHasherPolicy::argon2id(19_456, 2, 1)?,
        ..AuthConfig::default()
    })?;
    let role = if user.starts_with("eng") {
        Role::Engineer
    } else {
        Role::Operator
    };
    store.upsert_user(user, role, "secret-pass-1", b"salt-0123456789ab")?;
    Ok(store.authenticate(user, "secret-pass-1", LoginChannel::LocalConsole, 0)?)
}

pub(super) fn sample(tag: u32, value: TagValue, ts: i64) -> VtqSample {
    VtqSample::new(TagId(tag), value, ts, Quality::Good)
}

pub(super) fn readings(samples: Vec<VtqSample>) -> EngineInput {
    EngineInput::Readings {
        driver_id: DRIVER.to_owned(),
        readings: samples,
    }
}

pub(super) fn level(value: f64, ts: i64) -> EngineInput {
    readings(vec![sample(LEVEL, TagValue::Float(value), ts)])
}

pub(super) fn op(session: &AuthSession, id: u64, action: OperatorAction) -> EngineInput {
    EngineInput::Operator(OperatorCommand {
        correlation_id: id,
        session: session.clone(),
        action,
    })
}

pub(super) fn records(out: &Outputs) -> Vec<&WormRecord> {
    out.ingest
        .iter()
        .filter_map(|(tier, item)| match (tier, item) {
            (IngestTier::Critical, IngestItem::Audit(r)) => Some(r),
            _ => None,
        })
        .collect()
}

pub(super) fn event_types(out: &Outputs) -> Vec<&str> {
    records(out)
        .into_iter()
        .map(|r| r.event_type.as_str())
        .collect()
}

/// Engine whose driver is up and which leads after one warm-up step at `t = 1_000`.
pub(super) fn leading_engine() -> Result<(Engine, Outputs), Box<dyn Error>> {
    let mut e = engine("full")?;
    let warm = e.step(1_000, vec![level(2.0, 1_000)]);
    let lead = e.step(1_100, vec![]);
    if !e.ha().can_open_plc_write_socket(1_100) {
        return Err("engine did not take leadership".into());
    }
    let mut out = warm;
    out.ingest.extend(lead.ingest);
    Ok((e, out))
}

pub(super) fn ok_reply(out: &Outputs, id: u64) -> TestResult {
    let reply = out
        .replies
        .iter()
        .find(|r| r.correlation_id == id)
        .ok_or("missing reply")?;
    reply.result.clone()?;
    Ok(())
}
