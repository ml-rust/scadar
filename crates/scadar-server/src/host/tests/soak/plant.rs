//! Scripted plant of the virtual soak: catalog, node config, process values, and the fault
//! schedule, all as integer functions of elapsed virtual time.

use std::error::Error;
use std::path::PathBuf;

use scadar_core::TagCatalogConfig;

use crate::config::{LoadedConfig, parse};

/// Engine step and driver poll period.
pub(super) const TICK_MS: u64 = 1_000;
/// Virtual start time (Unix ms).
pub(super) const START_MS: u64 = 1_700_000_000_000;
/// One virtual minute.
pub(super) const MINUTE_MS: u64 = 60_000;
/// One virtual hour.
pub(super) const HOUR_MS: u64 = 3_600_000;

/// Alarmed wet well level (x100 m).
pub(super) const LEVEL: (u32, u16) = (1, 0);
/// Compliance-class effluent flow (x10 m3/h): every change is a critical record.
pub(super) const FLOW: (u32, u16) = (2, 1);
/// Noisy telemetry pressure (x100 bar), stored through SDT.
pub(super) const PRESSURE: (u32, u16) = (3, 2);
/// SBO setpoint (x10 %).
pub(super) const SETPOINT: (u32, u16) = (4, 3);
/// Driver id.
pub(super) const DRIVER: &str = "plc-soak";
/// Operator login.
pub(super) const OPERATOR: &str = "op.soak";
/// Operator password.
pub(super) const PASSWORD: &str = "soak-pass-0001";

const CATALOG: &str = "\
schema_version: 1
tags:
  - { id: 1, name: LEVEL, data_type: float, unit: m }
  - { id: 2, name: FLOW, data_type: float, unit: m3/h, class: compliance }
  - { id: 3, name: PRESSURE, data_type: float, unit: bar }
  - { id: 4, name: SETPOINT, data_type: float, unit: '%', write_policy: sbo }
";

const CONFIG: &str = "\
schema_version: 1
node: { id: soak-node, site: soak }
http: { bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 1000 }
catalog: catalog.yaml
alarms:
  - { tag: LEVEL, hi: 4.5, deadband: 0.1, priority: high }
drivers:
  - id: plc-soak
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 1000
    timeout_ms: 300
    watchdog_timeout_ms: 3000
    points:
      - { tag: LEVEL, area: holding, address: 0, scale: 0.01, data: u16 }
      - { tag: FLOW, area: holding, address: 1, scale: 0.1, data: u16 }
      - { tag: PRESSURE, area: holding, address: 2, scale: 0.01, data: u16 }
      - { tag: SETPOINT, area: holding, address: 3, scale: 0.1, data: u16 }
storage:
  db_path: data/historian.db
  spill: { path: data/critical.spill, max_bytes: 67108864, sync: every_append }
  memory_capacity: 64
  sdt_defaults: { deviation: 0.05, max_interval_ms: 60000 }
audit:
  signer: { kid: soak, seed: 'env:SOAK_SEED' }
auth: { store_path: users }
sbo: { ttl_ms: 5000, require_second_approver: false }
";

/// Parsed config and catalog of the standalone soak node.
pub(super) fn loaded() -> Result<LoadedConfig, Box<dyn Error>> {
    Ok(LoadedConfig {
        config: parse(CONFIG)?,
        catalog: TagCatalogConfig::from_yaml_str(CATALOG)?,
        catalog_path: PathBuf::from("catalog.yaml"),
    })
}

/// Deterministic noise source (64-bit LCG).
#[derive(Debug)]
pub(super) struct Noise(u64);

impl Noise {
    pub(super) const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next value in `0..span`.
    pub(super) fn below(&mut self, span: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % span.max(1)
    }
}

/// What the plant and the faults do at one elapsed time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Slot {
    /// Level forced above the high limit: 2 minutes in every 20.
    pub(super) excursion: bool,
    /// Driver polls fail: 3 minutes every third hour.
    pub(super) comm_loss: bool,
    /// Every store write fails: 15 minutes every fifth hour, overlapping an excursion and
    /// an SBO write.
    pub(super) storage_outage: bool,
    /// SBO select (second 0) or operate (second 1) at minutes 15 and 30.
    pub(super) sbo: Option<SboStep>,
    /// One failed login at the top of each hour.
    pub(super) auth_failure: bool,
}

/// Phase of an SBO command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SboStep {
    Select,
    Operate,
}

/// Schedule at `elapsed_ms` since the start.
pub(super) const fn slot(elapsed_ms: u64) -> Slot {
    let hour = elapsed_ms / HOUR_MS;
    let minute = (elapsed_ms % HOUR_MS) / MINUTE_MS;
    let second = (elapsed_ms % MINUTE_MS) / 1_000;
    let sbo_minute = minute == 15 || minute == 30;
    Slot {
        excursion: matches!(minute % 20, 5 | 6),
        comm_loss: hour % 3 == 1 && minute >= 50 && minute < 53,
        storage_outage: hour % 5 == 2 && minute >= 20 && minute < 35,
        sbo: match (sbo_minute, second) {
            (true, 0) => Some(SboStep::Select),
            (true, 1) => Some(SboStep::Operate),
            _ => None,
        },
        auth_failure: minute == 0 && second == 0,
    }
}

/// Register words `(level, flow, pressure)` at `elapsed_ms`.
pub(super) fn process_words(
    elapsed_ms: u64,
    excursion: bool,
    noise: &mut Noise,
) -> Result<[u16; 3], Box<dyn Error>> {
    let s = elapsed_ms / 1_000;
    let pos = s % 7_200;
    let ramp = (if pos < 3_600 { pos } else { 7_200 - pos }) * 100 / 3_600;
    let level = if excursion {
        500 + noise.below(10)
    } else {
        200 + ramp + noise.below(10)
    };
    let flow = 1_000 + (s % 600) + noise.below(20);
    let pressure = 300 + noise.below(50);
    Ok([
        u16::try_from(level)?,
        u16::try_from(flow)?,
        u16::try_from(pressure)?,
    ])
}
