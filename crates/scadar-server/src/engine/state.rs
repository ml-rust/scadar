use std::collections::{BTreeMap, BTreeSet};

use scadar_core::{
    AlarmLimits, AlarmMachine, AlarmManager, AlarmPolicy, AlarmPriority, CertWatcher, Cvt,
    FailureBurstDetector, FencingGuard, HaController, ReadbackMonitor, SboGate, SecurityAggregator,
    TagClass, TagDataType, TagId, TagValue, TermSlot, TimeSyncMonitor, WritePolicy,
};
use scadar_worm::ChainHead;

use super::audit::{AuditSetup, Auditor};
use super::error::EngineError;
use super::pair::Pair;
use crate::config::{DriverArea, HaMode, LoadedConfig, RunMode};

/// Engine tuning not carried by the configuration file.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineOptions {
    /// Application name stamped on SIEM events.
    pub app_name: String,
    /// Time allowed for a written value to read back, in milliseconds.
    pub readback_timeout_ms: i64,
    /// Absolute tolerance for a readback match.
    pub readback_tolerance: f64,
    /// Time allowed for a driver to report a write result, in milliseconds.
    pub write_timeout_ms: i64,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            app_name: "scadar".to_owned(),
            readback_timeout_ms: 5_000,
            readback_tolerance: 1e-3,
            write_timeout_ms: 10_000,
        }
    }
}

/// Driver communications state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Comm {
    Unknown,
    Up,
    Down,
}

#[derive(Debug, Clone)]
pub(super) struct DriverLink {
    pub(super) tags: BTreeSet<TagId>,
    pub(super) comm: Comm,
}

#[derive(Debug, Clone)]
pub(super) struct WriteTarget {
    pub(super) driver_id: String,
    pub(super) policy: WritePolicy,
}

#[derive(Debug, Clone)]
pub(super) struct AlarmBinding {
    pub(super) limits: AlarmLimits,
    pub(super) priority: AlarmPriority,
    pub(super) flood_group: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct PendingWrite {
    pub(super) tag_id: TagId,
    pub(super) command_id: String,
    pub(super) value: TagValue,
    pub(super) driver_id: String,
    pub(super) deadline_ms: i64,
}

/// Deterministic SCADA runtime: one [`Engine::step`] maps inputs to outputs with no I/O.
#[derive(Debug)]
pub struct Engine {
    pub(super) node_id: String,
    pub(super) options: EngineOptions,
    pub(super) shadow: bool,
    pub(super) standalone: bool,
    pub(super) last_now: i64,
    pub(super) started: bool,
    pub(super) stopping: bool,
    pub(super) audit: Auditor,
    pub(super) cvt: Cvt,
    pub(super) names: BTreeMap<TagId, String>,
    pub(super) max_age: BTreeMap<TagId, i64>,
    pub(super) classes: BTreeMap<TagId, TagClass>,
    pub(super) data_types: BTreeMap<TagId, TagDataType>,
    pub(super) drivers: BTreeMap<String, DriverLink>,
    pub(super) tag_driver: BTreeMap<TagId, String>,
    pub(super) alarms: AlarmManager,
    pub(super) bindings: BTreeMap<TagId, AlarmBinding>,
    pub(super) sbo: SboGate,
    pub(super) fence: FencingGuard,
    pub(super) ha: HaController,
    pub(super) pair: Option<Pair>,
    pub(super) witness: bool,
    pub(super) write_targets: BTreeMap<TagId, WriteTarget>,
    pub(super) pending: BTreeMap<u64, PendingWrite>,
    pub(super) next_request_id: u64,
    pub(super) readback: ReadbackMonitor,
    pub(super) mismatched: BTreeSet<TagId>,
    pub(super) aggregator: SecurityAggregator,
    pub(super) aggregator_window_ms: i64,
    pub(super) last_flush_ms: i64,
    pub(super) burst: FailureBurstDetector,
    pub(super) timesync: TimeSyncMonitor,
    pub(super) certs: CertWatcher,
}

fn tag_id(loaded: &LoadedConfig, name: &str) -> Result<TagId, EngineError> {
    loaded
        .catalog
        .find_by_name(name)
        .map(|t| TagId(t.id))
        .ok_or_else(|| EngineError::UnknownTagName {
            name: name.to_owned(),
        })
}

/// HA controller and pair state. A pair node mints terms in its own slot of two (the lower
/// HA node id takes even terms, the higher odd), so the two nodes never lead at one term.
fn ha_parts(loaded: &LoadedConfig) -> Result<(HaController, Option<Pair>), EngineError> {
    let cfg = &loaded.config;
    let ha_config = cfg.ha_config();
    let paired = cfg.ha.mode == HaMode::Pair && cfg.mode != RunMode::Shadow;
    let peer_id = cfg.ha.peer_id.clone().unwrap_or_default();
    let slot = u64::from(ha_config.node_id > peer_id);
    let mut ha = HaController::new(ha_config)?;
    if !paired {
        return Ok((ha, None));
    }
    ha = ha.with_term_slot(TermSlot::new(slot, 2)?);
    let pair = Pair {
        peer_id,
        priority: cfg.ha.priority,
        ..Pair::default()
    };
    Ok((ha, Some(pair)))
}

impl Engine {
    /// Build an engine with default [`EngineOptions`].
    pub fn new(loaded: &LoadedConfig, audit: AuditSetup) -> Result<Self, EngineError> {
        Self::with_options(loaded, audit, EngineOptions::default())
    }

    /// Build an engine from a validated configuration, audit chain head, and options.
    pub fn with_options(
        loaded: &LoadedConfig,
        audit: AuditSetup,
        options: EngineOptions,
    ) -> Result<Self, EngineError> {
        if options.readback_timeout_ms <= 0 || options.write_timeout_ms <= 0 {
            return Err(EngineError::InvalidOption {
                reason: "readback and write timeouts must be positive",
            });
        }
        let cfg = &loaded.config;
        let catalog = &loaded.catalog;
        let mut drivers = BTreeMap::new();
        let mut tag_driver = BTreeMap::new();
        let mut write_targets = BTreeMap::new();
        for spec in &cfg.drivers {
            let mut tags = BTreeSet::new();
            for point in &spec.points {
                let id = tag_id(loaded, &point.tag)?;
                tags.insert(id);
                tag_driver.entry(id).or_insert_with(|| spec.id.clone());
                if matches!(point.area, DriverArea::Holding | DriverArea::Coil) {
                    let policy = catalog
                        .find_by_id(id.0)
                        .map(|t| t.write_policy)
                        .unwrap_or_default();
                    write_targets.entry(id).or_insert_with(|| WriteTarget {
                        driver_id: spec.id.clone(),
                        policy,
                    });
                }
            }
            drivers.insert(
                spec.id.clone(),
                DriverLink {
                    tags,
                    comm: Comm::Unknown,
                },
            );
        }
        let mut alarms = AlarmManager::new(AlarmPolicy::default())?;
        let mut bindings = BTreeMap::new();
        for spec in &cfg.alarms {
            let id = tag_id(loaded, &spec.tag)?;
            let limits = AlarmLimits {
                hi: spec.hi,
                lo: spec.lo,
                deadband: spec.deadband,
            };
            limits.validate()?;
            if bindings.contains_key(&id) {
                return Err(EngineError::DuplicateAlarm {
                    tag: spec.tag.clone(),
                });
            }
            alarms.insert(AlarmMachine::new(id).with_priority(spec.priority))?;
            bindings.insert(
                id,
                AlarmBinding {
                    limits,
                    priority: spec.priority,
                    flood_group: spec.flood_group.clone(),
                },
            );
        }
        let sec = &cfg.security;
        let (ha, pair) = ha_parts(loaded)?;
        Ok(Self {
            node_id: cfg.node.id.clone(),
            shadow: cfg.mode == RunMode::Shadow,
            standalone: cfg.ha.mode == HaMode::Standalone,
            last_now: 0,
            started: false,
            stopping: false,
            audit: Auditor::new(audit)?,
            cvt: Cvt::new(),
            names: catalog
                .tags
                .iter()
                .map(|t| (TagId(t.id), t.name.clone()))
                .collect(),
            max_age: catalog.max_age_map(),
            classes: catalog.class_map(),
            data_types: catalog
                .tags
                .iter()
                .map(|t| (TagId(t.id), t.data_type))
                .collect(),
            drivers,
            tag_driver,
            alarms,
            bindings,
            sbo: SboGate::new(cfg.sbo)?,
            fence: FencingGuard::new(),
            ha,
            pair,
            witness: false,
            write_targets,
            pending: BTreeMap::new(),
            next_request_id: 1,
            readback: ReadbackMonitor::new(options.readback_tolerance)?,
            mismatched: BTreeSet::new(),
            aggregator: SecurityAggregator::new(sec.aggregator)?,
            aggregator_window_ms: sec.aggregator.window_ms,
            last_flush_ms: 0,
            burst: FailureBurstDetector::from_config(&sec.burst)?
                .with_origin(cfg.node.id.clone(), options.app_name.clone()),
            timesync: TimeSyncMonitor::new(sec.timesync)?,
            certs: CertWatcher::new(),
            options,
        })
    }

    /// Head of the audit chain: the next sequence and the hash it links to.
    #[must_use]
    pub const fn audit_head(&self) -> &ChainHead {
        self.audit.head()
    }

    /// Current Value Table.
    #[must_use]
    pub const fn cvt(&self) -> &Cvt {
        &self.cvt
    }

    /// HA controller state.
    #[must_use]
    pub const fn ha(&self) -> &HaController {
        &self.ha
    }

    /// Alarm manager state.
    #[must_use]
    pub const fn alarms(&self) -> &AlarmManager {
        &self.alarms
    }

    pub(super) fn tag_name(&self, tag: TagId) -> String {
        self.names
            .get(&tag)
            .cloned()
            .unwrap_or_else(|| tag.0.to_string())
    }
}
