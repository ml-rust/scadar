use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use scadar_core::IngestStats;
use serde::Serialize;

use super::alarm_board::AlarmBoard;
use super::ha_replica::ReplicaHub;
use super::ha_state::{HaCell, HaHealth};
use super::health_auth::{AuthHealth, OidcHealth};
use super::health_sparkplug::{SparkplugCell, SparkplugHealth};

/// Driver communications state as seen by the engine thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommState {
    /// No poll result yet.
    Unknown,
    /// Last poll succeeded.
    Up,
    /// Communications lost.
    Down,
}

impl CommState {
    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Up,
            2 => Self::Down,
            _ => Self::Unknown,
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Up => 1,
            Self::Down => 2,
        }
    }
}

/// Health of one driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriverHealth {
    /// Driver id.
    pub id: String,
    /// Communications state.
    pub comm: CommState,
    /// True when no good poll happened within the watchdog timeout.
    pub watchdog_expired: bool,
    /// Clock time of the last good poll, or the start time before one.
    pub last_ok_ms: u64,
    /// Last communications failure, if any.
    pub last_error: Option<String>,
}

/// Health of the ingest queue and storage thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StorageHealth {
    /// Critical items held in memory.
    pub queue_critical: usize,
    /// Pending telemetry tags.
    pub queue_telemetry: usize,
    /// Critical items held in the spill.
    pub spill_items: usize,
    /// Spill file length in bytes.
    pub spill_bytes: u64,
    /// True while the storage-degraded condition is active.
    pub degraded: bool,
    /// False after a failed delivery until the next successful one.
    pub store_ok: bool,
    /// Critical items delivered.
    pub delivered_critical: u64,
    /// Telemetry items delivered.
    pub delivered_telemetry: u64,
    /// Telemetry items dropped after a store failure.
    pub telemetry_dropped: u64,
    /// Critical items the queue refused (memory and spill both full or failing).
    pub critical_rejected: u64,
    /// Failed deliveries and acknowledges.
    pub store_failures: u64,
}

/// State of the OPC UA server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpcUaServerHealth {
    /// `opcua_server.enabled` in the configuration.
    pub enabled: bool,
    /// True while the server accepts connections.
    pub up: bool,
    /// Open client sessions.
    pub sessions: u64,
}

/// State of the web front end's transport security.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HttpHealth {
    /// True when the web API is served over HTTPS (`http.tls` set).
    pub tls: bool,
    /// End of validity of the HTTPS leaf certificate, Unix milliseconds.
    pub tls_not_after_ms: Option<i64>,
    /// True when the HTTPS leaf certificate expires within 30 days.
    pub tls_expiring: bool,
    /// True when the web API is served in clear text on a non-loopback address.
    pub cleartext_remote: bool,
}

/// Point-in-time host health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthReport {
    /// Storage open, audit head recovered, threads alive, and at least one engine tick.
    pub ready: bool,
    /// Per-driver state.
    pub drivers: Vec<DriverHealth>,
    /// Ingest and storage state.
    pub storage: StorageHealth,
    /// Sequence the next sealed audit record receives.
    pub audit_next_sequence: u64,
    /// Clock time of the last engine step; `None` before the first.
    pub last_tick_ms: Option<u64>,
    /// Engine steps run.
    pub ticks: u64,
    /// Engine errors not tied to an operator reply.
    pub engine_faults: u64,
    /// Driver writes handed to a driver command queue.
    pub writes_dispatched: u64,
    /// Driver writes refused because the driver queue was full or gone.
    pub writes_refused: u64,
    /// SIEM events sent.
    pub siem_sent: u64,
    /// SIEM events dropped on a sink error.
    pub siem_dropped: u64,
    /// Active system conditions as `code:subject`.
    pub active_conditions: Vec<String>,
    /// HA role, term, and peer link.
    pub ha: HaHealth,
    /// OPC UA server state.
    pub opcua_server: OpcUaServerHealth,
    /// Sparkplug B edge node state.
    pub sparkplug: SparkplugHealth,
    /// Running configuration and reload history.
    pub config: ConfigHealth,
    /// Web front end transport security.
    pub http: HttpHealth,
    /// Sign-in front ends.
    pub auth: AuthHealth,
}

#[derive(Debug, Default)]
pub(super) struct DriverCell {
    comm: AtomicU8,
    watchdog_expired: AtomicBool,
    last_ok_ms: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl DriverCell {
    pub(super) fn set_comm(&self, comm: CommState) {
        self.comm.store(comm.as_u8(), Ordering::Release);
    }

    pub(super) fn set_error(&self, error: String) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(error);
    }

    pub(super) fn set_watchdog(&self, last_ok_ms: u64, expired: bool) {
        self.last_ok_ms.store(last_ok_ms, Ordering::Release);
        self.watchdog_expired.store(expired, Ordering::Release);
    }
}

/// Counters shared by the host threads; every field is a single atomic or a short lock.
#[derive(Debug, Default)]
pub(super) struct HealthState {
    pub(super) engine_alive: AtomicBool,
    pub(super) storage_alive: AtomicBool,
    pub(super) ticks: AtomicU64,
    pub(super) last_tick_ms: AtomicU64,
    pub(super) audit_next_sequence: AtomicU64,
    pub(super) engine_faults: AtomicU64,
    pub(super) writes_dispatched: AtomicU64,
    pub(super) writes_refused: AtomicU64,
    pub(super) siem_sent: AtomicU64,
    pub(super) siem_dropped: AtomicU64,
    pub(super) queue_critical: AtomicUsize,
    pub(super) queue_telemetry: AtomicUsize,
    pub(super) spill_items: AtomicUsize,
    pub(super) degraded: AtomicBool,
    pub(super) store_ok: AtomicBool,
    pub(super) delivered_critical: AtomicU64,
    pub(super) delivered_telemetry: AtomicU64,
    pub(super) telemetry_dropped: AtomicU64,
    pub(super) critical_rejected: AtomicU64,
    pub(super) store_failures: AtomicU64,
    pub(super) drivers: BTreeMap<String, DriverCell>,
    pub(super) conditions: Mutex<BTreeSet<String>>,
    pub(super) ha: HaCell,
    pub(super) opcua_enabled: AtomicBool,
    pub(super) opcua_up: AtomicBool,
    pub(super) opcua_sessions: AtomicU64,
    pub(super) sparkplug: SparkplugCell,
    pub(super) pair_rejected: AtomicU64,
    pub(super) replica: ReplicaHub,
    /// Alarm list of the operator screens.
    pub(super) alarms: AlarmBoard,
    pub(super) config: Mutex<ConfigHealth>,
    pub(super) http: Mutex<HttpHealth>,
    /// [`OidcHealth`] as `u8`; 0 when directory sign-in is off.
    pub(super) oidc: AtomicU8,
    /// [`LdapHealth`](super::health_auth::LdapHealth) as `u8`; 0 when `auth.ldap` is off.
    pub(super) ldap: AtomicU8,
}

pub(super) fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::AcqRel);
}

pub(super) fn add_usize(counter: &AtomicU64, n: usize) {
    add(counter, u64::try_from(n).unwrap_or(u64::MAX));
}

impl HealthState {
    pub(super) fn new<'a>(
        driver_ids: impl IntoIterator<Item = &'a str>,
        audit_next: u64,
        ha: HaCell,
    ) -> Self {
        let state = Self {
            drivers: driver_ids
                .into_iter()
                .map(|id| (id.to_owned(), DriverCell::default()))
                .collect(),
            ha,
            ..Self::default()
        };
        state.store_ok.store(true, Ordering::Release);
        state
            .audit_next_sequence
            .store(audit_next, Ordering::Release);
        state
    }

    pub(super) fn record_stats(&self, stats: &IngestStats) {
        self.queue_critical
            .store(stats.critical_len, Ordering::Release);
        self.queue_telemetry
            .store(stats.telemetry_len, Ordering::Release);
        self.spill_items.store(stats.spill_len, Ordering::Release);
        self.degraded.store(stats.degraded, Ordering::Release);
    }

    pub(super) fn set_condition(&self, key: String, active: bool) {
        let mut set = self
            .conditions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if active {
            set.insert(key);
        } else {
            set.remove(&key);
        }
    }
}

/// Running configuration identity and reload history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ConfigHealth {
    /// SHA-256 of the running configuration's bytes.
    pub sha: String,
    /// SHA-256 of the running tag catalog's bytes.
    pub catalog_sha: String,
    /// Digest of the running equipment type packs, as
    /// [`crate::config::ConfigSource::equipment_sha`]; `None` without packs.
    pub equipment_sha: Option<String>,
    /// Reloads and rollbacks applied since start.
    pub reloads: u64,
    /// Time of the last applied reload or rollback, Unix milliseconds.
    pub last_reload_ms: Option<u64>,
}

/// Cloneable read-only view of host health, usable while [`super::Host::run_until`] blocks.
///
/// Driver watchdog fields are refreshed by the host on every tick-length wait.
#[derive(Debug, Clone)]
pub struct HealthProbe {
    pub(super) state: Arc<HealthState>,
    pub(super) spill_path: PathBuf,
}

impl HealthProbe {
    /// Current health.
    #[must_use]
    pub fn report(&self) -> HealthReport {
        let s = &self.state;
        let load = |a: &AtomicU64| a.load(Ordering::Acquire);
        let ticks = load(&s.ticks);
        let alive =
            s.engine_alive.load(Ordering::Acquire) && s.storage_alive.load(Ordering::Acquire);
        HealthReport {
            ready: alive && ticks > 0,
            drivers: s
                .drivers
                .iter()
                .map(|(id, cell)| DriverHealth {
                    id: id.clone(),
                    comm: CommState::from_u8(cell.comm.load(Ordering::Acquire)),
                    watchdog_expired: cell.watchdog_expired.load(Ordering::Acquire),
                    last_ok_ms: cell.last_ok_ms.load(Ordering::Acquire),
                    last_error: cell
                        .last_error
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone(),
                })
                .collect(),
            storage: StorageHealth {
                queue_critical: s.queue_critical.load(Ordering::Acquire),
                queue_telemetry: s.queue_telemetry.load(Ordering::Acquire),
                spill_items: s.spill_items.load(Ordering::Acquire),
                spill_bytes: std::fs::metadata(&self.spill_path).map_or(0, |m| m.len()),
                degraded: s.degraded.load(Ordering::Acquire),
                store_ok: s.store_ok.load(Ordering::Acquire),
                delivered_critical: load(&s.delivered_critical),
                delivered_telemetry: load(&s.delivered_telemetry),
                telemetry_dropped: load(&s.telemetry_dropped),
                critical_rejected: load(&s.critical_rejected),
                store_failures: load(&s.store_failures),
            },
            audit_next_sequence: load(&s.audit_next_sequence),
            last_tick_ms: (ticks > 0).then(|| load(&s.last_tick_ms)),
            ticks,
            engine_faults: load(&s.engine_faults),
            writes_dispatched: load(&s.writes_dispatched),
            writes_refused: load(&s.writes_refused),
            siem_sent: load(&s.siem_sent),
            siem_dropped: load(&s.siem_dropped),
            active_conditions: s
                .conditions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .cloned()
                .collect(),
            ha: s.ha.health(s.replica.health()),
            opcua_server: OpcUaServerHealth {
                enabled: s.opcua_enabled.load(Ordering::Acquire),
                up: s.opcua_up.load(Ordering::Acquire),
                sessions: load(&s.opcua_sessions),
            },
            sparkplug: s.sparkplug.health(),
            config: s
                .config
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            http: s
                .http
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            auth: AuthHealth {
                oidc: OidcHealth::from_u8(s.oidc.load(Ordering::Acquire)),
                ldap: OidcHealth::from_u8(s.ldap.load(Ordering::Acquire)),
            },
        }
    }
}

/// Sets a liveness flag on creation and clears it on drop, including unwinding.
pub(super) struct AliveGuard<'a>(pub(super) &'a AtomicBool);

impl<'a> AliveGuard<'a> {
    pub(super) fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for AliveGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
