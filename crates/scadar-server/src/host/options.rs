use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::Serialize;

use crate::engine::EngineOptions;
use crate::http::HttpLimits;
use scadar_drivers::Clock;

/// Host settings not carried by the configuration file.
#[derive(Clone)]
pub struct HostOptions {
    /// Time source for the engine and driver threads.
    pub clock: Arc<dyn Clock>,
    /// Directory that relative `storage` paths resolve against; `None` uses them as given.
    pub base_dir: Option<PathBuf>,
    /// Engine step period in milliseconds; `None` uses `http.tick_ms`.
    pub tick_ms: Option<u64>,
    /// Engine tuning.
    pub engine: EngineOptions,
    /// Bounded driver event channel depth.
    pub event_capacity: usize,
    /// Longest wait for each shutdown phase (driver stop, engine stop, storage drain).
    pub shutdown_timeout_ms: u64,
    /// Serve the HTTP API, the WebSocket feed, and the OPC UA server when enabled;
    /// default true.
    pub serve_http: bool,
    /// Listen address overriding `http.bind`, such as `127.0.0.1:0`.
    pub http_bind: Option<String>,
    /// Listen address overriding `opcua_server.bind`, such as `127.0.0.1:0`.
    pub opcua_bind: Option<String>,
    /// HTTP bounds; `max_clients` is replaced by `http.max_clients`.
    pub http_limits: HttpLimits,
    /// HA peer `HOST:PORT` that replaces `ha.peer_url` once set, read before every poll;
    /// lets two nodes bound on port 0 learn each other's address after both are built.
    pub ha_peer_override: Option<PeerOverride>,
}

/// Shared, settable HA peer address; see [`HostOptions::ha_peer_override`].
pub type PeerOverride = Arc<RwLock<Option<String>>>;

impl HostOptions {
    /// Defaults: config tick, 1024 driver events, 10 s per shutdown phase, HTTP served on
    /// `http.bind` with default limits.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            base_dir: None,
            tick_ms: None,
            engine: EngineOptions::default(),
            event_capacity: 1024,
            shutdown_timeout_ms: 10_000,
            serve_http: true,
            http_bind: None,
            opcua_bind: None,
            http_limits: HttpLimits::default(),
            ha_peer_override: None,
        }
    }
}

impl fmt::Debug for HostOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostOptions")
            .field("base_dir", &self.base_dir)
            .field("tick_ms", &self.tick_ms)
            .field("engine", &self.engine)
            .field("event_capacity", &self.event_capacity)
            .field("shutdown_timeout_ms", &self.shutdown_timeout_ms)
            .field("serve_http", &self.serve_http)
            .field("http_bind", &self.http_bind)
            .field("opcua_bind", &self.opcua_bind)
            .field("http_limits", &self.http_limits)
            .field("ha_peer_override", &self.ha_peer_override)
            .finish_non_exhaustive()
    }
}

/// Engine thread totals at exit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EngineSummary {
    /// Steps run, including the final step.
    pub steps: u64,
    /// Sequence the next sealed audit record would receive.
    pub audit_next_sequence: u64,
    /// Writes withdrawn by the final step because drivers had stopped; listed in the
    /// `server.stop` audit record.
    pub writes_abandoned: usize,
}

/// Storage thread totals at exit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StorageSummary {
    /// Critical items delivered.
    pub delivered_critical: u64,
    /// Telemetry items delivered.
    pub delivered_telemetry: u64,
    /// SDT tail rows written at shutdown.
    pub sdt_flushed: usize,
    /// Critical items moved from memory into the spill after the drain ended.
    pub spilled_at_stop: usize,
    /// Critical items still only in memory at exit; lost unless zero.
    pub undelivered_memory: usize,
    /// Critical items still in the spill when the drain ended; replayed at next start.
    pub undelivered_spill: usize,
    /// Last storage error, if the drain ended on one.
    pub last_error: Option<String>,
}

/// Outcome of an orderly host stop.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HostReport {
    /// Driver threads that did not stop within the timeout or ended abnormally.
    pub drivers_unjoined: usize,
    /// Engine totals; `None` when the engine thread did not stop in time.
    pub engine: Option<EngineSummary>,
    /// Storage totals; `None` when the storage thread did not stop in time.
    pub storage: Option<StorageSummary>,
}

impl HostReport {
    /// True when every thread stopped and no critical item is left only in memory.
    #[must_use]
    pub fn clean(&self) -> bool {
        self.drivers_unjoined == 0
            && self.engine.is_some()
            && self
                .storage
                .as_ref()
                .is_some_and(|s| s.undelivered_memory == 0 && s.last_error.is_none())
    }
}
