use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use scadar_core::{CriticalSpill, TwoTierIngestPolicy};
use scadar_store::{
    AuditStore, FileSpill, HistorianStore, HistorianWriter, IngestItem, IngestQueue, IngestSink,
    SdtDefaults, SpillConfig, SqliteStore, recover_audit_head,
};

use super::api::{API_QUEUE_DEPTH, AUTH_QUEUE_DEPTH};
use super::bridge::Fanout;
use super::engine_loop::{CvtSnapshot, EngineWorker};
use super::error::HostError;
use super::ha_listen::PairListener;
use super::ha_poll::{PEER_QUEUE_DEPTH, PairParts, pair_setup, start_pair};
use super::ha_state::HaCell;
use super::health::{HealthProbe, HealthState};
use super::mfa::MfaGate;
use super::options::{EngineSummary, HostOptions, StorageSummary};
use super::paths::storage_paths;
use super::reload::{ReloadParts, ReloadService};
use super::reload_drivers::{SharedRunners, lock_runners};
use super::secrets;
use super::serve::{ServeParts, start_http};
use super::shutdown::spawn;
use super::siem::SiemWriter;
use super::storage::StorageWorker;
use super::user_book::UserBook;
use super::users::{load_store, store_path};
use super::web_tls::ExpiryWatch;
use crate::config::{LoadedConfig, ServerError};
use crate::engine::{AuditHead, AuditSetup, Engine};
use crate::http::HttpHandle;
use scadar_drivers::{Clock, DriverRunner, FieldDriver, RunnerConfig, build_driver};

/// Running SCADA node: one engine thread, one storage thread, one thread per driver, and in
/// HA pair mode one peer poll thread.
///
/// Threads start in [`Host::build`]. Stop with [`Host::run_until`] or [`Host::shutdown`];
/// dropping a host signals every thread to stop without waiting for it.
pub struct Host {
    pub(super) clock: Arc<dyn Clock>,
    pub(super) runners: SharedRunners,
    pub(super) engine: Option<JoinHandle<EngineSummary>>,
    pub(super) storage: Option<JoinHandle<StorageSummary>>,
    pub(super) engine_stop: Arc<AtomicBool>,
    pub(super) storage_stop: Arc<AtomicBool>,
    pub(super) wake: SyncSender<()>,
    pub(super) probe: HealthProbe,
    pub(super) cvt: CvtSnapshot,
    pub(super) tick_ms: u64,
    pub(super) shutdown_timeout: Duration,
    pub(super) http: Option<HttpHandle>,
    pub(super) http_stop: Arc<AtomicBool>,
    pub(super) http_cert: Option<ExpiryWatch>,
    pub(super) oidc_probe: Option<JoinHandle<()>>,
    pub(super) ldap_probe: Option<JoinHandle<()>>,
    pub(super) ha_poll: Option<JoinHandle<()>>,
    pub(super) ha_listen: Option<PairListener>,
    pub(super) ha_stop: Arc<AtomicBool>,
    #[cfg(feature = "opcua")]
    pub(super) opcua: Option<super::opcua::OpcUaServer>,
    #[cfg(feature = "sparkplug")]
    pub(super) sparkplug: Option<super::sparkplug::SparkplugNode>,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("runners", &self.runners)
            .field("tick_ms", &self.tick_ms)
            .field("http", &self.http)
            .finish_non_exhaustive()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.http_stop.store(true, Ordering::Release);
        self.ha_stop.store(true, Ordering::Release);
        self.engine_stop.store(true, Ordering::Release);
        self.storage_stop.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
    }
}

/// Catalog tags as id, name, and data type, for the OPC UA server and the Sparkplug node.
#[cfg(any(feature = "opcua", feature = "sparkplug"))]
fn catalog_tags(loaded: &LoadedConfig) -> Vec<(u32, String, scadar_core::TagDataType)> {
    loaded
        .catalog
        .tags
        .iter()
        .map(|t| (t.id, t.name.clone(), t.data_type))
        .collect()
}

impl Host {
    /// Open storage, recover the audit head, build the engine and drivers, and start threads.
    ///
    /// The SQLite database is opened twice (historian and audit connections, WAL mode).
    /// The audit head is recovered from the store and every item still in the spill.
    /// With [`HostOptions::serve_http`], the user store is loaded and the HTTP API is bound
    /// before any thread starts.
    ///
    /// # Errors
    ///
    /// [`HostError`] when storage, secrets, the engine, a driver, a thread, the user store,
    /// or the HTTP bind fails.
    pub fn build(loaded: LoadedConfig, options: HostOptions) -> Result<Self, HostError> {
        let (db, _) = storage_paths(&loaded, &options)?;
        let historian = SqliteStore::open(&db)?;
        let audit = SqliteStore::open(&db)?;
        let drivers = loaded
            .config
            .drivers
            .iter()
            .map(|spec| build_driver(spec, &loaded.catalog))
            .collect::<Result<Vec<_>, _>>()?;
        Self::assemble(&loaded, options, historian, audit, drivers)
    }

    /// [`Host::build`] with caller-supplied stores and drivers, matched to the config by id.
    pub(crate) fn assemble<H, A>(
        loaded: &LoadedConfig,
        options: HostOptions,
        historian: H,
        audit: A,
        drivers: Vec<Box<dyn FieldDriver>>,
    ) -> Result<Self, HostError>
    where
        H: HistorianStore + Send + 'static,
        A: AuditStore + Send + 'static,
    {
        let cfg = &loaded.config;
        let (db_path, spill_path) = storage_paths(loaded, &options)?;
        let sync = cfg
            .storage
            .spill
            .sync
            .to_policy()
            .ok_or_else(|| ServerError::InvalidValue {
                reason: "storage.spill.sync every_n must be at least 1".to_owned(),
            })?;
        let mut spill = FileSpill::<IngestItem>::open(SpillConfig {
            path: spill_path.clone(),
            sync,
            max_bytes: cfg.storage.spill.max_bytes,
        })?;
        let pending = spill.peek_front_n(spill.len())?;
        let head = recover_audit_head(&audit, pending.iter())?;
        drop(pending);
        let capacity = cfg.storage.memory_capacity;
        let queue = Arc::new(Mutex::new(IngestQueue::new(
            TwoTierIngestPolicy::with_spill(capacity, capacity, spill)?,
        )));
        let sdt = &cfg.storage.sdt_defaults;
        let max_interval =
            u64::try_from(sdt.max_interval_ms).map_err(|_| ServerError::InvalidValue {
                reason: "storage.sdt_defaults.max_interval_ms must be positive".to_owned(),
            })?;
        let writer = HistorianWriter::from_catalog(
            &loaded.catalog,
            SdtDefaults::new(sdt.deviation, max_interval)?,
        )?;
        let sink = IngestSink::new(writer, historian, audit);
        let setup = AuditSetup {
            signer: Box::new(secrets::signer(&cfg.audit)?),
            epoch: secrets::epoch(&cfg.audit)?,
            head: head.map(AuditHead::from),
        };
        let engine = Engine::with_options(loaded, setup, options.engine.clone())?;
        let siem = SiemWriter::open(&cfg.siem.sink)?;
        let pair = pair_setup(cfg, options.base_dir.as_deref())?;
        let state = Arc::new(HealthState::new(
            cfg.drivers.iter().map(|d| d.id.as_str()),
            engine.audit_head().next_sequence(),
            HaCell::new(
                &engine.ha_view().node_id,
                cfg.ha.priority,
                pair.as_ref().map(|p| p.peer_id.as_str()),
            ),
        ));
        let (wake_tx, wake_rx) = sync_channel(1);
        let tick_ms = options.tick_ms.unwrap_or(cfg.http.tick_ms).max(1);
        let shutdown_timeout = Duration::from_millis(options.shutdown_timeout_ms);
        let mut host = Self {
            clock: Arc::clone(&options.clock),
            runners: Arc::new(Mutex::new(Vec::new())),
            engine: None,
            storage: None,
            engine_stop: Arc::new(AtomicBool::new(false)),
            storage_stop: Arc::new(AtomicBool::new(false)),
            wake: wake_tx.clone(),
            probe: HealthProbe {
                state: Arc::clone(&state),
                spill_path,
            },
            cvt: Arc::new(RwLock::new(BTreeMap::new())),
            tick_ms,
            shutdown_timeout,
            http: None,
            http_stop: Arc::new(AtomicBool::new(false)),
            http_cert: None,
            oidc_probe: None,
            ldap_probe: None,
            ha_poll: None,
            ha_listen: None,
            ha_stop: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "opcua")]
            opcua: None,
            #[cfg(feature = "sparkplug")]
            sparkplug: None,
        };
        let (api_tx, api_rx) = sync_channel(API_QUEUE_DEPTH);
        let (event_tx, event_rx) = sync_channel(options.event_capacity.max(1));
        let (auth_tx, auth_rx) = sync_channel(AUTH_QUEUE_DEPTH);
        let (peer_tx, peer_rx) = sync_channel(PEER_QUEUE_DEPTH);
        let fanout = Arc::new(Fanout::new(
            usize::try_from(cfg.http.max_clients).unwrap_or(usize::MAX),
        ));
        if options.serve_http {
            let path = store_path(loaded, options.base_dir.as_deref());
            let store = load_store(&path, cfg.auth.config)?;
            let mfa = MfaGate::build(cfg, &store)?;
            let users = Arc::new(UserBook::new(store, path, mfa));
            let auth_dropped = Arc::new(AtomicU64::new(0));
            #[cfg(feature = "opcua")]
            let (ua_users, ua_auth) = (Arc::clone(&users), auth_tx.clone());
            let reload = Arc::new(ReloadService::new(ReloadParts {
                current: loaded.clone(),
                events: event_tx.clone(),
                clock: Arc::clone(&options.clock),
                calls: api_tx.clone(),
                state: Arc::clone(&state),
                wait: Duration::from_millis(tick_ms.saturating_mul(8)).max(Duration::from_secs(5)),
            }));
            let served = start_http(
                loaded,
                &options,
                ServeParts {
                    cvt: Arc::clone(&host.cvt),
                    fanout: Arc::clone(&fanout),
                    probe: host.probe.clone(),
                    calls: api_tx,
                    auth: auth_tx,
                    auth_dropped: Arc::clone(&auth_dropped),
                    db_path,
                    tick_ms,
                    stop: Arc::clone(&host.http_stop),
                    ha_secret: pair.as_ref().and_then(|p| p.hmac_secret()),
                    users,
                    reload,
                },
            )?;
            host.http = Some(served.http);
            host.http_cert = served.cert;
            host.oidc_probe = served.oidc_probe;
            host.ldap_probe = served.ldap_probe;
            #[cfg(feature = "opcua")]
            if cfg.opcua_server.enabled {
                let ua = &cfg.opcua_server;
                host.opcua = Some(super::opcua::OpcUaServer::start(
                    super::opcua::OpcUaParts {
                        config: ua.clone(),
                        bind: options
                            .opcua_bind
                            .clone()
                            .unwrap_or_else(|| ua.bind.clone()),
                        pki_dir: super::paths::resolve(options.base_dir.as_deref(), &ua.pki_dir),
                        node_id: cfg.node.id.clone(),
                        tags: catalog_tags(loaded),
                        cvt: Arc::clone(&host.cvt),
                        fanout: Arc::clone(&fanout),
                        state: Arc::clone(&state),
                        users: ua_users,
                        auth: ua_auth,
                        auth_dropped,
                        clock: Arc::clone(&options.clock),
                    },
                )?);
                state.opcua_enabled.store(true, Ordering::Release);
            }
        } else {
            drop(api_tx);
            drop(auth_tx);
        }
        #[cfg(feature = "sparkplug")]
        if let Some(sp) = &cfg.sparkplug {
            host.sparkplug = Some(super::sparkplug::SparkplugNode::start(
                super::sparkplug::SparkplugParts {
                    config: sp.clone(),
                    base_dir: options.base_dir.clone(),
                    tags: catalog_tags(loaded),
                    cvt: Arc::clone(&host.cvt),
                    fanout: Arc::clone(&fanout),
                    state: Arc::clone(&state),
                    clock: Arc::clone(&options.clock),
                    leader_only: cfg.ha.mode == crate::config::HaMode::Pair,
                },
            )?);
        }
        let storage = StorageWorker {
            sink,
            queue: Arc::clone(&queue),
            state: Arc::clone(&state),
            stop: Arc::clone(&host.storage_stop),
            wake: wake_rx,
            drain_timeout: shutdown_timeout,
        };
        host.storage = Some(spawn("scadar-storage", move || storage.run())?);
        let mut commands = BTreeMap::new();
        for driver in drivers {
            let id = driver.id().to_owned();
            let spec = cfg
                .drivers
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| HostError::UnknownDriver { id: id.clone() })?;
            let runner = DriverRunner::spawn(
                driver,
                RunnerConfig::from_spec(spec),
                Arc::clone(&options.clock),
                event_tx.clone(),
            )?;
            commands.insert(id, runner.commands());
            lock_runners(&host.runners).push(runner);
        }
        drop(event_tx);
        let worker = EngineWorker {
            engine,
            clock: Arc::clone(&options.clock),
            tick_ms,
            events: event_rx,
            commands,
            queue,
            wake: wake_tx,
            siem,
            cvt: Arc::clone(&host.cvt),
            state,
            stop: Arc::clone(&host.engine_stop),
            api: api_rx,
            auth: auth_rx,
            peer: peer_rx,
            fanout,
            runners: Arc::clone(&host.runners),
        };
        host.engine = Some(spawn("scadar-engine", move || worker.run())?);
        if let Some(setup) = pair {
            let (poller, listener) = start_pair(
                setup,
                PairParts {
                    clock: Arc::clone(&options.clock),
                    inputs: peer_tx,
                    state: Arc::clone(&host.probe.state),
                    stop: Arc::clone(&host.ha_stop),
                    peer_override: options.ha_peer_override.clone(),
                },
            )?;
            host.ha_poll = Some(poller);
            host.ha_listen = listener;
        }
        Ok(host)
    }
}
