//! HTTP front end startup for a host.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::SyncSender;

use super::api::{ApiParts, HostApi};
use super::bridge::{ApiCall, Fanout};
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::health::HealthProbe;
use super::options::HostOptions;
use super::users::{load_store, store_path};
use crate::config::LoadedConfig;
use crate::engine::EngineInput;
use crate::http::{ApiBackend, HttpHandle, HttpLimits, HttpServer};

/// Host state the HTTP backend reads and drives.
pub(super) struct ServeParts {
    pub(super) cvt: CvtSnapshot,
    pub(super) fanout: Arc<Fanout>,
    pub(super) probe: HealthProbe,
    pub(super) calls: SyncSender<ApiCall>,
    pub(super) auth: SyncSender<EngineInput>,
    pub(super) db_path: PathBuf,
    pub(super) tick_ms: u64,
    pub(super) stop: Arc<AtomicBool>,
    /// Pair secret signing `/api/ha/lease`; `None` outside a pair.
    pub(super) ha_secret: Option<PairSecret>,
}

/// Load the user store and bind the HTTP server on `http.bind` or the override.
///
/// # Errors
///
/// [`HostError::UserStore`] for an unreadable store, [`HostError::UserStoreInsecure`] for one
/// readable by group or other, [`HostError::Random`] without a
/// random source, and [`HostError::Http`] when the address cannot be bound.
pub(super) fn start_http(
    loaded: &LoadedConfig,
    options: &HostOptions,
    parts: ServeParts,
) -> Result<HttpHandle, HostError> {
    let cfg = &loaded.config;
    let users_path = store_path(loaded, options.base_dir.as_deref());
    let users = load_store(&users_path, cfg.auth.config)?;
    let tags = loaded
        .catalog
        .tags
        .iter()
        .map(|t| (t.name.clone(), (t.id, t.data_type)))
        .collect();
    let backend: Arc<dyn ApiBackend> = Arc::new(HostApi::new(ApiParts {
        cvt: parts.cvt,
        fanout: parts.fanout,
        probe: parts.probe,
        calls: parts.calls,
        auth: parts.auth,
        clock: Arc::clone(&options.clock),
        tags,
        users,
        users_path,
        db_path: parts.db_path,
        tick_ms: parts.tick_ms,
        ha_secret: parts.ha_secret,
    })?);
    let limits = HttpLimits {
        max_clients: usize::try_from(cfg.http.max_clients).unwrap_or(usize::MAX),
        ..options.http_limits
    };
    let bind = options.http_bind.as_deref().unwrap_or(&cfg.http.bind);
    Ok(HttpServer::spawn(bind, limits, backend, parts.stop)?)
}
