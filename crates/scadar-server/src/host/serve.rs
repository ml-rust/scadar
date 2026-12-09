//! HTTP front end startup for a host.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::mpsc::SyncSender;

use super::api::{ApiParts, HostApi};
use super::bridge::{ApiCall, Fanout};
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::health::HealthProbe;
use super::incident::IncidentParts;
use super::options::HostOptions;
use super::reload::ReloadService;
use super::secrets;
use super::user_book::UserBook;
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
    /// Count of login audit inputs dropped on a full queue.
    pub(super) auth_dropped: Arc<AtomicU64>,
    pub(super) db_path: PathBuf,
    pub(super) tick_ms: u64,
    pub(super) stop: Arc<AtomicBool>,
    /// Pair secret signing `/api/ha/lease`; `None` outside a pair.
    pub(super) ha_secret: Option<PairSecret>,
    /// Loaded user store.
    pub(super) users: Arc<UserBook>,
    /// Configuration reload service.
    pub(super) reload: Arc<ReloadService>,
}

/// Bind the HTTP server on `http.bind` or the override.
///
/// # Errors
///
/// [`HostError::Random`] without a random source, and [`HostError::Http`] when the address
/// cannot be bound.
pub(super) fn start_http(
    loaded: &LoadedConfig,
    options: &HostOptions,
    parts: ServeParts,
) -> Result<HttpHandle, HostError> {
    let cfg = &loaded.config;
    let tags = loaded
        .catalog
        .tags
        .iter()
        .map(|t| (t.name.clone(), (t.id, t.data_type)))
        .collect();
    let incident = IncidentParts {
        signer: secrets::signer(&cfg.audit)?,
    };
    let backend: Arc<dyn ApiBackend> = Arc::new(HostApi::new(ApiParts {
        cvt: parts.cvt,
        fanout: parts.fanout,
        probe: parts.probe,
        calls: parts.calls,
        auth: parts.auth,
        auth_dropped: parts.auth_dropped,
        clock: Arc::clone(&options.clock),
        tags,
        users: parts.users,
        db_path: parts.db_path,
        tick_ms: parts.tick_ms,
        ha_secret: parts.ha_secret,
        incident,
        reload: parts.reload,
    })?);
    let limits = HttpLimits {
        max_clients: usize::try_from(cfg.http.max_clients).unwrap_or(usize::MAX),
        ..options.http_limits
    };
    let bind = options.http_bind.as_deref().unwrap_or(&cfg.http.bind);
    Ok(HttpServer::spawn(bind, limits, backend, parts.stop)?)
}
