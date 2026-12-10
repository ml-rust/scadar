//! Construction of [`HostApi`] from the pieces the host builds.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use scadar_core::TagDataType;
use scadar_drivers::Clock;

use super::api::HostApi;
use super::bridge::{ApiCall, Fanout};
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::health::HealthProbe;
use super::incident::IncidentParts;
use super::ldap::LdapService;
use super::oidc::OidcService;
use super::reload::ReloadService;
use super::sessions::SessionTable;
use super::user_book::UserBook;
use crate::config::LoadedMimic;
use crate::engine::EngineInput;
use crate::http::TagMeta;

/// Most sessions held at once.
const MAX_SESSIONS: usize = 1_024;
/// Shortest wait for an engine reply.
const MIN_REPLY_WAIT: Duration = Duration::from_secs(5);

/// Everything [`HostApi::new`] takes from the host.
pub(super) struct ApiParts {
    pub(super) cvt: CvtSnapshot,
    pub(super) fanout: Arc<Fanout>,
    pub(super) probe: HealthProbe,
    pub(super) calls: SyncSender<ApiCall>,
    pub(super) auth: SyncSender<EngineInput>,
    /// Count of login audit inputs dropped on a full queue, shared with other front ends.
    pub(super) auth_dropped: Arc<AtomicU64>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) tags: BTreeMap<String, (u32, TagDataType)>,
    /// Catalog metadata listed by `GET /api/tags`.
    pub(super) catalog: Arc<[TagMeta]>,
    /// Sanitised process graphics served by `GET /api/mimics`.
    pub(super) mimics: Arc<[LoadedMimic]>,
    pub(super) users: Arc<UserBook>,
    pub(super) db_path: PathBuf,
    pub(super) tick_ms: u64,
    pub(super) ha_secret: Option<PairSecret>,
    pub(super) incident: IncidentParts,
    pub(super) reload: Arc<ReloadService>,
    /// Directory sign-in; `None` without `auth.oidc`.
    pub(super) oidc: Option<Arc<OidcService>>,
    /// LDAP password sign-in; `None` without `auth.ldap`.
    pub(super) ldap: Option<Arc<LdapService>>,
}

impl HostApi {
    /// Backend over `parts`.
    pub(super) fn new(parts: ApiParts) -> Result<Self, HostError> {
        let reply_wait = Duration::from_millis(parts.tick_ms.saturating_mul(8)).max(MIN_REPLY_WAIT);
        Ok(Self {
            cvt: parts.cvt,
            fanout: parts.fanout,
            probe: parts.probe,
            calls: parts.calls,
            auth: parts.auth,
            auth_dropped: parts.auth_dropped,
            clock: parts.clock,
            tags: parts.tags,
            catalog: parts.catalog,
            mimics: parts.mimics,
            users: parts.users,
            sessions: SessionTable::new(MAX_SESSIONS)?,
            db_path: parts.db_path,
            next_correlation: AtomicU64::new(1),
            reply_wait,
            ha_secret: parts.ha_secret,
            incident: parts.incident,
            reload: parts.reload,
            oidc: parts.oidc,
            ldap: parts.ldap,
        })
    }
}
