//! [`ApiBackend`] over a running host: CVT reads, the delta fan-out, health, metrics,
//! logins against the user store, operator requests through the engine, and audit export.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use scadar_core::{AuthSession, CoreError, Permission, TagDataType, VtqSample};
use scadar_store::{AggregateSpec, HistorianSample, IntervalAggregate};
use serde_json::Value;

use super::audit_read::read_audit;
use super::bridge::{ApiCall, Fanout, send_within};
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::ha_wire::{LEASE_WIRE_VERSION, LeaseMessage, sign};
use super::health::HealthProbe;
use super::history::HistoryReader;
use super::incident::{IncidentParts, export_live};
use super::metrics::{ApiCounts, render};
use super::oidc::OidcService;
use super::reload::ReloadService;
use super::sessions::SessionTable;
use super::user_book::UserBook;
use crate::engine::EngineInput;
use crate::http::{
    ApiBackend, ApiError, HealthView, OidcCallback, OidcRedirect, OperatorRequest,
    OperatorResponse, SessionInfo, SessionToken, SignedLease,
};
use scadar_drivers::Clock;

/// Operator and export inputs buffered for the engine.
pub(super) const API_QUEUE_DEPTH: usize = 256;
/// Login audit inputs buffered for the engine, apart from operator traffic.
pub(super) const AUTH_QUEUE_DEPTH: usize = 256;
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
    pub(super) users: Arc<UserBook>,
    pub(super) db_path: PathBuf,
    pub(super) tick_ms: u64,
    pub(super) ha_secret: Option<PairSecret>,
    pub(super) incident: IncidentParts,
    pub(super) reload: Arc<ReloadService>,
    /// Directory sign-in; `None` without `auth.oidc`.
    pub(super) oidc: Option<Arc<OidcService>>,
}

/// HTTP backend bound to one host.
pub(super) struct HostApi {
    cvt: CvtSnapshot,
    fanout: Arc<Fanout>,
    probe: HealthProbe,
    pub(super) calls: SyncSender<ApiCall>,
    /// Login audit inputs; full means a login flood, never a reason to stall operators.
    pub(super) auth: SyncSender<EngineInput>,
    auth_dropped: Arc<AtomicU64>,
    clock: Arc<dyn Clock>,
    pub(super) tags: BTreeMap<String, (u32, TagDataType)>,
    pub(super) users: Arc<UserBook>,
    pub(super) sessions: SessionTable,
    db_path: PathBuf,
    pub(super) next_correlation: AtomicU64,
    pub(super) reply_wait: Duration,
    /// Pair secret signing lease replies; `None` outside a pair.
    ha_secret: Option<PairSecret>,
    /// Incident export context and the audit signing key.
    incident: IncidentParts,
    /// Configuration stage, approve, apply, and rollback.
    reload: Arc<ReloadService>,
    /// Directory sign-in; `None` without `auth.oidc`.
    pub(super) oidc: Option<Arc<OidcService>>,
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
            users: parts.users,
            sessions: SessionTable::new(MAX_SESSIONS)?,
            db_path: parts.db_path,
            next_correlation: AtomicU64::new(1),
            reply_wait,
            ha_secret: parts.ha_secret,
            incident: parts.incident,
            reload: parts.reload,
            oidc: parts.oidc,
        })
    }

    pub(super) fn now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    /// Queue a failed login's audit input without waiting; a full queue drops and counts it,
    /// as the engine already sees the flood that filled it.
    pub(super) fn record_auth_failure(&self, actor: &str, peer: &str, reason: Option<&str>) {
        let failure = EngineInput::AuthFailure {
            actor: actor.to_owned(),
            peer: Some(peer.to_owned()),
            reason: reason.map(str::to_owned),
        };
        // A stopped engine cannot record it either; the refusal stands regardless.
        if let Err(TrySendError::Full(_)) = self.auth.try_send(failure) {
            self.auth_dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn history(&self) -> HistoryReader<'_> {
        HistoryReader {
            db_path: &self.db_path,
            tags: &self.tags,
            wait: self.reply_wait,
        }
    }

    /// Live session behind `token` whose role holds `permission`.
    fn permitted(
        &self,
        token: &SessionToken,
        permission: Permission,
    ) -> Result<AuthSession, ApiError> {
        let session = self
            .sessions
            .get(token, self.now())
            .ok_or(ApiError::Unauthorized)?;
        let role = session.effective_role();
        if role.has_permission(permission) {
            Ok(session)
        } else {
            Err(ApiError::Forbidden(format!(
                "role '{}' lacks '{}'",
                role.as_str(),
                permission.as_str()
            )))
        }
    }

    /// Live session holding [`Permission::ExportAudit`].
    fn exporter(&self, token: &SessionToken) -> Result<AuthSession, ApiError> {
        self.permitted(token, Permission::ExportAudit)
    }

    /// Username of the session behind `token` when its role may change the configuration.
    fn config_actor(&self, token: &SessionToken) -> Result<String, ApiError> {
        self.permitted(token, Permission::EditConfig)
            .map(|s| s.username().to_owned())
    }
}

impl ApiBackend for HostApi {
    fn snapshot(&self) -> Vec<VtqSample> {
        self.cvt
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    fn subscribe(&self) -> Option<Receiver<Vec<VtqSample>>> {
        self.fanout.subscribe()
    }

    fn health(&self) -> HealthView {
        let report = self.probe.report();
        let live = self.probe.state.engine_alive.load(Ordering::Acquire);
        let ready = live && report.ready && report.storage.store_ok;
        HealthView {
            live,
            ready,
            detail: serde_json::to_value(&report).unwrap_or(serde_json::Value::Null),
        }
    }

    fn metrics(&self) -> String {
        let counts = ApiCounts {
            sessions: self.sessions.len(),
            subscribers: self.fanout.len(),
            subscribers_dropped: self.fanout.dropped(),
            auth_events_dropped: self.auth_dropped.load(Ordering::Acquire),
            pair_rejected: self.probe.state.pair_rejected.load(Ordering::Acquire),
        };
        render(&self.probe.report(), &counts)
    }

    fn operator(&self, request: OperatorRequest) -> Result<OperatorResponse, ApiError> {
        // The session lock is held for the engine round-trip only, so two calls on one
        // session apply in turn and neither loses the session state the engine returns.
        self.sessions
            .exclusive(
                &request.token,
                || self.now(),
                |session| self.operator_locked(&request, session),
            )
            .ok_or(ApiError::Unauthorized)?
    }

    /// Locked-out accounts and wrong one-time codes answer exactly like wrong passwords,
    /// so the response never confirms that an account exists; the lockout still reaches
    /// the audit chain. A missing code after a matching password is a prompt, not a
    /// failure, so it is answered [`ApiError::MfaRequired`] and does not count toward lockout;
    /// it still raises a rate-limited security event.
    fn login(
        &self,
        user: &str,
        password: &str,
        code: Option<&str>,
        peer: &str,
    ) -> Result<SessionToken, ApiError> {
        let now = self.now();
        let outcome = match self.users.authenticate(user, password, code, now) {
            Ok(outcome) => outcome,
            Err(CoreError::SecondFactorRequired) => {
                // A prompt, not a failure: audited, but never counted toward lockout.
                self.record_auth_failure(user, peer, Some("one-time code required"));
                return Err(ApiError::MfaRequired);
            }
            Err(err) => {
                let reason = matches!(err, CoreError::SecondFactorRejected)
                    .then_some("one-time code rejected");
                self.record_auth_failure(user, peer, reason);
                return Err(match err {
                    CoreError::NonMonotonicTimestamp { .. } => {
                        ApiError::Unavailable("clock stepped backwards".into())
                    }
                    _ => ApiError::Unauthorized,
                });
            }
        };
        // No session without its audit record.
        send_within(
            &self.auth,
            EngineInput::AuthSuccess {
                actor: user.to_owned(),
            },
            self.reply_wait,
        )?;
        self.note_fallback(user, peer)?;
        self.sessions.open(outcome.session, now)
    }

    fn session(&self, token: &SessionToken) -> Option<SessionInfo> {
        self.sessions.get(token, self.now()).map(|s| SessionInfo {
            username: s.username().to_owned(),
            role: s.effective_role(),
        })
    }

    fn audit_export(
        &self,
        token: &SessionToken,
        from_seq: u64,
        limit: u32,
    ) -> Result<Vec<u8>, ApiError> {
        let session = self.exporter(token)?;
        let (lines, records) = read_audit(&self.db_path, from_seq, limit)?;
        // The export is handed out only once its audit record is queued.
        self.submit(
            EngineInput::AuditExport {
                actor: session.username().to_owned(),
                from_sequence: from_seq,
                records,
            },
            None,
        )?;
        Ok(lines)
    }

    fn history_raw(
        &self,
        tag: &str,
        start_ms: i64,
        end_ms: i64,
        limit: usize,
    ) -> Result<Vec<HistorianSample>, ApiError> {
        self.history().raw(tag, start_ms, end_ms, limit)
    }

    fn history_aggregates(
        &self,
        tag: &str,
        spec: AggregateSpec,
    ) -> Result<Vec<IntervalAggregate>, ApiError> {
        self.history().aggregates(tag, spec)
    }

    fn incident_export(
        &self,
        token: &SessionToken,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<u8>, ApiError> {
        let session = self.exporter(token)?;
        let exported = export_live(
            &self.incident,
            &self.reload.incident_context(),
            &self.db_path,
            &self.probe,
            session.username(),
            (from_ms, to_ms),
            self.now(),
        )?;
        // The bundle is handed out only once its audit record is queued.
        self.submit(EngineInput::IncidentExport(exported.record), None)?;
        Ok(exported.json)
    }

    fn config_stage(&self, token: &SessionToken, yaml: &[u8]) -> Result<Value, ApiError> {
        let actor = self.config_actor(token)?;
        Ok(self.reload.stage(&actor, yaml, self.now())?)
    }

    fn config_approve(&self, token: &SessionToken, id: u64) -> Result<Value, ApiError> {
        let actor = self.config_actor(token)?;
        Ok(self.reload.approve(&actor, id, self.now())?)
    }

    fn config_apply(&self, token: &SessionToken, id: u64) -> Result<Value, ApiError> {
        let actor = self.config_actor(token)?;
        Ok(self.reload.apply(&actor, id, self.now())?)
    }

    fn config_forbidden(&self, token: &SessionToken, route: &str) {
        if let Some(session) = self.sessions.get(token, self.now()) {
            self.reload.refuse_forbidden(session.username(), route);
        }
    }

    fn config_rollback(&self, token: &SessionToken) -> Result<Value, ApiError> {
        let actor = self.config_actor(token)?;
        Ok(self.reload.rollback(&actor)?)
    }

    fn oidc_begin(&self, peer: &str) -> Result<OidcRedirect, ApiError> {
        self.begin_directory(peer)
    }

    fn oidc_finish(
        &self,
        callback: &OidcCallback<'_>,
        peer: &str,
    ) -> Result<SessionToken, ApiError> {
        self.finish_directory(callback, peer)
    }

    /// Lease view of this node for its pair peer, signed with the pair secret.
    fn ha_lease(&self, nonce: &str) -> Result<SignedLease, ApiError> {
        let secret = self.ha_secret.as_ref().ok_or(ApiError::NotFound)?;
        let message = LeaseMessage {
            version: LEASE_WIRE_VERSION,
            nonce: nonce.to_owned(),
            now_ms: self.now(),
            view: self.probe.state.ha.view(),
        };
        sign(secret, &message)
    }
}
