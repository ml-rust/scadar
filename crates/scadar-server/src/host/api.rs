//! [`ApiBackend`] over a running host: CVT reads, the delta fan-out, health, metrics,
//! logins against the user store, operator requests through the engine, and audit export.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use scadar_core::{AuthSession, CoreError, Permission, TagDataType, VtqSample};
use scadar_store::{AggregateSpec, AuditStore, HistorianSample, IntervalAggregate, SqliteStore};

use super::bridge::{ApiCall, Fanout, send_within};
use super::coerce::coerce;
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::ha_wire::{LEASE_WIRE_VERSION, LeaseMessage, sign};
use super::health::HealthProbe;
use super::history::HistoryReader;
use super::incident::{IncidentParts, export_live};
use super::metrics::{ApiCounts, render};
use super::sessions::SessionTable;
use super::user_book::UserBook;
use crate::driver::Clock;
use crate::engine::{EngineInput, OperatorCommand, OperatorReply};
use crate::http::{
    ApiBackend, ApiError, HealthView, MAX_AUDIT_LIMIT, OperatorRequest, OperatorResponse,
    SessionInfo, SessionToken, SignedLease,
};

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
}

/// HTTP backend bound to one host.
pub(super) struct HostApi {
    cvt: CvtSnapshot,
    fanout: Arc<Fanout>,
    probe: HealthProbe,
    calls: SyncSender<ApiCall>,
    /// Login audit inputs; full means a login flood, never a reason to stall operators.
    auth: SyncSender<EngineInput>,
    auth_dropped: Arc<AtomicU64>,
    clock: Arc<dyn Clock>,
    tags: BTreeMap<String, (u32, TagDataType)>,
    users: Arc<UserBook>,
    sessions: SessionTable,
    db_path: PathBuf,
    next_correlation: AtomicU64,
    reply_wait: Duration,
    /// Pair secret signing lease replies; `None` outside a pair.
    ha_secret: Option<PairSecret>,
    /// Incident export context and the audit signing key.
    incident: IncidentParts,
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
        })
    }

    fn now(&self) -> i64 {
        i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX)
    }

    /// Queue `input` for the engine's next step, waiting at most the reply wait for room.
    fn submit(
        &self,
        input: EngineInput,
        reply: Option<SyncSender<OperatorReply>>,
    ) -> Result<(), ApiError> {
        send_within(&self.calls, ApiCall { input, reply }, self.reply_wait)
    }

    /// Queue a failed login's audit input without waiting; a full queue drops and counts it,
    /// as the engine already sees the flood that filled it.
    fn record_auth_failure(&self, actor: &str, peer: &str) {
        let failure = EngineInput::AuthFailure {
            actor: actor.to_owned(),
            peer: Some(peer.to_owned()),
        };
        // A stopped engine cannot record it either; the refusal stands regardless.
        if let Err(TrySendError::Full(_)) = self.auth.try_send(failure) {
            self.auth_dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Wait for the engine's reply to an operator input.
    ///
    /// On timeout the input stays queued or in flight and the engine may still apply it,
    /// so the caller is told the outcome is unknown rather than that it failed.
    fn wait_reply(&self, rx: &Receiver<OperatorReply>) -> Result<OperatorReply, ApiError> {
        rx.recv_timeout(self.reply_wait).map_err(|e| match e {
            RecvTimeoutError::Timeout => ApiError::Unavailable(
                "engine reply timed out; the outcome is unknown and the engine may still \
                 apply it, so check the audit log before retrying"
                    .into(),
            ),
            RecvTimeoutError::Disconnected => ApiError::Unavailable("engine stopped".into()),
        })
    }

    /// One operator request on `session`, whose lock the caller holds.
    fn operator_locked(
        &self,
        request: &OperatorRequest,
        session: &mut AuthSession,
    ) -> Result<OperatorResponse, ApiError> {
        let &(tag_id, data_type) = self
            .tags
            .get(&request.tag)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown tag '{}'", request.tag)))?;
        let mut typed = request.clone();
        typed.value = typed
            .value
            .take()
            .map(|v| coerce(v, data_type))
            .transpose()?;
        let action = typed.to_action(tag_id)?;
        let correlation_id = self.next_correlation.fetch_add(1, Ordering::AcqRel);
        let (tx, rx) = sync_channel(1);
        let command = OperatorCommand {
            correlation_id,
            session: session.clone(),
            action,
        };
        self.submit(EngineInput::Operator(command), Some(tx))?;
        let reply = self.wait_reply(&rx)?;
        *session = reply.session;
        reply.result.map_err(|e| ApiError::from(&e))?;
        Ok(OperatorResponse {
            correlation_id,
            verb: request.verb,
            tag: request.tag.clone(),
        })
    }

    fn history(&self) -> HistoryReader<'_> {
        HistoryReader {
            db_path: &self.db_path,
            tags: &self.tags,
            wait: self.reply_wait,
        }
    }

    /// Live session holding [`Permission::ExportAudit`].
    fn exporter(&self, token: &SessionToken) -> Result<AuthSession, ApiError> {
        let session = self
            .sessions
            .get(token, self.now())
            .ok_or(ApiError::Unauthorized)?;
        let role = session.effective_role();
        if role.has_permission(Permission::ExportAudit) {
            Ok(session)
        } else {
            Err(ApiError::Forbidden(format!(
                "role '{}' lacks '{}'",
                role.as_str(),
                Permission::ExportAudit.as_str()
            )))
        }
    }

    fn read_audit(&self, from_seq: u64, limit: u32) -> Result<(Vec<u8>, u64), ApiError> {
        let unavailable = |e: scadar_store::StoreError| ApiError::Unavailable(e.to_string());
        let store = SqliteStore::open(&self.db_path).map_err(unavailable)?;
        let mut lines = Vec::new();
        let mut count = 0_u64;
        // The route already bounds `limit`; keep the bound where the data is read.
        let limit = limit.min(MAX_AUDIT_LIMIT);
        for sequence in from_seq..from_seq.saturating_add(u64::from(limit)) {
            let Some(record) = store.audit_by_sequence(sequence).map_err(unavailable)? else {
                break;
            };
            serde_json::to_writer(&mut lines, &record).map_err(|e| ApiError::Io(e.to_string()))?;
            lines.push(b'\n');
            count = count.saturating_add(1);
        }
        Ok((lines, count))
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

    /// Locked-out accounts answer exactly like wrong passwords, so the response never
    /// confirms that an account exists; the lockout still reaches the audit chain.
    fn login(&self, user: &str, password: &str, peer: &str) -> Result<SessionToken, ApiError> {
        let now = self.now();
        let outcome = match self.users.authenticate(user, password, now) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.record_auth_failure(user, peer);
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
        let (lines, records) = self.read_audit(from_seq, limit)?;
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
