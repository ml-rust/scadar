//! Controlled configuration reload: stage, approve, apply, and roll back a configuration
//! on a running host, each step sealed in the audit chain.
//!
//! New engine tables and driver runners are built on the calling HTTP thread; the engine
//! swaps them in with one input, so it never waits on a build.

use std::collections::BTreeMap;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;

use super::bridge::{ApiCall, send_within};
use super::health::HealthState;
use super::reload_error::ReloadError;
use super::reload_swap::{StepReply, json, sealed_by_engine};
use crate::config::{ConfigDiff, LoadedConfig, load_text_scoped};
use crate::engine::{ConfigAction, ConfigEvent, ConfigSwap, EngineInput};
use crate::http::ApiError;
use crate::incident::IncidentContext;
use scadar_drivers::{Clock, DriverEvent};

/// How long a staged configuration stays applicable, in milliseconds.
pub(super) const STAGE_TTL_MS: i64 = 15 * 60 * 1_000;
/// Most staged configurations held at once.
const MAX_STAGED: usize = 8;

/// Everything the reload service takes from the host.
pub(super) struct ReloadParts {
    pub(super) current: LoadedConfig,
    pub(super) events: SyncSender<DriverEvent>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) calls: SyncSender<ApiCall>,
    pub(super) state: Arc<HealthState>,
    pub(super) wait: Duration,
}

struct Staged {
    loaded: LoadedConfig,
    diff: ConfigDiff,
    base_sha: String,
    stager: String,
    approver: Option<String>,
    expires_ms: i64,
}

/// Running, previous, and staged configurations of one host.
pub(super) struct Inner {
    /// Live configuration.
    pub(super) current: LoadedConfig,
    /// Configuration a rollback returns to.
    pub(super) previous: Option<LoadedConfig>,
    staged: BTreeMap<u64, Staged>,
    next_id: u64,
    /// Correlation id of the next swap.
    pub(super) next_correlation: u64,
}

impl Inner {
    /// Drop every staged configuration.
    pub(super) fn clear_staged(&mut self) {
        self.staged.clear();
    }
}

/// Reply to a stage request.
#[derive(Debug, Serialize)]
struct StageReply<'a> {
    id: u64,
    sha: &'a str,
    catalog_sha: &'a str,
    equipment_sha: Option<&'a str>,
    current_sha: &'a str,
    sensitive: bool,
    approval_required: bool,
    expires_at_ms: i64,
    diff: &'a ConfigDiff,
    report: String,
}

/// Staging area and swap driver for one host.
pub(super) struct ReloadService {
    inner: Mutex<Inner>,
    /// Event sender handed to new runners.
    pub(super) events: SyncSender<DriverEvent>,
    /// Engine clock.
    pub(super) clock: Arc<dyn Clock>,
    /// API input queue of the engine.
    pub(super) calls: SyncSender<ApiCall>,
    /// Health state updated on each reload.
    pub(super) state: Arc<HealthState>,
    /// Longest wait for room in the engine queue.
    pub(super) wait: Duration,
}

impl ReloadService {
    /// Service over the running configuration in `parts`.
    pub(super) fn new(parts: ReloadParts) -> Self {
        {
            let mut cfg = parts
                .state
                .config
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cfg.sha.clone_from(&parts.current.source.config_sha);
            cfg.catalog_sha
                .clone_from(&parts.current.source.catalog_sha);
            cfg.equipment_sha
                .clone_from(&parts.current.source.equipment_sha);
        }
        Self {
            inner: Mutex::new(Inner {
                current: parts.current,
                previous: None,
                staged: BTreeMap::new(),
                next_id: 1,
                next_correlation: 1,
            }),
            events: parts.events,
            clock: parts.clock,
            calls: parts.calls,
            state: parts.state,
            wait: parts.wait,
        }
    }

    fn submit(&self, input: EngineInput) -> Result<(), ApiError> {
        let call = ApiCall {
            input,
            reply: None,
            reload: None,
        };
        send_within(&self.calls, call, self.wait)
    }

    /// Seal a `config.refuse` record for `err`, unless the engine sealed one already,
    /// then return `err`.
    fn refuse(&self, mut event: ConfigEvent, err: ReloadError) -> ReloadError {
        if sealed_by_engine(&err) {
            return err;
        }
        event.action = ConfigAction::Refuse;
        // Parser and validation text can quote the submitted configuration; the audit
        // record keeps only the digest in `new_sha`.
        event.reason = Some(match err {
            ReloadError::Invalid(_) => "invalid configuration".to_owned(),
            _ => err.to_string(),
        });
        // The refusal stands even when its record cannot be queued.
        let _ = self.submit(EngineInput::Config(event));
        err
    }

    /// Seal a `config.refuse` record for an authenticated request that lacks
    /// `edit_config`; the record names the actor and route, never the request body.
    pub(super) fn refuse_forbidden(&self, actor: &str, route: &str) {
        let mut event = Self::event(&self.lock(), ConfigAction::Refuse, actor);
        event.reason = Some("forbidden".to_owned());
        event.route = Some(route.to_owned());
        // The refusal stands even when its record cannot be queued.
        let _ = self.submit(EngineInput::Config(event));
    }

    fn event(inner: &Inner, action: ConfigAction, actor: &str) -> ConfigEvent {
        ConfigEvent {
            action,
            actor: actor.to_owned(),
            staged_id: None,
            stager: None,
            approver: None,
            current_sha: inner.current.source.config_sha.clone(),
            new_sha: None,
            new_catalog_sha: None,
            new_equipment_sha: None,
            sensitive: false,
            changes: 0,
            reason: None,
            route: None,
        }
    }

    fn staged_event(inner: &Inner, action: ConfigAction, actor: &str, id: u64) -> ConfigEvent {
        let mut event = Self::event(inner, action, actor);
        event.staged_id = Some(id);
        if let Some(s) = inner.staged.get(&id) {
            event.stager = Some(s.stager.clone());
            event.approver.clone_from(&s.approver);
            event.set_new_source(&s.loaded.source);
            event.sensitive = s.diff.sensitive();
            event.changes = s.diff.changes.len();
        }
        event
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Incident export facts of the live configuration.
    pub(super) fn incident_context(&self) -> IncidentContext {
        IncidentContext::from_loaded(&self.lock().current)
    }

    /// Validate `body` like `check-config`, diff it against the running configuration,
    /// and stage it.
    pub(super) fn stage(
        &self,
        actor: &str,
        body: &[u8],
        now: i64,
    ) -> Result<serde_json::Value, ReloadError> {
        let mut inner = self.lock();
        inner.staged.retain(|_, s| s.expires_ms > now);
        let mut event = Self::event(&inner, ConfigAction::Stage, actor);
        event.new_sha = Some(crate::config::sha256_hex(body));
        let checked = std::str::from_utf8(body)
            .map_err(|_| ReloadError::Invalid("configuration is not UTF-8".to_owned()))
            .and_then(|text| {
                load_text_scoped(text, &inner.current.source.dir)
                    .map_err(|e| ReloadError::Invalid(e.to_string()))
            });
        let loaded = checked.map_err(|e| self.refuse(event.clone(), e))?;
        event.set_new_source(&loaded.source);
        let diff = ConfigDiff::between(&inner.current, &loaded);
        event.sensitive = diff.sensitive();
        event.changes = diff.changes.len();
        let restart: Vec<String> = diff
            .needs_node_restart()
            .map(|c| match &c.field {
                Some(f) => format!("{} {} {f}", c.group.as_str(), c.subject),
                None => format!("{} {}", c.group.as_str(), c.subject),
            })
            .collect();
        let refusal = if diff.is_empty() {
            Some(ReloadError::NoChanges)
        } else if !restart.is_empty() {
            Some(ReloadError::RequiresRestart(restart.join(", ")))
        } else if inner.staged.len() >= MAX_STAGED {
            Some(ReloadError::TooManyStaged)
        } else {
            ConfigSwap::build(0, u64::MAX, &loaded, event.clone())
                .err()
                .map(ReloadError::Engine)
        };
        if let Some(err) = refusal {
            return Err(self.refuse(event, err));
        }
        let id = inner.next_id;
        inner.next_id = id.saturating_add(1);
        event.staged_id = Some(id);
        event.stager = Some(actor.to_owned());
        self.submit(EngineInput::Config(event))?;
        let expires_at_ms = now.saturating_add(STAGE_TTL_MS);
        let reply = StageReply {
            id,
            sha: &loaded.source.config_sha,
            catalog_sha: &loaded.source.catalog_sha,
            equipment_sha: loaded.source.equipment_sha.as_deref(),
            current_sha: &inner.current.source.config_sha,
            sensitive: diff.sensitive(),
            approval_required: diff.sensitive(),
            expires_at_ms,
            diff: &diff,
            report: diff.render(),
        };
        let value = json(&reply)?;
        let base_sha = inner.current.source.config_sha.clone();
        inner.staged.insert(
            id,
            Staged {
                loaded,
                diff,
                base_sha,
                stager: actor.to_owned(),
                approver: None,
                expires_ms: expires_at_ms,
            },
        );
        Ok(value)
    }

    /// Record a second engineer's approval of staged configuration `id`.
    pub(super) fn approve(
        &self,
        actor: &str,
        id: u64,
        now: i64,
    ) -> Result<serde_json::Value, ReloadError> {
        let mut inner = self.lock();
        inner.staged.retain(|_, s| s.expires_ms > now);
        let event = Self::staged_event(&inner, ConfigAction::Approve, actor, id);
        let Some(staged) = inner.staged.get_mut(&id) else {
            return Err(self.refuse(event, ReloadError::NotStaged { id }));
        };
        if staged.stager == actor {
            return Err(self.refuse(event, ReloadError::SelfApproval));
        }
        let mut event = event;
        event.approver = Some(actor.to_owned());
        // The approval counts only once its audit record is queued.
        self.submit(EngineInput::Config(event))?;
        staged.approver = Some(actor.to_owned());
        let sha = staged.loaded.source.config_sha.clone();
        json(&StepReply {
            action: ConfigAction::Approve,
            id: Some(id),
            sha: &sha,
            previous_sha: &inner.current.source.config_sha,
            summary: None,
        })
    }

    /// Make staged configuration `id` live.
    pub(super) fn apply(
        &self,
        actor: &str,
        id: u64,
        now: i64,
    ) -> Result<serde_json::Value, ReloadError> {
        let mut inner = self.lock();
        inner.staged.retain(|_, s| s.expires_ms > now);
        let event = Self::staged_event(&inner, ConfigAction::Apply, actor, id);
        let Some(staged) = inner.staged.get(&id) else {
            return Err(self.refuse(event, ReloadError::NotStaged { id }));
        };
        let refusal = if staged.base_sha != inner.current.source.config_sha {
            Some(ReloadError::Stale)
        } else if staged.diff.sensitive() && staged.approver.is_none() {
            Some(ReloadError::NeedsApproval)
        } else {
            None
        };
        if let Some(err) = refusal {
            return Err(self.refuse(event, err));
        }
        let Some(staged) = inner.staged.remove(&id) else {
            return Err(ReloadError::NotStaged { id });
        };
        let summary = self
            .swap(&mut inner, &staged.loaded, &staged.diff, event.clone())
            .map_err(|e| self.refuse(event, e))?;
        self.went_live(
            &mut inner,
            staged.loaded,
            ConfigAction::Apply,
            Some(id),
            &summary,
        )
    }

    /// Make the previous configuration live again.
    pub(super) fn rollback(&self, actor: &str) -> Result<serde_json::Value, ReloadError> {
        let mut inner = self.lock();
        let mut event = Self::event(&inner, ConfigAction::Rollback, actor);
        let Some(previous) = inner.previous.clone() else {
            return Err(self.refuse(event, ReloadError::NoPrevious));
        };
        let diff = ConfigDiff::between(&inner.current, &previous);
        event.set_new_source(&previous.source);
        event.sensitive = diff.sensitive();
        event.changes = diff.changes.len();
        let summary = self
            .swap(&mut inner, &previous, &diff, event.clone())
            .map_err(|e| self.refuse(event, e))?;
        self.went_live(&mut inner, previous, ConfigAction::Rollback, None, &summary)
    }
}
