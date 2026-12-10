//! The swap step of a configuration reload: start the changed drivers and hand them to the
//! engine thread with a swap it must apply before a deadline.

use std::sync::PoisonError;
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use serde::Serialize;

use super::bridge::{ApiCall, ReloadSlot, send_within};
use super::reload::{Inner, ReloadService};
use super::reload_drivers::spawn_drivers;
use super::reload_error::ReloadError;
use crate::config::{ConfigDiff, LoadedConfig};
use crate::engine::{ConfigAction, ConfigEvent, ConfigSwap, EngineInput, ReloadSummary};
use crate::http::ApiError;

/// Engine clock milliseconds after the request within which the engine may apply a swap.
const SWAP_DEADLINE_MS: u64 = 30_000;
/// Extra wait past the deadline for the engine step that handled the swap to answer.
const SWAP_MARGIN_MS: u64 = 30_000;
/// Longest wait for the engine to answer a swap; longer than the deadline, so a caller
/// normally sees the outcome of a swap the engine applied.
const SWAP_WAIT: Duration = Duration::from_millis(SWAP_DEADLINE_MS.saturating_add(SWAP_MARGIN_MS));

/// Reply to an approve, apply, or rollback request.
#[derive(Debug, Serialize)]
pub(super) struct StepReply<'a> {
    pub(super) action: ConfigAction,
    pub(super) id: Option<u64>,
    pub(super) sha: &'a str,
    pub(super) previous_sha: &'a str,
    pub(super) summary: Option<&'a ReloadSummary>,
}

/// Serialize a reply body.
pub(super) fn json<T: Serialize>(value: &T) -> Result<serde_json::Value, ReloadError> {
    serde_json::to_value(value).map_err(|e| ReloadError::Api(ApiError::Io(e.to_string())))
}

/// True when the engine already sealed the `config.refuse` record for `err`.
pub(super) const fn sealed_by_engine(err: &ReloadError) -> bool {
    matches!(
        err,
        ReloadError::Engine(crate::engine::EngineError::SwapExpired { .. })
    )
}

impl ReloadService {
    /// Record `loaded` as live and reply with `summary`.
    pub(super) fn went_live(
        &self,
        inner: &mut Inner,
        loaded: LoadedConfig,
        action: ConfigAction,
        id: Option<u64>,
        summary: &ReloadSummary,
    ) -> Result<serde_json::Value, ReloadError> {
        let previous = std::mem::replace(&mut inner.current, loaded);
        // Staged diffs were taken against the configuration that is no longer live.
        inner.clear_staged();
        {
            let mut cfg = self
                .state
                .config
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cfg.sha.clone_from(&inner.current.source.config_sha);
            cfg.catalog_sha
                .clone_from(&inner.current.source.catalog_sha);
            cfg.equipment_sha
                .clone_from(&inner.current.source.equipment_sha);
            cfg.reloads = cfg.reloads.saturating_add(1);
            cfg.last_reload_ms = Some(self.clock.now_ms());
        }
        let reply = json(&StepReply {
            action,
            id,
            sha: &inner.current.source.config_sha,
            previous_sha: &previous.source.config_sha,
            summary: Some(summary),
        });
        inner.previous = Some(previous);
        reply
    }

    /// Build the engine tables and changed drivers of `new`, then have the engine swap.
    ///
    /// New runners start before the swap and go to the engine thread with it; on the
    /// engine's outcome the engine loop installs them and retires the replaced ones, or
    /// stops them, whether or not this caller still waits. This only relays the outcome.
    pub(super) fn swap(
        &self,
        inner: &mut Inner,
        new: &LoadedConfig,
        diff: &ConfigDiff,
        event: ConfigEvent,
    ) -> Result<ReloadSummary, ReloadError> {
        let correlation_id = inner.next_correlation;
        inner.next_correlation = correlation_id.saturating_add(1);
        let deadline_ms = self.clock.now_ms().saturating_add(SWAP_DEADLINE_MS);
        let swap = ConfigSwap::build(correlation_id, deadline_ms, new, event)?;
        let runners = spawn_drivers(&diff.restarted_drivers(), new, &self.clock, &self.events)?;
        let (tx, rx) = sync_channel(1);
        let call = ApiCall {
            input: EngineInput::ConfigSwap(Box::new(swap)),
            reply: None,
            reload: Some(ReloadSlot { reply: tx, runners }),
        };
        // A call that cannot be queued is dropped, and its new runners stop as they drop.
        send_within(&self.calls, call, self.wait)?;
        match rx.recv_timeout(SWAP_WAIT) {
            Ok(outcome) => outcome.result.map_err(ReloadError::Engine),
            Err(_) => Err(ReloadError::Api(ApiError::Unavailable(
                "engine did not answer the reload; check the audit log for config.apply".into(),
            ))),
        }
    }
}
