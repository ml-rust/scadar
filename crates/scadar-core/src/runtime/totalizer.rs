use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::runtime::snapshot::RuntimeSnapshot;
use crate::vtq::TagId;

/// Supported `schema_version` for [`RuntimeState`].
pub const RUNTIME_STATE_SCHEMA_VERSION: u32 = 1;

/// Persistable equipment run-hour and start-count state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeState {
    /// State schema version; must equal [`RUNTIME_STATE_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Run-status tag being totalized.
    pub tag_id: TagId,
    /// Accumulated running time in milliseconds.
    pub total_run_ms: u64,
    /// Count of stopped-to-running transitions.
    pub start_count: u64,
    /// Timestamp of the last counted start.
    pub last_start_ms: Option<i64>,
    /// Timestamp of the last counted stop.
    pub last_stop_ms: Option<i64>,
    /// Timestamp of the last accepted sample.
    pub last_sample_ms: Option<i64>,
    /// Last run state seen with usable quality.
    pub last_running: Option<bool>,
    /// `true` while the latest sample is unusable or no fresh sample followed a resume.
    pub frozen: bool,
    /// Timestamp at which the current frozen span began.
    pub frozen_since_ms: Option<i64>,
    /// Time in milliseconds excluded from totals because data was unusable or missing.
    pub excluded_ms: u64,
}

/// Effect of one [`RuntimeTotalizer::update`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeUpdate {
    /// Milliseconds added to `total_run_ms`.
    pub credited_ms: u64,
    /// Milliseconds added to `excluded_ms`.
    pub excluded_ms: u64,
    /// `true` when this sample counted a start.
    pub started: bool,
    /// `true` when this sample counted a stop.
    pub stopped: bool,
    /// Frozen flag after this sample.
    pub frozen: bool,
}

/// Deterministic run-hour totalizer with zero-order hold and quality gating.
///
/// Each interval `[previous sample, current sample)` belongs to the previous sample. It is
/// credited when that sample was usable and running, and excluded when that sample was unusable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTotalizer {
    state: RuntimeState,
}

impl RuntimeTotalizer {
    /// Create an empty totalizer for `tag_id`.
    #[must_use]
    pub const fn new(tag_id: TagId) -> Self {
        Self {
            state: RuntimeState {
                schema_version: RUNTIME_STATE_SCHEMA_VERSION,
                tag_id,
                total_run_ms: 0,
                start_count: 0,
                last_start_ms: None,
                last_stop_ms: None,
                last_sample_ms: None,
                last_running: None,
                frozen: false,
                frozen_since_ms: None,
                excluded_ms: 0,
            },
        }
    }

    /// Restore from persisted state; call [`RuntimeTotalizer::resume`] before new samples.
    pub fn from_state(state: RuntimeState) -> CoreResult<Self> {
        if state.schema_version != RUNTIME_STATE_SCHEMA_VERSION {
            return Err(CoreError::UnsupportedRuntimeSchemaVersion {
                expected: RUNTIME_STATE_SCHEMA_VERSION,
                found: state.schema_version,
            });
        }
        Ok(Self { state })
    }

    /// Return the current persistable state.
    #[must_use]
    pub const fn state(&self) -> &RuntimeState {
        &self.state
    }

    /// Apply one run-status sample at `ts_ms`.
    ///
    /// Regressing timestamps return [`CoreError::NonMonotonicTimestamp`] and leave state unchanged.
    /// The first sample only sets the baseline. Unusable samples freeze the totalizer and never
    /// change `last_running`; the next usable sample counts edges against the last usable state.
    pub fn update(
        &mut self,
        running: bool,
        quality: Quality,
        ts_ms: i64,
    ) -> CoreResult<RuntimeUpdate> {
        let span = self.span_to(ts_ms)?;
        let state = &mut self.state;
        let mut update = RuntimeUpdate::default();

        if state.last_sample_ms.is_some() {
            if state.frozen {
                update.excluded_ms = span;
            } else if state.last_running == Some(true) {
                update.credited_ms = span;
            }
        }
        state.total_run_ms = state.total_run_ms.saturating_add(update.credited_ms);
        state.excluded_ms = state.excluded_ms.saturating_add(update.excluded_ms);
        state.last_sample_ms = Some(ts_ms);

        if quality.allows_process_evaluation() {
            match (state.last_running, running) {
                (Some(false), true) => {
                    state.start_count = state.start_count.saturating_add(1);
                    state.last_start_ms = Some(ts_ms);
                    update.started = true;
                }
                (Some(true), false) => {
                    state.last_stop_ms = Some(ts_ms);
                    update.stopped = true;
                }
                _ => {}
            }
            state.last_running = Some(running);
            state.frozen = false;
            state.frozen_since_ms = None;
        } else if !state.frozen {
            state.frozen = true;
            state.frozen_since_ms = Some(ts_ms);
        }
        update.frozen = state.frozen;
        Ok(update)
    }

    /// Re-baseline after a restore at `now_ms`; return the excluded downtime in milliseconds.
    ///
    /// The gap since the last sample is excluded and the totalizer stays frozen until the next
    /// usable sample, so downtime is never credited.
    pub fn resume(&mut self, now_ms: i64) -> CoreResult<u64> {
        if self.state.last_sample_ms.is_none() {
            return Ok(0);
        }
        let gap = self.span_to(now_ms)?;
        let state = &mut self.state;
        state.excluded_ms = state.excluded_ms.saturating_add(gap);
        state.last_sample_ms = Some(now_ms);
        if !state.frozen {
            state.frozen = true;
            state.frozen_since_ms = Some(now_ms);
        }
        Ok(gap)
    }

    /// Capture counters under `label` at `at_ms`.
    #[must_use]
    pub fn snapshot(&self, label: impl Into<String>, at_ms: i64) -> RuntimeSnapshot {
        RuntimeSnapshot {
            label: label.into(),
            at_ms,
            tag_id: self.state.tag_id,
            total_run_ms: self.state.total_run_ms,
            start_count: self.state.start_count,
            excluded_ms: self.state.excluded_ms,
        }
    }

    fn span_to(&self, ts_ms: i64) -> CoreResult<u64> {
        let Some(previous_ms) = self.state.last_sample_ms else {
            return Ok(0);
        };
        if ts_ms < previous_ms {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms,
                found_ms: ts_ms,
            });
        }
        Ok(u64::try_from(i128::from(ts_ms) - i128::from(previous_ms)).unwrap_or(u64::MAX))
    }
}
