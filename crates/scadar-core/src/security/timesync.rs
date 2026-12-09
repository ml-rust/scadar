use serde::{Deserialize, Serialize};

use crate::alarm::AlarmPriority;
use crate::error::{CoreError, CoreResult};
use crate::ingest::SystemCondition;
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

/// Condition code raised while the clock is degraded.
pub const SCADA_TIME_DEGRADED: &str = "SCADA_TIME_DEGRADED";
/// Condition code raised while the clock is unsynchronised.
pub const SCADA_TIME_UNSYNCED: &str = "SCADA_TIME_UNSYNCED";

const STRATUM_DEGRADED_FROM: u8 = 5;

/// Health of the host clock, ordered from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeSyncState {
    /// Offset within bounds and source locked.
    Synced,
    /// Offset or source quality outside the nominal bounds.
    Degraded,
    /// Offset beyond the limit, source unknown, or samples stale.
    Unsynced,
}

/// Lock state of the time source as reported by the sync daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceState {
    /// Locked to the reference.
    Locked,
    /// Reference lost; free-running on a disciplined oscillator.
    Holdover,
    /// Free-running with no reference.
    Free,
    /// State not reported.
    Unknown,
}

/// One observation of the host clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSample {
    /// Observation time in Unix milliseconds.
    pub at_ms: i64,
    /// Signed offset to the reference in nanoseconds.
    pub offset_ns: i64,
    /// Source lock state.
    pub source: SourceState,
    /// Reference stratum when known.
    pub stratum: Option<u8>,
    /// Wall clock minus monotonic clock in nanoseconds; jumps when the wall clock is stepped.
    pub wall_minus_mono_ns: Option<i64>,
}

/// Thresholds for [`TimeSyncMonitor`]; all durations in nanoseconds unless noted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeSyncConfig {
    /// Absolute offset at or above which the clock is Degraded.
    pub degrade_ns: i64,
    /// Absolute offset at or above which the clock is Unsynced.
    pub unsync_ns: i64,
    /// Absolute offset at or below which a sample counts toward recovery to Synced.
    pub recover_ns: i64,
    /// Consecutive qualifying samples needed to improve the state.
    pub clear_samples: u32,
    /// Sample-to-sample jump at or above which a clock step is reported.
    pub step_ns: i64,
    /// Age in milliseconds after which the last sample is stale.
    pub stale_ms: i64,
}

impl Default for TimeSyncConfig {
    fn default() -> Self {
        Self {
            degrade_ns: 50_000_000,
            unsync_ns: 500_000_000,
            recover_ns: 25_000_000,
            clear_samples: 3,
            step_ns: 250_000_000,
            stale_ms: 120_000,
        }
    }
}

impl TimeSyncConfig {
    /// Preset for a PTP-disciplined clock: 1 ms degrade, 10 ms unsync, 0.5 ms recover, 5 ms step.
    #[must_use]
    pub fn ptp() -> Self {
        Self {
            degrade_ns: 1_000_000,
            unsync_ns: 10_000_000,
            recover_ns: 500_000,
            step_ns: 5_000_000,
            ..Self::default()
        }
    }

    /// Validate `0 < recover < degrade < unsync`, `step >= degrade`, `clear_samples >= 1`,
    /// `stale_ms > 0`.
    pub fn validate(&self) -> CoreResult<()> {
        let bad = |reason: String| Err(CoreError::InvalidTimeSyncConfig { reason });
        if self.recover_ns <= 0 || self.recover_ns >= self.degrade_ns {
            return bad(format!(
                "recover_ns ({}) must satisfy 0 < recover_ns < degrade_ns ({})",
                self.recover_ns, self.degrade_ns
            ));
        }
        if self.degrade_ns >= self.unsync_ns {
            return bad(format!(
                "degrade_ns ({}) must be less than unsync_ns ({})",
                self.degrade_ns, self.unsync_ns
            ));
        }
        if self.step_ns < self.degrade_ns {
            return bad(format!(
                "step_ns ({}) must be at least degrade_ns ({})",
                self.step_ns, self.degrade_ns
            ));
        }
        if self.clear_samples == 0 {
            return bad("clear_samples must be at least one".to_owned());
        }
        if self.stale_ms <= 0 {
            return bad(format!(
                "stale_ms ({}) must be greater than zero",
                self.stale_ms
            ));
        }
        Ok(())
    }
}

/// Abrupt clock jump detected between two samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockStepEvent {
    /// Time of the sample that revealed the step, in Unix milliseconds.
    pub at_ms: i64,
    /// Change in reported offset since the previous sample, nanoseconds.
    pub offset_delta_ns: i64,
    /// Change in wall-minus-monotonic since the previous sample, when both reported.
    pub wall_delta_ns: Option<i64>,
}

impl ClockStepEvent {
    /// Build the SIEM event for this step, stamped `timestamp_ms`.
    #[must_use]
    pub fn to_security_event(
        &self,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
        timestamp_ms: i64,
    ) -> SecurityEvent {
        let mut ev = SecurityEvent::new(
            SecurityEventKind::ClockStep,
            SecurityEventKind::ClockStep.default_severity(),
            timestamp_ms,
            hostname,
            app_name,
            "timesync",
            format!(
                "clock step detected: offset delta {} ns",
                self.offset_delta_ns
            ),
        )
        .with_detail("offset_delta_ns", self.offset_delta_ns.to_string())
        .with_detail("sample_ms", self.at_ms.to_string());
        if let Some(w) = self.wall_delta_ns {
            ev = ev.with_detail("wall_delta_ns", w.to_string());
        }
        ev
    }
}

/// State change reported by [`TimeSyncMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncTransition {
    /// Previous state.
    pub from: TimeSyncState,
    /// New state.
    pub to: TimeSyncState,
    /// Time of the change in Unix milliseconds.
    pub at_ms: i64,
}

impl TimeSyncState {
    /// Stable lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::Degraded => "degraded",
            Self::Unsynced => "unsynced",
        }
    }
}

impl TimeSyncTransition {
    /// Build the [`SecurityEventKind::TimeSyncDegraded`] SIEM event; recovery to Synced is
    /// Informational, Unsynced is Error, Degraded is Warning.
    #[must_use]
    pub fn to_security_event(
        &self,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
    ) -> SecurityEvent {
        let severity = match self.to {
            TimeSyncState::Synced => SecuritySeverity::Informational,
            TimeSyncState::Degraded => SecuritySeverity::Warning,
            TimeSyncState::Unsynced => SecuritySeverity::Error,
        };
        SecurityEvent::new(
            SecurityEventKind::TimeSyncDegraded,
            severity,
            self.at_ms,
            hostname,
            app_name,
            "timesync",
            format!("time sync {} -> {}", self.from.as_str(), self.to.as_str()),
        )
        .with_detail("from", self.from.as_str())
        .with_detail("to", self.to.as_str())
    }
}

/// Outcome of one [`TimeSyncMonitor::observe`] or [`TimeSyncMonitor::tick`] call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TimeSyncUpdate {
    /// Set when the state changed.
    pub transition: Option<TimeSyncTransition>,
    /// Edge-triggered conditions: the new state's code active first, then the old one inactive.
    pub conditions: Vec<SystemCondition>,
    /// Set when the sample revealed a clock step.
    pub step: Option<ClockStepEvent>,
}

/// Clock health monitor with immediate worsening and hysteresis on recovery.
///
/// Raw classification of a sample: Unsynced when `|offset| >= unsync_ns` or the source is
/// Unknown; Degraded when `|offset| >= degrade_ns`, the source is Holdover or Free, or the
/// stratum is 5 or more; otherwise Synced. A worse raw state applies at once. An improvement needs
/// `clear_samples` consecutive better samples (a Synced target also needs
/// `|offset| <= recover_ns`) and lands on the worst raw state in that run. The monitor starts
/// Synced; `tick` does nothing until the first sample.
#[derive(Debug, Clone)]
pub struct TimeSyncMonitor {
    config: TimeSyncConfig,
    state: TimeSyncState,
    prev: Option<TimeSample>,
    last_at_ms: Option<i64>,
    streak: u32,
    streak_target: TimeSyncState,
}

fn limit(ns: i64) -> u64 {
    u64::try_from(ns).unwrap_or(u64::MAX)
}

const fn condition_for(state: TimeSyncState, active: bool) -> Option<SystemCondition> {
    match state {
        TimeSyncState::Synced => None,
        TimeSyncState::Degraded => Some(SystemCondition {
            code: SCADA_TIME_DEGRADED,
            priority: AlarmPriority::Medium,
            active,
        }),
        TimeSyncState::Unsynced => Some(SystemCondition {
            code: SCADA_TIME_UNSYNCED,
            priority: AlarmPriority::High,
            active,
        }),
    }
}

impl TimeSyncMonitor {
    /// Create a monitor after validating `config`.
    pub fn new(config: TimeSyncConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            state: TimeSyncState::Synced,
            prev: None,
            last_at_ms: None,
            streak: 0,
            streak_target: TimeSyncState::Synced,
        })
    }

    /// Current state.
    #[must_use]
    pub const fn state(&self) -> TimeSyncState {
        self.state
    }

    fn raw(&self, s: &TimeSample) -> TimeSyncState {
        let abs = s.offset_ns.unsigned_abs();
        if abs >= limit(self.config.unsync_ns) || s.source == SourceState::Unknown {
            TimeSyncState::Unsynced
        } else if abs >= limit(self.config.degrade_ns)
            || matches!(s.source, SourceState::Holdover | SourceState::Free)
            || s.stratum.is_some_and(|n| n >= STRATUM_DEGRADED_FROM)
        {
            TimeSyncState::Degraded
        } else {
            TimeSyncState::Synced
        }
    }

    fn step_of(&self, s: &TimeSample) -> Option<ClockStepEvent> {
        let p = self.prev?;
        let step = limit(self.config.step_ns);
        let offset_delta_ns = s.offset_ns.saturating_sub(p.offset_ns);
        let wall_delta_ns = match (s.wall_minus_mono_ns, p.wall_minus_mono_ns) {
            (Some(a), Some(b)) => Some(a.saturating_sub(b)),
            _ => None,
        };
        let hit = offset_delta_ns.unsigned_abs() >= step
            || wall_delta_ns.is_some_and(|w| w.unsigned_abs() >= step);
        hit.then_some(ClockStepEvent {
            at_ms: s.at_ms,
            offset_delta_ns,
            wall_delta_ns,
        })
    }

    fn move_to(&mut self, to: TimeSyncState, at_ms: i64) -> TimeSyncUpdate {
        let from = self.state;
        self.streak = 0;
        self.streak_target = TimeSyncState::Synced;
        if from == to {
            return TimeSyncUpdate::default();
        }
        self.state = to;
        let conditions = [condition_for(to, true), condition_for(from, false)]
            .into_iter()
            .flatten()
            .collect();
        TimeSyncUpdate {
            transition: Some(TimeSyncTransition { from, to, at_ms }),
            conditions,
            step: None,
        }
    }

    /// Feed one clock sample.
    pub fn observe(&mut self, sample: TimeSample) -> TimeSyncUpdate {
        let step = self.step_of(&sample);
        let raw = self.raw(&sample);
        self.prev = Some(sample);
        self.last_at_ms = Some(
            self.last_at_ms
                .map_or(sample.at_ms, |t| t.max(sample.at_ms)),
        );

        let mut update = if raw > self.state {
            self.move_to(raw, sample.at_ms)
        } else {
            let within = sample.offset_ns.unsigned_abs() <= limit(self.config.recover_ns);
            let qualifies = raw < self.state && (raw != TimeSyncState::Synced || within);
            if qualifies {
                self.streak = self.streak.saturating_add(1);
                self.streak_target = self.streak_target.max(raw);
                if self.streak >= self.config.clear_samples {
                    let target = self.streak_target;
                    self.move_to(target, sample.at_ms)
                } else {
                    TimeSyncUpdate::default()
                }
            } else {
                self.streak = 0;
                self.streak_target = TimeSyncState::Synced;
                TimeSyncUpdate::default()
            }
        };
        update.step = step;
        update
    }

    /// Check for stale samples at `now_ms`; stale forces Unsynced.
    pub fn tick(&mut self, now_ms: i64) -> TimeSyncUpdate {
        match self.last_at_ms {
            Some(t) if now_ms.saturating_sub(t) > self.config.stale_ms => {
                self.move_to(TimeSyncState::Unsynced, now_ms)
            }
            _ => TimeSyncUpdate::default(),
        }
    }
}
