use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Alarm flood detection thresholds. Flood is detected and reported, never hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloodConfig {
    /// Sliding window length in milliseconds.
    pub window_ms: i64,
    /// Flood starts when annunciations in the window exceed this count.
    pub enter_threshold: usize,
    /// Flood ends on a tick when annunciations in the window fall below this count.
    pub exit_threshold: usize,
}

impl Default for FloodConfig {
    fn default() -> Self {
        Self {
            window_ms: 600_000,
            enter_threshold: 10,
            exit_threshold: 5,
        }
    }
}

impl FloodConfig {
    /// Require a positive window and `exit_threshold <= enter_threshold`.
    pub fn validate(&self) -> CoreResult<()> {
        if self.window_ms <= 0 {
            return Err(CoreError::InvalidAlarmConfig {
                reason: "flood window must be positive",
            });
        }
        if self.exit_threshold > self.enter_threshold {
            return Err(CoreError::InvalidAlarmConfig {
                reason: "flood exit threshold must not exceed enter threshold",
            });
        }
        Ok(())
    }
}

/// Flood state change reported by [`FloodDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloodChange {
    /// Flood started.
    Entered {
        /// Annunciations in the window at entry.
        count_in_window: usize,
    },
    /// Flood ended.
    Exited {
        /// Annunciations in the window at exit.
        count_in_window: usize,
        /// Length of the flood period in milliseconds.
        duration_ms: i64,
    },
}

/// Flood KPI snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloodReport {
    /// Whether a flood is in progress.
    pub in_flood: bool,
    /// Annunciations counted at the last update.
    pub count_in_window: usize,
    /// Start of the current flood, if any.
    pub flood_started_ms: Option<i64>,
    /// Number of flood periods started so far.
    pub flood_periods_total: u64,
    /// Total duration of completed flood periods in milliseconds.
    pub flood_ms_total: i64,
}

/// Sliding-window annunciation counter with enter/exit hysteresis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloodDetector {
    config: FloodConfig,
    events: VecDeque<i64>,
    in_flood: bool,
    flood_started_ms: Option<i64>,
    periods_total: u64,
    flood_ms_total: i64,
    last_ms: Option<i64>,
}

impl FloodDetector {
    /// Create a detector from a validated `config`.
    pub fn new(config: FloodConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            events: VecDeque::new(),
            in_flood: false,
            flood_started_ms: None,
            periods_total: 0,
            flood_ms_total: 0,
            last_ms: None,
        })
    }

    /// Return `true` while a flood is in progress.
    #[must_use]
    pub const fn in_flood(&self) -> bool {
        self.in_flood
    }

    fn step(&mut self, now_ms: i64) -> CoreResult<()> {
        if let Some(prev) = self.last_ms
            && now_ms < prev
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev,
                found_ms: now_ms,
            });
        }
        self.last_ms = Some(now_ms);
        let cutoff = now_ms.saturating_sub(self.config.window_ms);
        while self.events.front().is_some_and(|t| *t <= cutoff) {
            self.events.pop_front();
        }
        Ok(())
    }

    /// Count one annunciation at `now_ms`; returns a change when a flood starts.
    pub fn record(&mut self, now_ms: i64) -> CoreResult<Option<FloodChange>> {
        self.step(now_ms)?;
        self.events.push_back(now_ms);
        let count = self.events.len();
        if !self.in_flood && count > self.config.enter_threshold {
            self.in_flood = true;
            self.flood_started_ms = Some(now_ms);
            self.periods_total = self.periods_total.saturating_add(1);
            return Ok(Some(FloodChange::Entered {
                count_in_window: count,
            }));
        }
        Ok(None)
    }

    /// Age the window to `now_ms`; returns a change when a flood ends.
    pub fn tick(&mut self, now_ms: i64) -> CoreResult<Option<FloodChange>> {
        self.step(now_ms)?;
        let count = self.events.len();
        if self.in_flood && count < self.config.exit_threshold {
            let started = self.flood_started_ms.unwrap_or(now_ms);
            let duration_ms = now_ms.saturating_sub(started);
            self.flood_ms_total = self.flood_ms_total.saturating_add(duration_ms);
            self.in_flood = false;
            self.flood_started_ms = None;
            return Ok(Some(FloodChange::Exited {
                count_in_window: count,
                duration_ms,
            }));
        }
        Ok(None)
    }

    /// Return the KPI snapshot as of the last `record` or `tick`.
    #[must_use]
    pub fn report(&self) -> FloodReport {
        FloodReport {
            in_flood: self.in_flood,
            count_in_window: self.events.len(),
            flood_started_ms: self.flood_started_ms,
            flood_periods_total: self.periods_total,
            flood_ms_total: self.flood_ms_total,
        }
    }
}
