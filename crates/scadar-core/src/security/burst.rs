use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

const MAX_ACTORS: usize = 1024;

#[derive(Debug, Clone, Default)]
struct ActorState {
    times: VecDeque<i64>,
    warned: bool,
    escalated: bool,
}

/// Thresholds for [`FailureBurstDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BurstConfig {
    /// Failures within the window that raise a warning; must be positive.
    pub threshold: u32,
    /// Window length in milliseconds; must be positive.
    pub window_ms: i64,
    /// Failures within the window that escalate to an error; must exceed `threshold`.
    pub escalate_at: u32,
}

impl Default for BurstConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_ms: 60_000,
            escalate_at: 20,
        }
    }
}

/// Sliding-window detector for repeated failures by one actor.
///
/// Fires a Warning event when the failures inside the window reach `threshold` and an Error event
/// when they reach `escalate_at`, each once per burst. A burst ends when the window count falls
/// below `threshold` or on `record_success`. History per actor holds at most `escalate_at`
/// timestamps and at most 1024 actors are tracked.
#[derive(Debug, Clone)]
pub struct FailureBurstDetector {
    threshold: u32,
    window_ms: i64,
    escalate_at: u32,
    hostname: String,
    app_name: String,
    actors: BTreeMap<String, ActorState>,
}

impl Default for FailureBurstDetector {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_ms: 60_000,
            escalate_at: 20,
            hostname: String::new(),
            app_name: String::new(),
            actors: BTreeMap::new(),
        }
    }
}

impl FailureBurstDetector {
    /// Create a detector; requires `0 < threshold < escalate_at` and `window_ms > 0`.
    pub fn new(threshold: u32, window_ms: i64, escalate_at: u32) -> CoreResult<Self> {
        if threshold == 0 || escalate_at <= threshold {
            return Err(CoreError::InvalidSecurityConfig {
                reason: format!(
                    "burst thresholds must satisfy 0 < threshold ({threshold}) < escalate_at ({escalate_at})"
                ),
            });
        }
        if window_ms <= 0 {
            return Err(CoreError::InvalidSecurityConfig {
                reason: format!("window_ms ({window_ms}) must be greater than zero"),
            });
        }
        Ok(Self {
            threshold,
            window_ms,
            escalate_at,
            ..Self::default()
        })
    }

    /// Create a detector from a [`BurstConfig`]; same checks as [`Self::new`].
    pub fn from_config(config: &BurstConfig) -> CoreResult<Self> {
        Self::new(config.threshold, config.window_ms, config.escalate_at)
    }

    /// Set the host and application names stamped on emitted events.
    #[must_use]
    pub fn with_origin(mut self, hostname: impl Into<String>, app_name: impl Into<String>) -> Self {
        self.hostname = hostname.into();
        self.app_name = app_name.into();
        self
    }

    /// Record one failure for `actor`; returns an event when a threshold is first reached.
    pub fn record_failure(&mut self, actor: &str, now_ms: i64) -> Option<SecurityEvent> {
        if !self.actors.contains_key(actor) && self.actors.len() >= MAX_ACTORS {
            let stalest = self
                .actors
                .iter()
                .min_by_key(|(_, s)| s.times.back().copied().unwrap_or(i64::MIN))
                .map(|(k, _)| k.clone());
            if let Some(k) = stalest {
                self.actors.remove(&k);
            }
        }
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let threshold = usize::try_from(self.threshold).unwrap_or(usize::MAX);
        let escalate = usize::try_from(self.escalate_at).unwrap_or(usize::MAX);
        let state = self.actors.entry(actor.to_owned()).or_default();
        while state.times.front().is_some_and(|t| *t <= cutoff) {
            state.times.pop_front();
        }
        if state.times.len() < threshold {
            state.warned = false;
            state.escalated = false;
        }
        state.times.push_back(now_ms);
        while state.times.len() > escalate {
            state.times.pop_front();
        }
        let count = state.times.len();
        let severity = if count >= escalate && !state.escalated {
            state.escalated = true;
            state.warned = true;
            SecuritySeverity::Error
        } else if count >= threshold && !state.warned {
            state.warned = true;
            SecuritySeverity::Warning
        } else {
            return None;
        };
        Some(
            SecurityEvent::new(
                SecurityEventKind::AuthFailureBurst,
                severity,
                now_ms,
                self.hostname.clone(),
                self.app_name.clone(),
                actor,
                format!(
                    "{count} authentication failures for {actor} within {} ms",
                    self.window_ms
                ),
            )
            .with_detail("failures", count.to_string())
            .with_detail("window_ms", self.window_ms.to_string()),
        )
    }

    /// Record a success for `actor`, ending any burst.
    pub fn record_success(&mut self, actor: &str) {
        self.actors.remove(actor);
    }
}
