use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

/// Default PLC watchdog timeout in milliseconds (`15_000` ms).
pub const DEFAULT_WATCHDOG_TIMEOUT_MS: i64 = 15_000;

/// Supervisory control mode governed by [`PlcWatchdog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    /// Fail-safe local PLC autonomous control; no supervisory write authority.
    LocalAuto,
    /// Read-only supervisory monitoring and operator guidance; writes disabled.
    Advisory,
    /// Full remote supervisory control authority (requires healthy PLC heartbeat).
    Remote,
}

impl ControlMode {
    /// Return a static human-readable label for diagnostics and SIEM attributes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalAuto => "LocalAuto",
            Self::Advisory => "Advisory",
            Self::Remote => "Remote",
        }
    }
}

/// Configuration for [`PlcWatchdog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogConfig {
    /// Identifier of the supervised PLC endpoint (for example, `"plc-wwtp-01"`).
    pub plc_id: String,
    /// Heartbeat expiration timeout in milliseconds; must be greater than zero.
    pub timeout_ms: i64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            plc_id: "plc-01".to_owned(),
            timeout_ms: DEFAULT_WATCHDOG_TIMEOUT_MS,
        }
    }
}

impl WatchdogConfig {
    /// Create a new [`WatchdogConfig`].
    #[must_use]
    pub fn new(plc_id: impl Into<String>, timeout_ms: i64) -> Self {
        Self {
            plc_id: plc_id.into(),
            timeout_ms,
        }
    }

    /// Validate that `plc_id` is non-empty and `timeout_ms` is strictly positive.
    pub fn validate(&self) -> CoreResult<()> {
        if self.plc_id.trim().is_empty() {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: "plc_id must not be empty".to_owned(),
            });
        }
        if self.timeout_ms <= 0 {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: format!("timeout_ms ({}) must be greater than zero", self.timeout_ms),
            });
        }
        Ok(())
    }
}

/// Cause recorded on a [`WatchdogTransition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogReason {
    /// Elapsed time since last fresh heartbeat reached or exceeded `timeout_ms`.
    Timeout,
    /// Rolling heartbeat counter failed to advance between consecutive polls.
    FrozenCounter,
    /// PLC reported a non-`Good` quality classification.
    BadQuality,
}

impl WatchdogReason {
    /// Return a static canonical reason identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::FrozenCounter => "frozen_counter",
            Self::BadQuality => "bad_quality",
        }
    }
}

/// Snapshot of current PLC watchdog health and supervisory authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlcHealth {
    /// Supervised PLC endpoint identifier.
    pub plc_id: String,
    /// Current active control mode.
    pub mode: ControlMode,
    /// Current evaluated PLC communications quality.
    pub quality: Quality,
    /// Most recent observed rolling heartbeat counter.
    pub last_counter: Option<u64>,
    /// Timestamp of the most recent received heartbeat in Unix milliseconds.
    pub last_heartbeat_ms: Option<i64>,
    /// Timestamp of the most recent heartbeat with an advancing counter.
    pub last_fresh_heartbeat_ms: Option<i64>,
    /// Timestamp of the most recent [`PlcWatchdog::tick`] evaluation.
    pub last_tick_ms: Option<i64>,
    /// Count of consecutive heartbeats with a frozen rolling counter.
    pub frozen_heartbeats: u64,
}

/// Safety reversion or health degradation event emitted by [`PlcWatchdog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogTransition {
    /// Supervised PLC endpoint identifier.
    pub plc_id: String,
    /// Control mode before the transition.
    pub from_mode: ControlMode,
    /// Control mode after the transition.
    pub to_mode: ControlMode,
    /// Evaluated PLC quality before the transition.
    pub from_quality: Quality,
    /// Evaluated PLC quality after the transition.
    pub to_quality: Quality,
    /// Fault cause triggering the transition.
    pub reason: WatchdogReason,
    /// Transition timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
}

impl WatchdogTransition {
    /// Convert this watchdog transition into a [`SecurityEvent`] with kind [`SecurityEventKind::PlcCommsLoss`].
    #[must_use]
    pub fn to_security_event(
        &self,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
    ) -> SecurityEvent {
        let severity = if self.to_quality == Quality::BadCommFailure {
            SecuritySeverity::Critical
        } else {
            SecuritySeverity::Warning
        };
        let message = format!(
            "PLC {} watchdog {} ({} -> {}, quality {:?} -> {:?})",
            self.plc_id,
            self.reason.as_str(),
            self.from_mode.as_str(),
            self.to_mode.as_str(),
            self.from_quality,
            self.to_quality,
        );
        SecurityEvent::new(
            SecurityEventKind::PlcCommsLoss,
            severity,
            self.timestamp_ms,
            hostname,
            app_name,
            self.plc_id.clone(),
            message,
        )
        .with_detail("plc_id", self.plc_id.clone())
        .with_detail("reason", self.reason.as_str())
        .with_detail("from_mode", self.from_mode.as_str())
        .with_detail("to_mode", self.to_mode.as_str())
        .with_detail("quality", quality_str(self.to_quality))
    }
}

/// Deterministic PLC heartbeat watchdog enforcing fail-safe reversion to [`ControlMode::LocalAuto`].
#[derive(Debug, Clone)]
pub struct PlcWatchdog {
    config: WatchdogConfig,
    mode: ControlMode,
    quality: Quality,
    last_counter: Option<u64>,
    last_heartbeat_ms: Option<i64>,
    last_fresh_heartbeat_ms: Option<i64>,
    last_tick_ms: Option<i64>,
    last_observed_ms: Option<i64>,
    frozen_heartbeats: u64,
}

impl PlcWatchdog {
    /// Create a new [`PlcWatchdog`] starting in [`ControlMode::LocalAuto`] and [`Quality::Uncertain`].
    pub fn new(config: WatchdogConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            mode: ControlMode::LocalAuto,
            quality: Quality::Uncertain,
            last_counter: None,
            last_heartbeat_ms: None,
            last_fresh_heartbeat_ms: None,
            last_tick_ms: None,
            last_observed_ms: None,
            frozen_heartbeats: 0,
        })
    }

    /// Process a PLC heartbeat carrying a rolling `counter` and `reported_quality` at `now_ms`.
    ///
    /// Rejects regressive timestamps, accepts rolling counter wraparound via `last_counter != Some(counter)`,
    /// degrades quality and delegates to [`Self::tick`] when the counter is frozen, and immediately
    /// reverts [`ControlMode::Remote`] or [`ControlMode::Advisory`] to [`ControlMode::LocalAuto`] on any
    /// non-`Good` quality.
    pub fn heartbeat(
        &mut self,
        counter: u64,
        reported_quality: Quality,
        now_ms: i64,
    ) -> CoreResult<Option<WatchdogTransition>> {
        self.check_monotonic(now_ms)?;
        self.last_observed_ms = Some(now_ms);
        self.last_heartbeat_ms = Some(now_ms);

        let prev_mode = self.mode;
        let prev_quality = self.quality;
        let counter_advanced = self.last_counter != Some(counter);

        if counter_advanced {
            self.last_counter = Some(counter);
            self.frozen_heartbeats = 0;
            self.last_fresh_heartbeat_ms = Some(now_ms);
            self.quality = reported_quality;

            if self.quality != Quality::Good
                && (prev_mode != ControlMode::LocalAuto || prev_quality == Quality::Good)
            {
                self.mode = ControlMode::LocalAuto;
                return Ok(Some(WatchdogTransition {
                    plc_id: self.config.plc_id.clone(),
                    from_mode: prev_mode,
                    to_mode: ControlMode::LocalAuto,
                    from_quality: prev_quality,
                    to_quality: self.quality,
                    reason: WatchdogReason::BadQuality,
                    timestamp_ms: now_ms,
                }));
            }
            return Ok(None);
        }

        // Frozen rolling counter: degrade quality without refreshing last_fresh_heartbeat_ms.
        self.frozen_heartbeats = self.frozen_heartbeats.saturating_add(1);
        self.quality = match reported_quality {
            Quality::Good => Quality::Uncertain,
            other => other,
        };

        if let Some(mut timeout_transition) = self.tick(now_ms)? {
            timeout_transition.from_mode = prev_mode;
            timeout_transition.from_quality = prev_quality;
            return Ok(Some(timeout_transition));
        }

        if prev_mode != ControlMode::LocalAuto || prev_quality == Quality::Good {
            self.mode = ControlMode::LocalAuto;
            return Ok(Some(WatchdogTransition {
                plc_id: self.config.plc_id.clone(),
                from_mode: prev_mode,
                to_mode: ControlMode::LocalAuto,
                from_quality: prev_quality,
                to_quality: self.quality,
                reason: WatchdogReason::FrozenCounter,
                timestamp_ms: now_ms,
            }));
        }

        Ok(None)
    }

    /// Evaluate heartbeat timeout at `now_ms`, setting [`Quality::BadCommFailure`] and reverting to
    /// [`ControlMode::LocalAuto`] when `elapsed >= timeout_ms`.
    pub fn tick(&mut self, now_ms: i64) -> CoreResult<Option<WatchdogTransition>> {
        self.check_monotonic(now_ms)?;
        self.last_observed_ms = Some(now_ms);
        self.last_tick_ms = Some(now_ms);

        let Some(last_fresh_ms) = self.last_fresh_heartbeat_ms else {
            return Ok(None);
        };

        let elapsed = now_ms.saturating_sub(last_fresh_ms);
        if elapsed < self.config.timeout_ms {
            return Ok(None);
        }

        let prev_mode = self.mode;
        let prev_quality = self.quality;
        self.quality = Quality::BadCommFailure;
        self.mode = ControlMode::LocalAuto;

        if prev_mode != ControlMode::LocalAuto || prev_quality != Quality::BadCommFailure {
            return Ok(Some(WatchdogTransition {
                plc_id: self.config.plc_id.clone(),
                from_mode: prev_mode,
                to_mode: ControlMode::LocalAuto,
                from_quality: prev_quality,
                to_quality: Quality::BadCommFailure,
                reason: WatchdogReason::Timeout,
                timestamp_ms: now_ms,
            }));
        }

        Ok(None)
    }

    /// Transition supervisory [`ControlMode`] at `now_ms`.
    ///
    /// Reverts to [`ControlMode::LocalAuto`] unconditionally. Transitions to [`ControlMode::Advisory`]
    /// or [`ControlMode::Remote`] require non-timed-out [`Quality::Good`] PLC health.
    pub fn set_mode(&mut self, target_mode: ControlMode, now_ms: i64) -> CoreResult<()> {
        let _ = self.tick(now_ms)?;

        if target_mode == ControlMode::LocalAuto {
            self.mode = ControlMode::LocalAuto;
            return Ok(());
        }

        if self.quality != Quality::Good {
            return Err(CoreError::WatchdogNotHealthy {
                target_mode: target_mode.as_str(),
                quality: quality_str(self.quality),
            });
        }

        self.mode = target_mode;
        Ok(())
    }

    /// Return a snapshot of the current PLC watchdog health and supervisory control state.
    #[must_use]
    pub fn health(&self) -> PlcHealth {
        PlcHealth {
            plc_id: self.config.plc_id.clone(),
            mode: self.mode,
            quality: self.quality,
            last_counter: self.last_counter,
            last_heartbeat_ms: self.last_heartbeat_ms,
            last_fresh_heartbeat_ms: self.last_fresh_heartbeat_ms,
            last_tick_ms: self.last_tick_ms,
            frozen_heartbeats: self.frozen_heartbeats,
        }
    }

    fn check_monotonic(&self, now_ms: i64) -> CoreResult<()> {
        if let Some(prev) = self.last_observed_ms
            && now_ms < prev
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: prev,
                found_ms: now_ms,
            });
        }
        Ok(())
    }
}

const fn quality_str(quality: Quality) -> &'static str {
    match quality {
        Quality::Good => "Good",
        Quality::Uncertain => "Uncertain",
        Quality::BadCommFailure => "BadCommFailure",
        Quality::Substituted => "Substituted",
        Quality::ConfigError => "ConfigError",
        Quality::BadSensorFailure => "BadSensorFailure",
        Quality::Stale => "Stale",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{format_cef, format_rfc5424};

    #[test]
    fn startup_guard_blocks_remote_and_advisory_until_good_heartbeat() -> CoreResult<()> {
        assert!(matches!(
            PlcWatchdog::new(WatchdogConfig::new("", 15_000)),
            Err(CoreError::InvalidWatchdogConfig { .. })
        ));
        assert!(matches!(
            PlcWatchdog::new(WatchdogConfig::new("plc-01", 0)),
            Err(CoreError::InvalidWatchdogConfig { .. })
        ));

        let mut wd = PlcWatchdog::new(WatchdogConfig::default())?;
        let startup = wd.health();
        assert_eq!(startup.mode, ControlMode::LocalAuto);
        assert_eq!(startup.quality, Quality::Uncertain);

        assert!(matches!(
            wd.set_mode(ControlMode::Remote, 1_000),
            Err(CoreError::WatchdogNotHealthy {
                target_mode: "Remote",
                quality: "Uncertain",
            })
        ));
        assert!(matches!(
            wd.set_mode(ControlMode::Advisory, 1_000),
            Err(CoreError::WatchdogNotHealthy {
                target_mode: "Advisory",
                quality: "Uncertain",
            })
        ));

        // Healthy heartbeat enables Advisory and Remote transitions.
        assert_eq!(wd.heartbeat(1, Quality::Good, 2_000)?, None);
        wd.set_mode(ControlMode::Advisory, 2_500)?;
        assert_eq!(wd.health().mode, ControlMode::Advisory);
        wd.set_mode(ControlMode::Remote, 3_000)?;
        assert_eq!(wd.health().mode, ControlMode::Remote);
        Ok(())
    }

    #[test]
    fn timeout_reverts_remote_to_local_auto_and_emits_siem_event() -> CoreResult<()> {
        let mut wd = PlcWatchdog::new(WatchdogConfig::new("plc-clarifier-01", 15_000))?;
        wd.heartbeat(10, Quality::Good, 1_000)?;
        wd.set_mode(ControlMode::Remote, 2_000)?;

        // Before timeout boundary (15_999 < 1_000 + 15_000), remains Remote and Good.
        assert_eq!(wd.tick(15_999)?, None);
        assert_eq!(wd.health().mode, ControlMode::Remote);
        assert_eq!(wd.health().quality, Quality::Good);

        // At exact timeout boundary (elapsed == 15_000), sets Bad and reverts to LocalAuto.
        let transition = wd.tick(16_000)?;
        let Some(tr) = transition else {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: "expected timeout transition".to_owned(),
            });
        };
        assert_eq!(tr.from_mode, ControlMode::Remote);
        assert_eq!(tr.to_mode, ControlMode::LocalAuto);
        assert_eq!(tr.from_quality, Quality::Good);
        assert_eq!(tr.to_quality, Quality::BadCommFailure);
        assert_eq!(tr.reason, WatchdogReason::Timeout);
        assert_eq!(wd.health().mode, ControlMode::LocalAuto);
        assert_eq!(wd.health().quality, Quality::BadCommFailure);

        // Emits PlcCommsLoss SIEM event compatible with RFC 5424 and CEF.
        let ev = tr.to_security_event("edge-wwtp-01", "scadar-core");
        assert_eq!(ev.kind, SecurityEventKind::PlcCommsLoss);
        assert_eq!(ev.severity, SecuritySeverity::Critical);
        assert!(format_rfc5424(&ev).contains("PLC_COMMS_LOSS"));
        assert!(format_cef(&ev).contains("PLC_COMMS_LOSS"));
        Ok(())
    }

    #[test]
    fn frozen_counter_degrades_quality_and_reverts_mode() -> CoreResult<()> {
        let mut wd = PlcWatchdog::new(WatchdogConfig::new("plc-02", 15_000))?;
        wd.heartbeat(42, Quality::Good, 1_000)?;
        wd.set_mode(ControlMode::Remote, 1_500)?;

        // Repeated identical counter freezes watchdog and immediately reverts to LocalAuto.
        let transition = wd.heartbeat(42, Quality::Good, 2_000)?;
        let Some(tr) = transition else {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: "expected frozen counter transition".to_owned(),
            });
        };
        assert_eq!(tr.reason, WatchdogReason::FrozenCounter);
        assert_eq!(tr.from_mode, ControlMode::Remote);
        assert_eq!(tr.to_mode, ControlMode::LocalAuto);
        assert_eq!(tr.to_quality, Quality::Uncertain);
        assert_eq!(wd.health().frozen_heartbeats, 1);

        // Frozen counter across timeout boundary escalates to Bad via tick.
        let escalated = wd.heartbeat(42, Quality::Good, 16_000)?;
        let Some(esc) = escalated else {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: "expected timeout escalation on frozen counter".to_owned(),
            });
        };
        assert_eq!(esc.reason, WatchdogReason::Timeout);
        assert_eq!(esc.to_quality, Quality::BadCommFailure);
        Ok(())
    }

    #[test]
    fn bad_quality_reverts_advisory_and_accepts_counter_wraparound() -> CoreResult<()> {
        let mut wd = PlcWatchdog::new(WatchdogConfig::default())?;
        // Counter at u64::MAX wraps to 0 cleanly.
        assert_eq!(wd.heartbeat(u64::MAX, Quality::Good, 1_000)?, None);
        assert_eq!(wd.heartbeat(0, Quality::Good, 2_000)?, None);
        wd.set_mode(ControlMode::Advisory, 2_500)?;

        // Non-Good quality immediately reverts Advisory to LocalAuto.
        let transition = wd.heartbeat(1, Quality::BadCommFailure, 3_000)?;
        let Some(tr) = transition else {
            return Err(CoreError::InvalidWatchdogConfig {
                reason: "expected bad quality transition".to_owned(),
            });
        };
        assert_eq!(tr.reason, WatchdogReason::BadQuality);
        assert_eq!(tr.from_mode, ControlMode::Advisory);
        assert_eq!(tr.to_mode, ControlMode::LocalAuto);
        assert_eq!(tr.to_quality, Quality::BadCommFailure);

        // Regressive timestamps are rejected.
        let regressive = wd.heartbeat(2, Quality::Good, 2_999);
        assert!(matches!(
            regressive,
            Err(CoreError::NonMonotonicTimestamp {
                previous_ms: 3_000,
                found_ms: 2_999,
            })
        ));
        Ok(())
    }
}
