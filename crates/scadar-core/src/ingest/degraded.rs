use crate::alarm::AlarmPriority;
use crate::error::{CoreError, CoreResult};

/// Condition code raised while the critical ingest backlog is unhealthy.
pub const SCADA_STORAGE_DEGRADED: &str = "SCADA_STORAGE_DEGRADED";

/// Edge-triggered system condition emitted by the ingest policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemCondition {
    /// Stable condition code, for example [`SCADA_STORAGE_DEGRADED`].
    pub code: &'static str,
    /// Priority the condition should be annunciated with.
    pub priority: AlarmPriority,
    /// True when the condition became active, false when it cleared.
    pub active: bool,
}

/// Hysteresis monitor over the critical backlog relative to the critical capacity.
///
/// Raises when `backlog * 100 >= raise_pct * capacity`, clears when
/// `backlog * 100 < clear_pct * capacity`, and holds in between. A spill failure forces the
/// degraded state until a spill append succeeds or the backlog is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DegradedMonitor {
    raise_pct: u8,
    clear_pct: u8,
    active: bool,
    forced: bool,
}

impl Default for DegradedMonitor {
    fn default() -> Self {
        Self {
            raise_pct: 10,
            clear_pct: 5,
            active: false,
            forced: false,
        }
    }
}

fn wide(n: usize) -> u128 {
    u128::try_from(n).unwrap_or(u128::MAX)
}

impl DegradedMonitor {
    /// Create a monitor; requires `0 < clear_pct < raise_pct <= 100`.
    pub fn new(raise_pct: u8, clear_pct: u8) -> CoreResult<Self> {
        if clear_pct == 0 || clear_pct >= raise_pct || raise_pct > 100 {
            return Err(CoreError::InvalidDegradedThresholds {
                raise_pct,
                clear_pct,
            });
        }
        Ok(Self {
            raise_pct,
            clear_pct,
            active: false,
            forced: false,
        })
    }

    /// Record a failed spill operation; forces the degraded state.
    pub fn record_spill_failure(&mut self) {
        self.forced = true;
        self.active = true;
    }

    /// Record a successful spill append; lifts the forced state.
    pub fn record_spill_success(&mut self) {
        self.forced = false;
    }

    /// Re-evaluate against `backlog` items versus `capacity`; returns whether degraded.
    pub fn evaluate(&mut self, backlog: usize, capacity: usize) -> bool {
        if backlog == 0 {
            self.forced = false;
        }
        let load = wide(backlog).saturating_mul(100);
        let cap = wide(capacity);
        if self.forced || load >= cap.saturating_mul(u128::from(self.raise_pct)) {
            self.active = true;
        } else if load < cap.saturating_mul(u128::from(self.clear_pct)) {
            self.active = false;
        }
        self.active
    }

    /// True while degraded.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Current condition snapshot.
    #[must_use]
    pub const fn condition(&self) -> SystemCondition {
        SystemCondition {
            code: SCADA_STORAGE_DEGRADED,
            priority: AlarmPriority::Critical,
            active: self.active,
        }
    }
}
