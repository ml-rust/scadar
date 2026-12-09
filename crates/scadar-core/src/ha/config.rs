use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Default Active leader lease duration in milliseconds (`10_000` ms).
pub const DEFAULT_LEASE_DURATION_MS: i64 = 10_000;

/// Default clock-skew safety margin added after peer lease expiration before promotion (`1_500` ms).
pub const DEFAULT_CLOCK_SKEW_MARGIN_MS: i64 = 1_500;

/// Default minimum percentage of supervised PLCs required to hold or assume leadership (`50`%).
pub const DEFAULT_MIN_PLC_REACHABILITY_PCT: u8 = 50;

/// Active-Standby High-Availability node role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaRole {
    /// Passive standby node; PLC write sockets remain closed.
    Standby,
    /// Active leader holding a valid lease and monotonic fencing term.
    Active,
    /// Fenced node isolated after split-brain or higher-term detection until explicitly cleared.
    Fenced,
}

impl HaRole {
    /// Return the static canonical label for this HA role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::Active => "active",
            Self::Fenced => "fenced",
        }
    }
}

/// Configuration governing lease duration, clock-skew fencing, witness quorum, and deaf-leader checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaConfig {
    /// Unique identifier for this HA runtime node (for example, `"scada-node-a"`).
    pub node_id: String,
    /// Leader lease duration in milliseconds; must be greater than zero.
    pub lease_duration_ms: i64,
    /// Clock-skew safety margin in milliseconds waited after known lease expiry; must be `>= 0`.
    pub clock_skew_margin_ms: i64,
    /// Minimum reachable PLC percentage (`1..=100`) required to hold or acquire Active leadership.
    pub min_plc_reachability_pct: u8,
    /// When `true`, automatic promotion requires an affirmative witness quorum signal.
    pub require_witness: bool,
}

impl Default for HaConfig {
    fn default() -> Self {
        Self {
            node_id: "ha-node-01".to_owned(),
            lease_duration_ms: DEFAULT_LEASE_DURATION_MS,
            clock_skew_margin_ms: DEFAULT_CLOCK_SKEW_MARGIN_MS,
            min_plc_reachability_pct: DEFAULT_MIN_PLC_REACHABILITY_PCT,
            require_witness: true,
        }
    }
}

impl HaConfig {
    /// Validate HA configuration bounds for node identity, lease timing, and PLC reachability.
    pub fn validate(&self) -> CoreResult<()> {
        if self.node_id.trim().is_empty() {
            return Err(CoreError::InvalidHaConfig {
                reason: "node_id must not be empty".to_owned(),
            });
        }
        if self.lease_duration_ms <= 0 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "lease_duration_ms ({}) must be greater than zero",
                    self.lease_duration_ms
                ),
            });
        }
        if self.clock_skew_margin_ms < 0 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "clock_skew_margin_ms ({}) must be >= 0",
                    self.clock_skew_margin_ms
                ),
            });
        }
        if self.min_plc_reachability_pct == 0 || self.min_plc_reachability_pct > 100 {
            return Err(CoreError::InvalidHaConfig {
                reason: format!(
                    "min_plc_reachability_pct ({}) must be within 1..=100",
                    self.min_plc_reachability_pct
                ),
            });
        }
        Ok(())
    }
}
