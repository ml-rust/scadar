use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Analog high/low alarm limits with a clearing deadband.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AlarmLimits {
    /// Alarm when the value rises above this limit.
    pub hi: Option<f64>,
    /// Alarm when the value falls below this limit.
    pub lo: Option<f64>,
    /// Distance back inside a limit needed to clear an active alarm; at least zero.
    pub deadband: f64,
}

impl AlarmLimits {
    /// Require at least one finite limit, `lo < hi`, and a finite non-negative deadband.
    pub fn validate(&self) -> CoreResult<()> {
        let bad = |reason| Err(CoreError::InvalidAlarmConfig { reason });
        if self.hi.is_none() && self.lo.is_none() {
            return bad("alarm limits need at least one of hi or lo");
        }
        if self.hi.is_some_and(|v| !v.is_finite()) || self.lo.is_some_and(|v| !v.is_finite()) {
            return bad("alarm limits must be finite");
        }
        if let (Some(hi), Some(lo)) = (self.hi, self.lo)
            && lo >= hi
        {
            return bad("alarm lo limit must be less than hi");
        }
        if !self.deadband.is_finite() || self.deadband < 0.0 {
            return bad("alarm deadband must be finite and at least zero");
        }
        Ok(())
    }

    /// Whether `value` is in the alarm region given the current condition `active`.
    ///
    /// Inactive: above `hi` or below `lo`. Active: stays active until the value is inside
    /// both limits by at least `deadband`. A non-finite value keeps `active`.
    #[must_use]
    pub fn in_alarm_region(&self, value: f64, active: bool) -> bool {
        if !value.is_finite() {
            return active;
        }
        let band = if active { self.deadband } else { 0.0 };
        self.hi.is_some_and(|hi| value > hi - band) || self.lo.is_some_and(|lo| value < lo + band)
    }
}
