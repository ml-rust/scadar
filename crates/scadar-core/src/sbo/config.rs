use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Default Select-Before-Operate reservation time-to-live in milliseconds (`5_000` ms).
pub const DEFAULT_SBO_TTL_MS: i64 = 5_000;

/// Hard cap on the SBO reservation time-to-live in milliseconds (`5_000` ms).
pub const MAX_SBO_TTL_MS: i64 = 5_000;

/// Configuration governing [`SboGate`](crate::SboGate) reservation lifetimes and two-person approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SboConfig {
    /// Reservation lifetime in milliseconds; must be in `1..=MAX_SBO_TTL_MS`.
    pub ttl_ms: i64,
    /// When `true`, every `operate` requires approval from a second distinct operator.
    pub require_second_approver: bool,
}

impl Default for SboConfig {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_SBO_TTL_MS,
            require_second_approver: false,
        }
    }
}

impl SboConfig {
    /// Validate SBO configuration bounds.
    pub fn validate(&self) -> CoreResult<()> {
        if self.ttl_ms <= 0 || self.ttl_ms > MAX_SBO_TTL_MS {
            return Err(CoreError::InvalidSboTtl {
                ttl_ms: self.ttl_ms,
                max_ms: MAX_SBO_TTL_MS,
            });
        }
        Ok(())
    }
}

/// Lifecycle action recorded for a control transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SboAction {
    /// Operator reserved a target tag for a specific command.
    Select,
    /// Second operator approved a reserved command under four-eyes control.
    Approve,
    /// Requester executed the reserved command within the active TTL window.
    Operate,
    /// Operator cancelled an active reservation prior to execution.
    Cancel,
    /// Reservation expired after exceeding its configured TTL.
    Expire,
    /// Operator wrote a `Single`-policy tag without a reservation.
    DirectWrite,
}

impl SboAction {
    /// Return the canonical action label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Approve => "approve",
            Self::Operate => "operate",
            Self::Cancel => "cancel",
            Self::Expire => "expire",
            Self::DirectWrite => "direct_write",
        }
    }

    /// Return the canonical audit event type string for this action.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Select => "sbo.select",
            Self::Approve => "sbo.approve",
            Self::Operate => "sbo.operate",
            Self::Cancel => "sbo.cancel",
            Self::Expire => "sbo.expire",
            Self::DirectWrite => "sbo.direct_write",
        }
    }
}
