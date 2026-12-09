use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::machine::AlarmMachine;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

/// Default maximum shelve duration: 8 hours.
pub const MAX_SHELVE_MS: i64 = 8 * 60 * 60 * 1000;
/// Default maximum calibration out-of-service duration: 8 hours.
pub const MAX_CALIBRATION_MS: i64 = 8 * 60 * 60 * 1000;
/// Default maximum maintenance out-of-service duration: 72 hours.
pub const MAX_MAINTENANCE_MS: i64 = 72 * 60 * 60 * 1000;
/// Default maximum general out-of-service duration: 30 days.
pub const MAX_OUT_OF_SERVICE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Reason an alarm is removed from service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OosKind {
    /// Instrument under calibration.
    Calibration,
    /// Equipment under maintenance.
    Maintenance,
    /// General out-of-service authorization.
    OutOfService,
}

/// Category of an active alarm bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassCategory {
    /// Operator shelve.
    Shelved,
    /// Maintenance removal from service.
    Oos(OosKind),
}

/// One active shelve or out-of-service record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassEntry {
    /// Bypassed tag.
    pub tag_id: TagId,
    /// Bypass category.
    pub kind: BypassCategory,
    /// Deadline in Unix milliseconds; the bypass ends at this instant.
    pub expires_at_ms: i64,
    /// Operator-supplied justification.
    pub reason: String,
    /// Operator or authorizing actor.
    pub by: String,
    /// Optional maintenance work order reference.
    #[serde(default)]
    pub work_order: Option<String>,
}

/// Parameters for removing an alarm from service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoveFromServiceRequest<'a> {
    /// Out-of-service category; selects the duration limit.
    pub kind: OosKind,
    /// Requested duration in milliseconds; must be in `1..=max` for `kind`.
    pub duration_ms: i64,
    /// Non-blank justification.
    pub reason: &'a str,
    /// Non-blank authorizing actor.
    pub authorized_by: &'a str,
    /// Optional work order reference; must be non-blank when set.
    pub work_order: Option<&'a str>,
}

impl<'a> RemoveFromServiceRequest<'a> {
    /// Build a request without a work order.
    #[must_use]
    pub const fn new(
        kind: OosKind,
        duration_ms: i64,
        reason: &'a str,
        authorized_by: &'a str,
    ) -> Self {
        Self {
            kind,
            duration_ms,
            reason,
            authorized_by,
            work_order: None,
        }
    }

    /// Return the request with `work_order` set.
    #[must_use]
    pub const fn with_work_order(mut self, work_order: &'a str) -> Self {
        self.work_order = Some(work_order);
        self
    }
}

/// Maximum bypass durations per category in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassLimits {
    /// Maximum shelve duration.
    pub max_shelve_ms: i64,
    /// Maximum calibration duration.
    pub max_calibration_ms: i64,
    /// Maximum maintenance duration.
    pub max_maintenance_ms: i64,
    /// Maximum general out-of-service duration.
    pub max_out_of_service_ms: i64,
}

impl BypassLimits {
    /// Default limits.
    pub const DEFAULT: Self = Self {
        max_shelve_ms: MAX_SHELVE_MS,
        max_calibration_ms: MAX_CALIBRATION_MS,
        max_maintenance_ms: MAX_MAINTENANCE_MS,
        max_out_of_service_ms: MAX_OUT_OF_SERVICE_MS,
    };

    /// Return the maximum duration for `category`.
    #[must_use]
    pub const fn max_for(&self, category: BypassCategory) -> i64 {
        match category {
            BypassCategory::Shelved => self.max_shelve_ms,
            BypassCategory::Oos(OosKind::Calibration) => self.max_calibration_ms,
            BypassCategory::Oos(OosKind::Maintenance) => self.max_maintenance_ms,
            BypassCategory::Oos(OosKind::OutOfService) => self.max_out_of_service_ms,
        }
    }

    /// Require every limit to be positive.
    pub fn validate(&self) -> CoreResult<()> {
        if self.max_shelve_ms <= 0
            || self.max_calibration_ms <= 0
            || self.max_maintenance_ms <= 0
            || self.max_out_of_service_ms <= 0
        {
            return Err(CoreError::InvalidAlarmConfig {
                reason: "bypass limits must be positive",
            });
        }
        Ok(())
    }

    /// Return the absolute deadline for a bypass starting at `now_ms`, or an error when
    /// `duration_ms` is not in `1..=max` for `category`.
    pub fn deadline(
        &self,
        category: BypassCategory,
        now_ms: i64,
        duration_ms: i64,
    ) -> CoreResult<i64> {
        let max_ms = self.max_for(category);
        if duration_ms <= 0 || duration_ms > max_ms {
            return Err(CoreError::InvalidDuration {
                duration_ms,
                max_ms,
            });
        }
        now_ms
            .checked_add(duration_ms)
            .ok_or(CoreError::InvalidDuration {
                duration_ms,
                max_ms,
            })
    }
}

impl Default for BypassLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Operator-facing summary of every active bypass, derived from machine state on demand.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassBanner {
    /// Number of shelved alarms.
    pub shelved: usize,
    /// Number of alarms out of service for calibration.
    pub calibration: usize,
    /// Number of alarms out of service for maintenance.
    pub maintenance: usize,
    /// Number of alarms in general out-of-service.
    pub out_of_service: usize,
    /// Active bypasses by tag.
    pub entries: BTreeMap<TagId, BypassEntry>,
    /// Earliest deadline among active bypasses.
    pub next_expiry_ms: Option<i64>,
}

impl BypassBanner {
    /// Build a banner from alarm machines.
    pub fn from_machines<'a>(machines: impl IntoIterator<Item = &'a AlarmMachine>) -> Self {
        let mut banner = Self::default();
        for machine in machines {
            let Some(entry) = machine.bypass_entry() else {
                continue;
            };
            let slot = match entry.kind {
                BypassCategory::Shelved => &mut banner.shelved,
                BypassCategory::Oos(OosKind::Calibration) => &mut banner.calibration,
                BypassCategory::Oos(OosKind::Maintenance) => &mut banner.maintenance,
                BypassCategory::Oos(OosKind::OutOfService) => &mut banner.out_of_service,
            };
            *slot = slot.saturating_add(1);
            banner.next_expiry_ms = Some(
                banner
                    .next_expiry_ms
                    .map_or(entry.expires_at_ms, |m| m.min(entry.expires_at_ms)),
            );
            banner.entries.insert(entry.tag_id, entry.clone());
        }
        banner
    }
}
