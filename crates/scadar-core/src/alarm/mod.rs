mod bypass;
mod flood;
mod limits;
mod machine;
mod manager;
mod outcome;
mod quality_eval;
mod state;
mod suppression;

#[cfg(test)]
mod tests_bypass;
#[cfg(test)]
mod tests_flood;
#[cfg(test)]
mod tests_limits;
#[cfg(test)]
mod tests_machine;
#[cfg(test)]
mod tests_quality;
#[cfg(test)]
mod tests_suppression;

pub use bypass::{
    BypassBanner, BypassCategory, BypassEntry, BypassLimits, MAX_CALIBRATION_MS,
    MAX_MAINTENANCE_MS, MAX_OUT_OF_SERVICE_MS, MAX_SHELVE_MS, OosKind, RemoveFromServiceRequest,
};
pub use flood::{FloodChange, FloodConfig, FloodDetector, FloodReport};
pub use limits::AlarmLimits;
pub use machine::AlarmMachine;
pub use manager::{AlarmManager, AlarmPolicy};
pub use outcome::AlarmOutcome;
pub use quality_eval::QualityAlarmKind;
pub use state::{AlarmEvent, AlarmPriority, AlarmState, AlarmTransition};
pub use suppression::{FloodSuppression, SuppressionGroup, SuppressionReason};
