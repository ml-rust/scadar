use serde::{Deserialize, Serialize};

use crate::quality::Quality;

/// Separate alarm raised when sample quality prevents process alarm evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityAlarmKind {
    /// Communications failure.
    CommFailure,
    /// Sensor or device failure.
    SensorFailure,
    /// Sample older than its maximum age.
    Stale,
    /// Tag configuration error.
    Config,
}

impl QualityAlarmKind {
    /// Map a sample quality to its quality alarm, or `None` when the sample is evaluable.
    #[must_use]
    pub const fn from_quality(quality: Quality) -> Option<Self> {
        match quality {
            Quality::BadCommFailure => Some(Self::CommFailure),
            Quality::BadSensorFailure => Some(Self::SensorFailure),
            Quality::Stale => Some(Self::Stale),
            Quality::ConfigError => Some(Self::Config),
            Quality::Good | Quality::Uncertain | Quality::Substituted => None,
        }
    }
}

/// Change in quality alarm state caused by one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QualityDelta {
    /// Quality alarm after this sample.
    pub next: Option<QualityAlarmKind>,
    /// Newly raised quality alarm.
    pub raised: Option<QualityAlarmKind>,
    /// Quality alarm that ended.
    pub restored: Option<QualityAlarmKind>,
    /// Whether the process condition may be evaluated from this sample.
    pub evaluate_process: bool,
}

/// Compute the quality alarm change for `quality` given the `current` quality alarm.
pub(crate) fn quality_delta(current: Option<QualityAlarmKind>, quality: Quality) -> QualityDelta {
    let next = QualityAlarmKind::from_quality(quality);
    let raised = next.filter(|k| current != Some(*k));
    let restored = current.filter(|c| next != Some(*c));
    QualityDelta {
        next,
        raised,
        restored,
        evaluate_process: quality.allows_process_evaluation(),
    }
}
