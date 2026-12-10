//! Operator view of the alarms that need attention, for the alarm list screen.

use scadar_core::{AlarmPriority, AlarmState, BypassCategory, TagId};
use serde::{Serialize, Serializer};

use super::state::{AlarmBinding, Engine};

/// One alarm that is not in its normal state, or has a quality alarm.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AlarmView {
    /// Alarm tag name.
    pub tag: String,
    /// Configured priority.
    pub priority: AlarmPriority,
    /// ISA-18.2 state: `unack_active`, `ack_active`, `unack_cleared`, `shelved`,
    /// `out_of_service`, or `normal` (quality alarm only).
    #[serde(serialize_with = "state_label")]
    pub state: AlarmState,
    /// Time the alarm entered this state, Unix milliseconds; `None` until the host
    /// stamps it.
    pub since_ms: Option<i64>,
    /// Short operator message derived from the limit or quality condition.
    pub message: String,
    /// End of the shelve or out-of-service window, Unix milliseconds.
    pub bypass_until_ms: Option<i64>,
    /// Who shelved the alarm or took it out of service.
    pub bypass_by: Option<String>,
    /// Reason given for the shelve or out-of-service window.
    pub bypass_reason: Option<String>,
}

/// Wire label of an alarm state.
const fn alarm_state_label(state: AlarmState) -> &'static str {
    match state {
        AlarmState::Normal => "normal",
        AlarmState::UnackActive => "unack_active",
        AlarmState::AckActive => "ack_active",
        AlarmState::UnackCleared => "unack_cleared",
        AlarmState::Shelved => "shelved",
        AlarmState::OutOfService => "out_of_service",
    }
}

fn state_label<S: Serializer>(state: &AlarmState, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(alarm_state_label(*state))
}

/// Message for an alarm in `state` with the tag's current `value`.
fn message(binding: &AlarmBinding, state: AlarmState, value: Option<f64>) -> String {
    let limits = &binding.limits;
    let high = limits.hi.filter(|hi| value.is_some_and(|v| v > *hi));
    let low = limits.lo.filter(|lo| value.is_some_and(|v| v < *lo));
    match (state, high, low) {
        (AlarmState::OutOfService, _, _) => "Out of service".to_owned(),
        (_, Some(hi), _) => format!("Above high limit {hi}"),
        (_, _, Some(lo)) => format!("Below low limit {lo}"),
        (AlarmState::UnackCleared | AlarmState::Normal, _, _) => "Returned to normal".to_owned(),
        _ => "Alarm limit reached".to_owned(),
    }
}

impl Engine {
    /// Alarms needing an operator's attention, in tag order.
    #[must_use]
    pub fn alarm_views(&self) -> Vec<AlarmView> {
        self.bindings
            .iter()
            .filter_map(|(tag, binding)| self.alarm_view(*tag, binding))
            .collect()
    }

    fn alarm_view(&self, tag: TagId, binding: &AlarmBinding) -> Option<AlarmView> {
        let machine = self.alarms.machine(tag)?;
        let state = machine.state();
        let quality = machine.quality_alarm();
        if state == AlarmState::Normal && quality.is_none() {
            return None;
        }
        let sample = self.cvt.get(tag);
        let text = match quality {
            Some(kind) => format!("Bad quality: {}", quality_label(kind)),
            None => message(binding, state, sample.map(|s| s.value.as_f64())),
        };
        let bypass = machine.bypass_entry();
        let kind = bypass.map(|b| b.kind);
        let text = match kind {
            Some(BypassCategory::Oos(_)) => "Out of service".to_owned(),
            _ => text,
        };
        Some(AlarmView {
            tag: self.tag_name(tag),
            priority: binding.priority,
            state,
            since_ms: None,
            message: text,
            bypass_until_ms: bypass.map(|b| b.expires_at_ms),
            bypass_by: bypass.map(|b| b.by.clone()),
            bypass_reason: bypass.map(|b| b.reason.clone()),
        })
    }
}

const fn quality_label(kind: scadar_core::QualityAlarmKind) -> &'static str {
    use scadar_core::QualityAlarmKind as K;
    match kind {
        K::CommFailure => "communications failure",
        K::SensorFailure => "sensor failure",
        K::Stale => "stale value",
        K::Config => "configuration error",
    }
}
