//! ISA-18.2 alarm lifecycle check (`FAT-02`).

use scadar_core::{AlarmEvent, AlarmMachine, AlarmState, CoreError, TagId};

/// Drive the alarm state machine through its lifecycle and invalid-transition guard.
pub(super) fn run_fat_02_isa18_alarm_cycle() -> Result<String, String> {
    let mut alarm = AlarmMachine::new(TagId(101));
    if alarm.state() != AlarmState::Normal {
        return Err(format!(
            "expected initial state Normal, got {:?}",
            alarm.state()
        ));
    }

    // Standard active -> ack -> clear -> normal cycle.
    alarm
        .apply(AlarmEvent::Activate, 1_000)
        .map_err(|e| format!("Activate from Normal failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackActive)?;
    alarm
        .apply(AlarmEvent::Acknowledge, 2_000)
        .map_err(|e| format!("Acknowledge from UnackActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::AckActive)?;
    alarm
        .apply(AlarmEvent::Clear, 3_000)
        .map_err(|e| format!("Clear from AckActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Clear-before-ack -> UnackCleared -> Ack -> Normal cycle.
    alarm
        .apply(AlarmEvent::Activate, 4_000)
        .map_err(|e| format!("second Activate failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Clear, 5_000)
        .map_err(|e| format!("Clear from UnackActive failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackCleared)?;
    alarm
        .apply(AlarmEvent::Acknowledge, 6_000)
        .map_err(|e| format!("Acknowledge from UnackCleared failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Shelving retains physical condition across Unshelve.
    alarm
        .shelve(7_000, 60_000, "FAT shelve", "fat-runner")
        .map_err(|e| format!("Shelve failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Activate, 8_000)
        .map_err(|e| format!("Activate while Shelved failed: {e}"))?;
    alarm
        .unshelve(9_000)
        .map_err(|e| format!("Unshelve failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::UnackActive)?;
    alarm
        .apply(AlarmEvent::Clear, 10_000)
        .map_err(|e| format!("Clear after Unshelve failed: {e}"))?;
    alarm
        .apply(AlarmEvent::Acknowledge, 11_000)
        .map_err(|e| format!("Acknowledge after Unshelve clear failed: {e}"))?;
    expect_alarm_state(&alarm, AlarmState::Normal)?;

    // Invalid transition rejection check.
    let invalid = alarm.apply(AlarmEvent::Acknowledge, 12_000);
    if !matches!(invalid, Err(CoreError::InvalidAlarmTransition { .. })) {
        return Err(format!(
            "expected InvalidAlarmTransition when acknowledging Normal alarm, got {invalid:?}"
        ));
    }

    Ok("verified ISA-18.2 Normal/UnackActive/AckActive/UnackCleared/Shelved transitions and invalid-transition guard".to_owned())
}

fn expect_alarm_state(machine: &AlarmMachine, expected: AlarmState) -> Result<(), String> {
    if machine.state() != expected {
        return Err(format!(
            "alarm state mismatch: expected {expected:?}, got {:?}",
            machine.state()
        ));
    }
    Ok(())
}
