use super::*;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

#[test]
fn isa_18_2_standard_ack_and_return_to_normal_cycles() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(10));
    assert_eq!(m.state(), AlarmState::Normal);
    assert_eq!(m.priority(), AlarmPriority::Medium);

    m.apply(AlarmEvent::Activate, 1_000)?;
    assert_eq!(m.state(), AlarmState::UnackActive);
    m.apply(AlarmEvent::Acknowledge, 2_000)?;
    assert_eq!(m.state(), AlarmState::AckActive);
    m.apply(AlarmEvent::Clear, 3_000)?;
    assert_eq!(m.state(), AlarmState::Normal);

    m.apply(AlarmEvent::Activate, 4_000)?;
    m.apply(AlarmEvent::Clear, 5_000)?;
    assert_eq!(m.state(), AlarmState::UnackCleared);
    m.apply(AlarmEvent::Acknowledge, 6_000)?;
    assert_eq!(m.state(), AlarmState::Normal);

    let err = m.apply(AlarmEvent::Acknowledge, 7_000);
    assert!(matches!(err, Err(CoreError::InvalidAlarmTransition { .. })));
    Ok(())
}

#[test]
fn shelved_and_out_of_service_restore_active_condition() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(11));
    m.shelve(1_000, 60_000, "nuisance", "op1")?;
    assert_eq!(m.state(), AlarmState::Shelved);
    m.apply(AlarmEvent::Activate, 2_000)?;
    assert_eq!(m.state(), AlarmState::Shelved);
    m.unshelve(3_000)?;
    assert_eq!(m.state(), AlarmState::UnackActive);
    assert!(m.bypass_entry().is_none());

    m.remove_from_service(
        4_000,
        RemoveFromServiceRequest::new(OosKind::Maintenance, 60_000, "repair", "eng1"),
    )?;
    assert_eq!(m.state(), AlarmState::OutOfService);
    m.apply(AlarmEvent::Clear, 5_000)?;
    assert_eq!(m.state(), AlarmState::OutOfService);
    m.return_to_service(6_000)?;
    assert_eq!(m.state(), AlarmState::Normal);
    Ok(())
}

#[test]
fn apply_rejects_shelve_and_oos_without_duration() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(1));
    assert!(matches!(
        m.apply(AlarmEvent::Shelve, 1),
        Err(CoreError::DurationRequired { event: "Shelve" })
    ));
    assert!(matches!(
        m.apply(AlarmEvent::RemoveFromService, 1),
        Err(CoreError::DurationRequired {
            event: "RemoveFromService"
        })
    ));
    assert_eq!(m.state(), AlarmState::Normal);
    Ok(())
}

#[test]
fn shelve_duration_is_validated() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(2));
    assert!(matches!(
        m.shelve(1_000, 0, "r", "op"),
        Err(CoreError::InvalidDuration { .. })
    ));
    assert!(matches!(
        m.shelve(1_000, -5, "r", "op"),
        Err(CoreError::InvalidDuration { .. })
    ));
    assert!(matches!(
        m.shelve(1_000, MAX_SHELVE_MS + 1, "r", "op"),
        Err(CoreError::InvalidDuration { .. })
    ));
    m.shelve(1_000, MAX_SHELVE_MS, "r", "op")?;
    assert_eq!(m.state(), AlarmState::Shelved);
    Ok(())
}

#[test]
fn bypass_requires_reason_and_actor() {
    let mut m = AlarmMachine::new(TagId(3));
    assert!(matches!(
        m.shelve(1, 10, " ", "op"),
        Err(CoreError::EmptyField { field: "reason" })
    ));
    assert!(matches!(
        m.shelve(1, 10, "r", ""),
        Err(CoreError::EmptyField { field: "by" })
    ));
    assert!(matches!(
        m.remove_from_service(
            1,
            RemoveFromServiceRequest::new(OosKind::Calibration, 10, "r", "")
        ),
        Err(CoreError::EmptyField {
            field: "authorized_by"
        })
    ));
    assert!(matches!(
        m.remove_from_service(
            1,
            RemoveFromServiceRequest::new(OosKind::Calibration, 10, "r", "a").with_work_order("")
        ),
        Err(CoreError::EmptyField {
            field: "work_order"
        })
    ));
}

#[test]
fn oos_kinds_have_their_own_limits() -> CoreResult<()> {
    let limits = BypassLimits {
        max_calibration_ms: 1_000,
        max_maintenance_ms: 2_000,
        max_out_of_service_ms: 3_000,
        ..BypassLimits::DEFAULT
    };
    let mk = |n| AlarmMachine::new(TagId(n)).with_limits(limits);
    let mut cal = mk(1);
    assert!(matches!(
        cal.remove_from_service(
            0,
            RemoveFromServiceRequest::new(OosKind::Calibration, 1_001, "r", "a")
        ),
        Err(CoreError::InvalidDuration { max_ms: 1_000, .. })
    ));
    cal.remove_from_service(
        0,
        RemoveFromServiceRequest::new(OosKind::Calibration, 1_000, "r", "a"),
    )?;
    let mut mnt = mk(2);
    mnt.remove_from_service(
        0,
        RemoveFromServiceRequest::new(OosKind::Maintenance, 2_000, "r", "a")
            .with_work_order("WO-1"),
    )?;
    assert_eq!(
        mnt.bypass_entry().and_then(|e| e.work_order.as_deref()),
        Some("WO-1")
    );
    let mut oos = mk(3);
    assert!(matches!(
        oos.remove_from_service(
            0,
            RemoveFromServiceRequest::new(OosKind::OutOfService, 3_001, "r", "a")
        ),
        Err(CoreError::InvalidDuration { max_ms: 3_000, .. })
    ));
    Ok(())
}

#[test]
fn expiry_fires_at_exact_deadline_and_restores_state() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(4));
    m.shelve(1_000, 5_000, "r", "op")?;
    m.apply(AlarmEvent::Activate, 2_000)?;
    assert_eq!(m.expire(5_999)?, None);
    assert_eq!(m.state(), AlarmState::Shelved);
    let t = m.expire(6_000)?;
    assert!(matches!(
        t,
        Some(AlarmTransition {
            event: AlarmEvent::ShelveExpired,
            to: AlarmState::UnackActive,
            ..
        })
    ));
    assert_eq!(m.expire(6_000)?, None);

    let mut q = AlarmMachine::new(TagId(5));
    q.remove_from_service(
        0,
        RemoveFromServiceRequest::new(OosKind::Calibration, 100, "r", "a"),
    )?;
    let t = q.expire(100)?;
    assert!(matches!(
        t,
        Some(AlarmTransition {
            event: AlarmEvent::BypassExpired,
            to: AlarmState::Normal,
            ..
        })
    ));
    Ok(())
}

#[test]
fn time_regression_is_rejected() -> CoreResult<()> {
    let mut m = AlarmMachine::new(TagId(6));
    m.apply(AlarmEvent::Activate, 2_000)?;
    assert!(matches!(
        m.apply(AlarmEvent::Acknowledge, 1_999),
        Err(CoreError::NonMonotonicTimestamp {
            previous_ms: 2_000,
            found_ms: 1_999
        })
    ));
    assert!(matches!(
        m.shelve(1_000, 10, "r", "op"),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    Ok(())
}

#[test]
fn machine_serde_defaults_for_new_fields() -> CoreResult<()> {
    let json = r#"{"tag_id":7,"state":"Normal","condition_active":false,"last_transition_ms":0}"#;
    let m: AlarmMachine =
        serde_json::from_str(json).map_err(|e| CoreError::ConfigParse(e.to_string()))?;
    assert_eq!(m.priority(), AlarmPriority::Medium);
    assert!(m.quality_alarm().is_none());
    Ok(())
}
