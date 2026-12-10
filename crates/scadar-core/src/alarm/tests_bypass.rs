use super::*;
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::TagId;

fn manager(tags: &[u32]) -> CoreResult<AlarmManager> {
    let mut mgr = AlarmManager::new(AlarmPolicy::default())?;
    for t in tags {
        mgr.insert(AlarmMachine::new(TagId(*t)))?;
    }
    Ok(mgr)
}

#[test]
fn banner_lists_entries_and_next_expiry() -> CoreResult<()> {
    let mut mgr = manager(&[1, 2, 3, 4])?;
    mgr.shelve(TagId(1), 1_000, 50_000, "noisy", "op1")?;
    mgr.remove_from_service(
        TagId(2),
        1_000,
        RemoveFromServiceRequest::new(OosKind::Calibration, 20_000, "cal", "tech")
            .with_work_order("WO-9"),
    )?;
    mgr.remove_from_service(
        TagId(3),
        1_000,
        RemoveFromServiceRequest::new(OosKind::Maintenance, 90_000, "fix", "eng"),
    )?;
    let banner = mgr.banner();
    assert_eq!(banner.shelved, 1);
    assert_eq!(banner.calibration, 1);
    assert_eq!(banner.maintenance, 1);
    assert_eq!(banner.out_of_service, 0);
    assert_eq!(banner.entries.len(), 3);
    assert_eq!(banner.next_expiry_ms, Some(21_000));
    let entry = banner.entries.get(&TagId(2));
    assert_eq!(
        entry.map(|e| e.kind),
        Some(BypassCategory::Oos(OosKind::Calibration))
    );
    assert_eq!(entry.map(|e| e.by.as_str()), Some("tech"));

    mgr.return_to_service(TagId(2), 2_000)?;
    assert_eq!(mgr.banner().next_expiry_ms, Some(51_000));
    Ok(())
}

#[test]
fn empty_banner_has_no_expiry() -> CoreResult<()> {
    let mgr = manager(&[1])?;
    let banner = mgr.banner();
    assert!(banner.entries.is_empty());
    assert_eq!(banner.next_expiry_ms, None);
    Ok(())
}

#[test]
fn tick_expires_bypass_and_is_idempotent() -> CoreResult<()> {
    let mut mgr = manager(&[1, 2])?;
    mgr.evaluate(TagId(1), true, Quality::Good, 100)?;
    mgr.shelve(TagId(1), 200, 1_000, "r", "op")?;
    mgr.shelve(TagId(2), 200, 1_000, "r", "op")?;
    assert!(mgr.tick(1_199)?.is_empty());
    let out = mgr.tick(1_200)?;
    assert_eq!(out.len(), 2);
    assert!(matches!(
        out.first(),
        Some(AlarmOutcome::Transition(AlarmTransition {
            tag_id: TagId(1),
            to: AlarmState::UnackActive,
            event: AlarmEvent::ShelveExpired,
            ..
        }))
    ));
    assert!(matches!(
        out.get(1),
        Some(AlarmOutcome::Transition(AlarmTransition {
            tag_id: TagId(2),
            to: AlarmState::Normal,
            ..
        }))
    ));
    assert!(mgr.tick(1_200)?.is_empty());
    assert!(mgr.banner().entries.is_empty());
    Ok(())
}

#[test]
fn manager_rejects_time_regression_and_unknown_tag() -> CoreResult<()> {
    let mut mgr = manager(&[1])?;
    mgr.tick(5_000)?;
    assert!(matches!(
        mgr.tick(4_999),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    assert!(matches!(
        mgr.acknowledge(TagId(9), 6_000),
        Err(CoreError::AlarmTagNotFound { tag_id: 9 })
    ));
    assert!(matches!(
        mgr.insert(AlarmMachine::new(TagId(1))),
        Err(CoreError::DuplicateAlarmTag { tag_id: 1 })
    ));
    Ok(())
}

#[test]
fn policy_limits_apply_to_inserted_machines() -> CoreResult<()> {
    let policy = AlarmPolicy {
        bypass: BypassLimits {
            max_shelve_ms: 1_000,
            ..BypassLimits::DEFAULT
        },
        ..AlarmPolicy::default()
    };
    let mut mgr = AlarmManager::new(policy)?;
    mgr.insert(AlarmMachine::new(TagId(1)))?;
    assert!(matches!(
        mgr.shelve(TagId(1), 0, 1_001, "r", "op"),
        Err(CoreError::InvalidDuration { max_ms: 1_000, .. })
    ));
    Ok(())
}

#[test]
fn adopted_operator_state_keeps_the_measured_condition() -> CoreResult<()> {
    let mut mgr = manager(&[1])?;
    mgr.evaluate(TagId(1), true, Quality::Good, 1_000)?;
    let shelve = BypassEntry {
        tag_id: TagId(9),
        kind: BypassCategory::Shelved,
        expires_at_ms: 5_000,
        reason: "r".to_owned(),
        by: "eng".to_owned(),
        work_order: None,
    };
    assert!(mgr.adopt_operator_state(TagId(1), true, Some(shelve))?);
    let m = mgr
        .machine(TagId(1))
        .ok_or(CoreError::AlarmTagNotFound { tag_id: 1 })?;
    assert_eq!(m.state(), AlarmState::Shelved);
    assert_eq!(m.bypass_entry().map(|b| b.tag_id), Some(TagId(1)));
    assert!(m.is_condition_active());
    assert!(mgr.adopt_operator_state(TagId(1), true, None)?);
    assert_eq!(
        mgr.machine(TagId(1)).map(AlarmMachine::state),
        Some(AlarmState::AckActive)
    );
    assert!(!mgr.adopt_operator_state(TagId(1), true, None)?);
    mgr.evaluate(TagId(1), false, Quality::Good, 2_000)?;
    assert!(mgr.adopt_operator_state(TagId(1), false, None)?);
    assert_eq!(
        mgr.machine(TagId(1)).map(AlarmMachine::state),
        Some(AlarmState::UnackCleared)
    );
    assert!(matches!(
        mgr.adopt_operator_state(TagId(7), true, None),
        Err(CoreError::AlarmTagNotFound { tag_id: 7 })
    ));
    Ok(())
}
