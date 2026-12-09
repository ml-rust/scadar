use super::*;
use crate::error::CoreResult;
use crate::quality::Quality;
use crate::vtq::TagId;

fn manager() -> CoreResult<AlarmManager> {
    let mut mgr = AlarmManager::new(AlarmPolicy::default())?;
    mgr.insert(AlarmMachine::new(TagId(1)))?;
    Ok(mgr)
}

fn state(mgr: &AlarmManager) -> Option<AlarmState> {
    mgr.machine(TagId(1)).map(AlarmMachine::state)
}

#[test]
fn bad_quality_never_raises_process_alarm() -> CoreResult<()> {
    for (q, kind) in [
        (Quality::BadCommFailure, QualityAlarmKind::CommFailure),
        (Quality::BadSensorFailure, QualityAlarmKind::SensorFailure),
        (Quality::Stale, QualityAlarmKind::Stale),
        (Quality::ConfigError, QualityAlarmKind::Config),
    ] {
        let mut mgr = manager()?;
        let out = mgr.evaluate(TagId(1), true, q, 100)?;
        assert_eq!(
            out,
            vec![AlarmOutcome::QualityAlarm {
                tag_id: TagId(1),
                kind,
                timestamp_ms: 100
            }]
        );
        assert_eq!(state(&mgr), Some(AlarmState::Normal));
        assert_eq!(
            mgr.machine(TagId(1)).and_then(AlarmMachine::quality_alarm),
            Some(kind)
        );
        // Repeat sample does not raise again.
        assert!(mgr.evaluate(TagId(1), true, q, 200)?.is_empty());
    }
    Ok(())
}

#[test]
fn bad_quality_never_clears_active_alarm_and_good_sample_reevaluates() -> CoreResult<()> {
    let mut mgr = manager()?;
    mgr.evaluate(TagId(1), true, Quality::Good, 100)?;
    mgr.acknowledge(TagId(1), 150)?;
    assert_eq!(state(&mgr), Some(AlarmState::AckActive));

    mgr.evaluate(TagId(1), false, Quality::BadCommFailure, 200)?;
    assert_eq!(state(&mgr), Some(AlarmState::AckActive));
    assert_eq!(
        mgr.machine(TagId(1)).map(AlarmMachine::is_condition_active),
        Some(true)
    );

    let out = mgr.evaluate(TagId(1), false, Quality::Good, 300)?;
    assert!(matches!(
        out.as_slice(),
        [
            AlarmOutcome::QualityRestored {
                kind: QualityAlarmKind::CommFailure,
                ..
            },
            AlarmOutcome::Transition(AlarmTransition {
                to: AlarmState::Normal,
                event: AlarmEvent::Clear,
                ..
            })
        ]
    ));
    Ok(())
}

#[test]
fn quality_kind_switch_restores_old_and_raises_new() -> CoreResult<()> {
    let mut mgr = manager()?;
    mgr.evaluate(TagId(1), false, Quality::Stale, 100)?;
    let out = mgr.evaluate(TagId(1), false, Quality::BadSensorFailure, 200)?;
    assert!(matches!(
        out.as_slice(),
        [
            AlarmOutcome::QualityRestored {
                kind: QualityAlarmKind::Stale,
                ..
            },
            AlarmOutcome::QualityAlarm {
                kind: QualityAlarmKind::SensorFailure,
                ..
            }
        ]
    ));
    Ok(())
}

#[test]
fn quality_alarms_count_toward_flood() -> CoreResult<()> {
    let mut mgr = AlarmManager::new(AlarmPolicy::default())?;
    for t in 0..11 {
        mgr.insert(AlarmMachine::new(TagId(t)))?;
    }
    for t in 0..11u32 {
        mgr.evaluate(TagId(t), false, Quality::Stale, i64::from(t))?;
    }
    assert!(mgr.flood_report().in_flood);
    Ok(())
}

#[test]
fn uncertain_and_substituted_allow_process_evaluation() -> CoreResult<()> {
    let mut mgr = manager()?;
    mgr.evaluate(TagId(1), true, Quality::Uncertain, 100)?;
    assert_eq!(state(&mgr), Some(AlarmState::UnackActive));
    Ok(())
}
