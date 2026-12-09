use std::collections::BTreeSet;

use super::*;
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::TagId;

fn group_manager() -> CoreResult<AlarmManager> {
    let mut mgr = AlarmManager::new(AlarmPolicy::default())?;
    for t in 1..=3 {
        mgr.insert(AlarmMachine::new(TagId(t)))?;
    }
    mgr.add_group(SuppressionGroup {
        id: "pump-trip".to_owned(),
        trigger_tag: TagId(1),
        members: BTreeSet::from([TagId(2), TagId(3)]),
    })?;
    Ok(mgr)
}

#[test]
fn designed_group_suppresses_members_while_trigger_active() -> CoreResult<()> {
    let mut mgr = group_manager()?;
    mgr.evaluate(TagId(1), true, Quality::Good, 100)?;
    let out = mgr.evaluate(TagId(2), true, Quality::Good, 200)?;
    assert!(matches!(
        out.as_slice(),
        [AlarmOutcome::Suppressed {
            tag_id: TagId(2),
            reason: SuppressionReason::Group {
                trigger_tag: TagId(1),
                ..
            },
            timestamp_ms: 200,
        }]
    ));
    let machine = mgr.machine(TagId(2));
    assert_eq!(machine.map(AlarmMachine::state), Some(AlarmState::Normal));
    assert_eq!(machine.map(AlarmMachine::is_condition_active), Some(true));
    assert!(mgr.suppressed().contains_key(&TagId(2)));
    // Trigger itself is never suppressed.
    assert_eq!(
        mgr.machine(TagId(1)).map(AlarmMachine::state),
        Some(AlarmState::UnackActive)
    );
    Ok(())
}

#[test]
fn suppressed_alarm_annunciates_on_tick_after_trigger_clears() -> CoreResult<()> {
    let mut mgr = group_manager()?;
    mgr.evaluate(TagId(1), true, Quality::Good, 100)?;
    mgr.evaluate(TagId(2), true, Quality::Good, 200)?;
    assert!(mgr.tick(300)?.is_empty());
    mgr.evaluate(TagId(1), false, Quality::Good, 400)?;
    let out = mgr.tick(500)?;
    assert!(matches!(
        out.as_slice(),
        [
            AlarmOutcome::Unsuppressed {
                tag_id: TagId(2),
                ..
            },
            AlarmOutcome::Transition(AlarmTransition {
                tag_id: TagId(2),
                to: AlarmState::UnackActive,
                ..
            })
        ]
    ));
    assert!(mgr.suppressed().is_empty());
    assert!(mgr.tick(500)?.is_empty());
    assert_eq!(mgr.flood_report().count_in_window, 2);
    Ok(())
}

#[test]
fn suppressed_alarm_that_clears_is_released_without_annunciation() -> CoreResult<()> {
    let mut mgr = group_manager()?;
    mgr.evaluate(TagId(1), true, Quality::Good, 100)?;
    mgr.evaluate(TagId(3), true, Quality::Good, 200)?;
    let out = mgr.evaluate(TagId(3), false, Quality::Good, 300)?;
    assert!(matches!(
        out.as_slice(),
        [AlarmOutcome::Unsuppressed {
            tag_id: TagId(3),
            ..
        }]
    ));
    assert_eq!(
        mgr.machine(TagId(3)).map(AlarmMachine::is_condition_active),
        Some(false)
    );
    Ok(())
}

#[test]
fn group_validation_and_duplicates() -> CoreResult<()> {
    let mut mgr = group_manager()?;
    let dup = SuppressionGroup {
        id: "pump-trip".to_owned(),
        trigger_tag: TagId(2),
        members: BTreeSet::from([TagId(3)]),
    };
    assert!(matches!(
        mgr.add_group(dup),
        Err(CoreError::DuplicateSuppressionGroup { .. })
    ));
    let self_member = SuppressionGroup {
        id: "g2".to_owned(),
        trigger_tag: TagId(1),
        members: BTreeSet::from([TagId(1)]),
    };
    assert!(matches!(
        mgr.add_group(self_member),
        Err(CoreError::InvalidAlarmConfig { .. })
    ));
    Ok(())
}

#[test]
fn flood_suppression_above_medium_is_rejected() {
    let policy = AlarmPolicy {
        flood_suppression: FloodSuppression {
            enabled: true,
            below: AlarmPriority::High,
        },
        ..AlarmPolicy::default()
    };
    assert!(matches!(
        AlarmManager::new(policy),
        Err(CoreError::InvalidAlarmConfig { .. })
    ));
    assert!(!FloodSuppression::default().enabled);
}

fn flood_policy() -> AlarmPolicy {
    AlarmPolicy {
        flood: FloodConfig {
            window_ms: 600_000,
            enter_threshold: 2,
            exit_threshold: 1,
        },
        flood_suppression: FloodSuppression {
            enabled: true,
            below: AlarmPriority::Medium,
        },
        ..AlarmPolicy::default()
    }
}

#[test]
fn flood_suppression_never_touches_medium_high_or_critical() -> CoreResult<()> {
    let mut mgr = AlarmManager::new(flood_policy())?;
    let prios = [
        (1, AlarmPriority::Medium),
        (2, AlarmPriority::Medium),
        (3, AlarmPriority::Medium),
        (4, AlarmPriority::Advisory),
        (5, AlarmPriority::Low),
        (6, AlarmPriority::High),
        (7, AlarmPriority::Critical),
        (8, AlarmPriority::Medium),
    ];
    for (t, p) in prios {
        mgr.insert(AlarmMachine::new(TagId(t)).with_priority(p))?;
    }
    for t in 1..=3 {
        mgr.evaluate(TagId(t), true, Quality::Good, i64::from(t))?;
    }
    assert!(mgr.flood_report().in_flood);
    mgr.evaluate(TagId(4), true, Quality::Good, 10)?;
    mgr.evaluate(TagId(5), true, Quality::Good, 11)?;
    mgr.evaluate(TagId(6), true, Quality::Good, 12)?;
    mgr.evaluate(TagId(7), true, Quality::Good, 13)?;
    mgr.evaluate(TagId(8), true, Quality::Good, 14)?;
    let suppressed = mgr.suppressed();
    assert_eq!(
        suppressed.keys().copied().collect::<Vec<_>>(),
        vec![TagId(4), TagId(5)]
    );
    for t in [6, 7, 8] {
        assert_eq!(
            mgr.machine(TagId(t)).map(AlarmMachine::state),
            Some(AlarmState::UnackActive)
        );
    }
    Ok(())
}

#[test]
fn flood_suppression_releases_after_flood_ends() -> CoreResult<()> {
    let mut mgr = AlarmManager::new(flood_policy())?;
    for t in 1..=4 {
        let p = if t == 4 {
            AlarmPriority::Low
        } else {
            AlarmPriority::High
        };
        mgr.insert(AlarmMachine::new(TagId(t)).with_priority(p))?;
    }
    for t in 1..=3 {
        mgr.evaluate(TagId(t), true, Quality::Good, i64::from(t))?;
    }
    mgr.evaluate(TagId(4), true, Quality::Good, 10)?;
    assert!(mgr.suppressed().contains_key(&TagId(4)));
    let out = mgr.tick(700_000)?;
    assert!(matches!(
        out.as_slice(),
        [
            AlarmOutcome::FloodExited { .. },
            AlarmOutcome::Unsuppressed {
                tag_id: TagId(4),
                ..
            },
            AlarmOutcome::Transition(AlarmTransition {
                tag_id: TagId(4),
                to: AlarmState::UnackActive,
                ..
            }),
        ]
    ));
    Ok(())
}
