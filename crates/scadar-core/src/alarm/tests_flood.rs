use super::*;
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::TagId;

fn manager(count: u32) -> CoreResult<AlarmManager> {
    let mut mgr = AlarmManager::new(AlarmPolicy::default())?;
    for t in 0..count {
        mgr.insert(AlarmMachine::new(TagId(t)))?;
    }
    Ok(mgr)
}

#[test]
fn flood_enters_on_eleventh_annunciation() -> CoreResult<()> {
    let mut mgr = manager(12)?;
    for t in 0..10u32 {
        let out = mgr.evaluate(TagId(t), true, Quality::Good, i64::from(t) * 1_000)?;
        assert!(
            !out.iter()
                .any(|o| matches!(o, AlarmOutcome::FloodEntered { .. }))
        );
    }
    assert!(!mgr.flood_report().in_flood);
    let out = mgr.evaluate(TagId(10), true, Quality::Good, 10_000)?;
    assert!(out.iter().any(|o| matches!(
        o,
        AlarmOutcome::FloodEntered {
            count_in_window: 11,
            ..
        }
    )));
    let report = mgr.flood_report();
    assert!(report.in_flood);
    assert_eq!(report.flood_started_ms, Some(10_000));
    assert_eq!(report.flood_periods_total, 1);
    Ok(())
}

#[test]
fn flood_exits_with_hysteresis_and_reports_kpis() -> CoreResult<()> {
    let mut mgr = manager(12)?;
    for t in 0..11u32 {
        mgr.evaluate(TagId(t), true, Quality::Good, i64::from(t) * 1_000)?;
    }
    // Window 600_000: at 604_500 events at 0..=4_000 aged out, 6 remain (5_000..=10_000).
    assert!(mgr.tick(604_500)?.is_empty());
    assert!(mgr.flood_report().in_flood);
    assert_eq!(mgr.flood_report().count_in_window, 6);
    // At 605_500 events at 5_000 aged out too; 5 remain, still not below exit threshold.
    assert!(mgr.tick(605_500)?.is_empty());
    // At 606_500 only 4 remain, below 5.
    let out = mgr.tick(606_500)?;
    assert!(matches!(
        out.as_slice(),
        [AlarmOutcome::FloodExited {
            count_in_window: 4,
            duration_ms: 596_500,
            ..
        }]
    ));
    let report = mgr.flood_report();
    assert!(!report.in_flood);
    assert_eq!(report.flood_periods_total, 1);
    assert_eq!(report.flood_ms_total, 596_500);
    assert_eq!(report.flood_started_ms, None);
    assert!(mgr.tick(606_500)?.is_empty());
    Ok(())
}

#[test]
fn unshelve_reentry_does_not_count_toward_flood() -> CoreResult<()> {
    let mut mgr = manager(3)?;
    mgr.shelve(TagId(0), 0, 1_000, "r", "op")?;
    mgr.evaluate(TagId(0), true, Quality::Good, 10)?;
    mgr.unshelve(TagId(0), 20)?;
    assert_eq!(
        mgr.machine(TagId(0)).map(AlarmMachine::state),
        Some(AlarmState::UnackActive)
    );
    assert_eq!(mgr.flood_report().count_in_window, 0);
    Ok(())
}

#[test]
fn flood_config_validation() {
    let bad_window = FloodConfig {
        window_ms: 0,
        ..FloodConfig::default()
    };
    assert!(matches!(
        FloodDetector::new(bad_window),
        Err(CoreError::InvalidAlarmConfig { .. })
    ));
    let bad_hysteresis = FloodConfig {
        enter_threshold: 3,
        exit_threshold: 4,
        ..FloodConfig::default()
    };
    assert!(matches!(
        bad_hysteresis.validate(),
        Err(CoreError::InvalidAlarmConfig { .. })
    ));
}

#[test]
fn detector_rejects_time_regression() -> CoreResult<()> {
    let mut d = FloodDetector::new(FloodConfig::default())?;
    d.record(1_000)?;
    assert!(matches!(
        d.record(999),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    assert!(matches!(
        d.tick(500),
        Err(CoreError::NonMonotonicTimestamp { .. })
    ));
    Ok(())
}
