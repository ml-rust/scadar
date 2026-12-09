use super::some;
use crate::alarm::AlarmPriority;
use crate::error::{CoreError, CoreResult};
use crate::security::{
    ClockStepEvent, SCADA_TIME_DEGRADED, SCADA_TIME_UNSYNCED, SourceState, TimeSample,
    TimeSyncConfig, TimeSyncMonitor, TimeSyncState, TimeSyncTransition,
};
use crate::siem::{SecurityEventKind, SecuritySeverity};

const MS: i64 = 1_000_000;

fn s(at_ms: i64, offset_ns: i64) -> TimeSample {
    TimeSample {
        at_ms,
        offset_ns,
        source: SourceState::Locked,
        stratum: Some(1),
        wall_minus_mono_ns: None,
    }
}

fn mon() -> CoreResult<TimeSyncMonitor> {
    TimeSyncMonitor::new(TimeSyncConfig::default())
}

#[test]
fn full_path_synced_degraded_unsynced_and_back() -> CoreResult<()> {
    let mut m = mon()?;
    assert!(m.observe(s(0, MS)).transition.is_none());
    let u = m.observe(s(1, 60 * MS));
    assert_eq!(m.state(), TimeSyncState::Degraded);
    assert_eq!(u.conditions.len(), 1);
    let c = some(u.conditions.first())?;
    assert_eq!(c.code, SCADA_TIME_DEGRADED);
    assert_eq!(c.priority, AlarmPriority::Medium);
    assert!(c.active);

    let u = m.observe(s(2, 600 * MS));
    assert_eq!(m.state(), TimeSyncState::Unsynced);
    assert_eq!(u.conditions.len(), 2);
    let (up, down) = (some(u.conditions.first())?, some(u.conditions.get(1))?);
    assert_eq!(up.code, SCADA_TIME_UNSYNCED);
    assert_eq!(up.priority, AlarmPriority::High);
    assert!(up.active);
    assert_eq!(down.code, SCADA_TIME_DEGRADED);
    assert!(!down.active);

    for t in 3..5 {
        assert!(m.observe(s(t, MS)).transition.is_none());
    }
    let u = m.observe(s(5, MS));
    assert_eq!(m.state(), TimeSyncState::Synced);
    assert_eq!(u.conditions.len(), 1);
    let c = some(u.conditions.first())?;
    assert_eq!(c.code, SCADA_TIME_UNSYNCED);
    assert!(!c.active);
    Ok(())
}

#[test]
fn hysteresis_prevents_flapping() -> CoreResult<()> {
    let mut m = mon()?;
    m.observe(s(0, 60 * MS));
    // Between recover (25 ms) and degrade (50 ms): never clears.
    for t in 1..20 {
        assert!(m.observe(s(t, 40 * MS)).transition.is_none());
    }
    assert_eq!(m.state(), TimeSyncState::Degraded);
    // A bad sample interrupts the clearing streak.
    m.observe(s(30, MS));
    m.observe(s(31, MS));
    m.observe(s(32, 40 * MS));
    m.observe(s(33, MS));
    m.observe(s(34, MS));
    assert_eq!(m.state(), TimeSyncState::Degraded);
    m.observe(s(35, MS));
    assert_eq!(m.state(), TimeSyncState::Synced);
    Ok(())
}

#[test]
fn stale_tick_forces_unsynced() -> CoreResult<()> {
    let mut m = mon()?;
    assert!(m.tick(1_000_000).transition.is_none());
    m.observe(s(1_000, MS));
    assert!(m.tick(121_000).transition.is_none());
    let u = m.tick(121_001);
    assert_eq!(m.state(), TimeSyncState::Unsynced);
    assert_eq!(u.conditions.len(), 1);
    assert!(m.tick(200_000).conditions.is_empty());
    Ok(())
}

#[test]
fn source_and_stratum_force_state() -> CoreResult<()> {
    for (source, stratum, expected) in [
        (SourceState::Holdover, Some(1), TimeSyncState::Degraded),
        (SourceState::Free, None, TimeSyncState::Degraded),
        (SourceState::Locked, Some(5), TimeSyncState::Degraded),
        (SourceState::Locked, Some(4), TimeSyncState::Synced),
        (SourceState::Unknown, Some(1), TimeSyncState::Unsynced),
    ] {
        let mut m = mon()?;
        m.observe(TimeSample {
            source,
            stratum,
            ..s(0, 0)
        });
        assert_eq!(m.state(), expected);
    }
    Ok(())
}

#[test]
fn conditions_are_edge_triggered() -> CoreResult<()> {
    let mut m = mon()?;
    assert_eq!(m.observe(s(0, 60 * MS)).conditions.len(), 1);
    for t in 1..5 {
        assert!(m.observe(s(t, 70 * MS)).conditions.is_empty());
    }
    Ok(())
}

#[test]
fn step_versus_slow_drift() -> CoreResult<()> {
    let mut m = mon()?;
    let mut offset = 0_i64;
    for t in 0..10 {
        offset += 20 * MS;
        assert!(m.observe(s(t, offset)).step.is_none());
    }
    let u = m.observe(s(11, offset + 300 * MS));
    let step = u.step.ok_or(CoreError::InvalidTimeSyncConfig {
        reason: "expected step".to_owned(),
    })?;
    assert_eq!(step.offset_delta_ns, 300 * MS);

    let mut m = mon()?;
    m.observe(TimeSample {
        wall_minus_mono_ns: Some(0),
        ..s(0, 0)
    });
    let u = m.observe(TimeSample {
        wall_minus_mono_ns: Some(-300 * MS),
        ..s(1, 0)
    });
    assert_eq!(u.step.map(|e| e.wall_delta_ns), Some(Some(-300 * MS)));
    let ev = ClockStepEvent {
        at_ms: 1,
        offset_delta_ns: 0,
        wall_delta_ns: Some(-300 * MS),
    }
    .to_security_event("h", "app", 99);
    assert_eq!(ev.kind, SecurityEventKind::ClockStep);
    assert_eq!(ev.severity, SecuritySeverity::Error);
    assert_eq!(ev.timestamp_ms, 99);
    Ok(())
}

#[test]
fn negative_offsets_and_extremes() -> CoreResult<()> {
    let mut m = mon()?;
    m.observe(s(0, -60 * MS));
    assert_eq!(m.state(), TimeSyncState::Degraded);
    let u = m.observe(s(1, i64::MAX));
    assert_eq!(m.state(), TimeSyncState::Unsynced);
    assert!(u.step.is_some());
    let u = m.observe(s(2, i64::MIN));
    assert_eq!(m.state(), TimeSyncState::Unsynced);
    assert!(u.step.is_some());
    m.observe(TimeSample {
        wall_minus_mono_ns: Some(i64::MIN),
        ..s(3, 0)
    });
    m.observe(TimeSample {
        wall_minus_mono_ns: Some(i64::MAX),
        ..s(4, 0)
    });
    assert!(m.tick(i64::MAX).transition.is_none());
    Ok(())
}

#[test]
fn config_validation() -> CoreResult<()> {
    let ok = TimeSyncConfig::default();
    assert!(ok.validate().is_ok());
    assert!(TimeSyncConfig::ptp().validate().is_ok());
    assert_eq!(TimeSyncConfig::ptp().degrade_ns, MS);
    let bad = [
        TimeSyncConfig {
            recover_ns: 0,
            ..ok
        },
        TimeSyncConfig {
            recover_ns: ok.degrade_ns,
            ..ok
        },
        TimeSyncConfig {
            degrade_ns: ok.unsync_ns,
            ..ok
        },
        TimeSyncConfig {
            step_ns: ok.degrade_ns - 1,
            ..ok
        },
        TimeSyncConfig {
            clear_samples: 0,
            ..ok
        },
        TimeSyncConfig { stale_ms: 0, ..ok },
    ];
    for cfg in bad {
        assert!(matches!(
            TimeSyncMonitor::new(cfg),
            Err(CoreError::InvalidTimeSyncConfig { .. })
        ));
    }
    Ok(())
}

#[test]
fn transition_maps_to_time_sync_security_event() {
    for (to, severity) in [
        (TimeSyncState::Synced, SecuritySeverity::Informational),
        (TimeSyncState::Degraded, SecuritySeverity::Warning),
        (TimeSyncState::Unsynced, SecuritySeverity::Error),
    ] {
        let t = TimeSyncTransition {
            from: TimeSyncState::Degraded,
            to,
            at_ms: 42,
        };
        let ev = t.to_security_event("h", "a");
        assert_eq!(ev.kind, SecurityEventKind::TimeSyncDegraded);
        assert_eq!(ev.severity, severity);
        assert_eq!(ev.timestamp_ms, 42);
        assert_eq!(ev.details.get("to").map(String::as_str), Some(to.as_str()));
    }
}
