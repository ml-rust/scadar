use super::some;
use crate::CoreError;
use crate::error::CoreResult;
use crate::security::FailureBurstDetector;
use crate::siem::{SecurityEventKind, SecuritySeverity};

#[test]
fn fires_once_at_threshold_and_once_at_escalation() -> CoreResult<()> {
    let mut d = FailureBurstDetector::default();
    let mut fired = Vec::new();
    for i in 0..30_i64 {
        if let Some(ev) = d.record_failure("u", i * 100) {
            fired.push((i, ev));
        }
    }
    assert_eq!(fired.len(), 2);
    let (first_i, first_ev) = some(fired.first())?;
    let (second_i, second_ev) = some(fired.get(1))?;
    assert_eq!(*first_i, 4);
    assert_eq!(first_ev.severity, SecuritySeverity::Warning);
    assert_eq!(first_ev.kind, SecurityEventKind::AuthFailureBurst);
    assert_eq!(*second_i, 19);
    assert_eq!(second_ev.severity, SecuritySeverity::Error);
    Ok(())
}

#[test]
fn success_resets_burst() -> CoreResult<()> {
    let mut d = FailureBurstDetector::default();
    for i in 0..4 {
        assert!(d.record_failure("u", i).is_none());
    }
    d.record_success("u");
    assert!(d.record_failure("u", 10).is_none());
    for i in 11..14 {
        assert!(d.record_failure("u", i).is_none());
    }
    assert!(d.record_failure("u", 14).is_some());
    Ok(())
}

#[test]
fn old_failures_leave_window() -> CoreResult<()> {
    let mut d = FailureBurstDetector::default();
    for i in 0..4 {
        d.record_failure("u", i * 1_000);
    }
    // The first failures are older than 60 s now, so only this one is in the window.
    assert!(d.record_failure("u", 65_000).is_none());
    // After a quiet gap a fresh burst fires again.
    for i in 0..5 {
        let ev = d.record_failure("u", 200_000 + i);
        assert_eq!(ev.is_some(), i == 4);
    }
    Ok(())
}

#[test]
fn actors_are_isolated() -> CoreResult<()> {
    let mut d = FailureBurstDetector::default().with_origin("h", "a");
    for i in 0..4 {
        assert!(d.record_failure("a", i).is_none());
        assert!(d.record_failure("b", i).is_none());
    }
    let ev = d.record_failure("a", 5);
    assert!(
        ev.as_ref()
            .is_some_and(|e| e.actor == "a" && e.hostname == "h")
    );
    assert!(d.record_failure("b", 5).is_some());
    Ok(())
}

#[test]
fn invalid_config_rejected() {
    for (t, w, e) in [(0, 1_000, 5), (5, 0, 20), (5, 1_000, 5), (5, -1, 20)] {
        assert!(matches!(
            FailureBurstDetector::new(t, w, e),
            Err(CoreError::InvalidSecurityConfig { .. })
        ));
    }
    assert!(FailureBurstDetector::new(3, 1_000, 6).is_ok());
}
