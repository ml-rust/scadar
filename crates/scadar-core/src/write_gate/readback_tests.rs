use super::*;
use crate::error::{CoreError, CoreResult};
use crate::quality::Quality;
use crate::vtq::{TagId, TagValue, VtqSample};

fn reading(tag: u32, v: f64, q: Quality) -> VtqSample {
    VtqSample::new(TagId(tag), TagValue::Float(v), 0, q)
}

#[test]
fn matching_reading_confirms_once() -> CoreResult<()> {
    let mut m = ReadbackMonitor::new(0.05)?;
    m.arm(TagId(1), "c1", TagValue::Float(10.0), 100, 1_000)?;
    assert_eq!(m.observe(&reading(1, 9.0, Quality::Good), 200), None);
    assert_eq!(
        m.observe(&reading(1, 10.0, Quality::BadCommFailure), 300),
        None
    );
    let out = m.observe(&reading(1, 10.04, Quality::Good), 400);
    assert!(matches!(
        out,
        Some(ReadbackOutcome::Confirmed { at_ms: 400, .. })
    ));
    assert_eq!(m.pending_len(), 0);
    assert!(m.tick(5_000).is_empty());
    Ok(())
}

#[test]
fn deadline_reports_mismatch_with_last_seen() -> CoreResult<()> {
    let mut m = ReadbackMonitor::new(0.0)?;
    m.arm(TagId(2), "c2", TagValue::Bool(true), 0, 500)?;
    assert_eq!(
        m.observe(
            &VtqSample::new(TagId(2), TagValue::Bool(false), 0, Quality::Good),
            10
        ),
        None
    );
    assert!(m.tick(500).is_empty());
    assert_eq!(
        m.tick(501),
        vec![ReadbackOutcome::Mismatch {
            tag_id: TagId(2),
            command_id: "c2".to_owned(),
            expected: TagValue::Bool(true),
            last_seen: Some(TagValue::Bool(false)),
            at_ms: 501,
        }]
    );
    assert!(m.tick(502).is_empty());
    Ok(())
}

#[test]
fn rearm_replaces_and_cancel_clears() -> CoreResult<()> {
    let mut m = ReadbackMonitor::new(0.0)?;
    m.arm(TagId(3), "a", TagValue::Int(1), 0, 100)?;
    m.arm(TagId(3), "b", TagValue::Int(2), 0, 100)?;
    let out = m.observe(
        &VtqSample::new(TagId(3), TagValue::Int(2), 0, Quality::Good),
        1,
    );
    assert!(
        matches!(out, Some(ReadbackOutcome::Confirmed { command_id, .. }) if command_id == "b")
    );
    m.arm(TagId(3), "c", TagValue::Int(2), 0, 100)?;
    assert!(m.cancel(TagId(3)));
    assert!(!m.cancel(TagId(3)));
    Ok(())
}

#[test]
fn invalid_parameters_are_rejected() -> CoreResult<()> {
    assert!(matches!(
        ReadbackMonitor::new(f64::NAN),
        Err(CoreError::InvalidReadbackTolerance)
    ));
    assert!(matches!(
        ReadbackMonitor::new(-1.0),
        Err(CoreError::InvalidReadbackTolerance)
    ));
    let mut m = ReadbackMonitor::new(0.0)?;
    assert!(matches!(
        m.arm(TagId(1), "c", TagValue::Int(1), 0, 0),
        Err(CoreError::InvalidReadbackTimeout { timeout_ms: 0 })
    ));
    assert!(matches!(
        m.arm(TagId(1), "c", TagValue::Float(f64::INFINITY), 0, 10),
        Err(CoreError::NonFiniteValue { tag_id: 1 })
    ));
    Ok(())
}
