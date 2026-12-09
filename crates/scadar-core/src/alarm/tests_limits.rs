use super::*;
use crate::error::{CoreError, CoreResult};

const fn limits(hi: Option<f64>, lo: Option<f64>, deadband: f64) -> AlarmLimits {
    AlarmLimits { hi, lo, deadband }
}

#[test]
fn hi_lo_raise_and_deadband_holds_until_clear() -> CoreResult<()> {
    let l = limits(Some(4.5), Some(0.5), 0.1);
    l.validate()?;
    assert!(!l.in_alarm_region(4.5, false));
    assert!(l.in_alarm_region(4.51, false));
    assert!(l.in_alarm_region(4.45, true));
    assert!(!l.in_alarm_region(4.39, true));
    assert!(l.in_alarm_region(0.49, false));
    assert!(l.in_alarm_region(0.55, true));
    assert!(!l.in_alarm_region(0.61, true));
    assert!(l.in_alarm_region(f64::NAN, true));
    assert!(!l.in_alarm_region(f64::INFINITY, false));
    Ok(())
}

#[test]
fn region_is_monotonic_in_distance_from_limit() -> CoreResult<()> {
    let l = limits(Some(10.0), None, 1.0);
    l.validate()?;
    for step in 0..200u32 {
        let v = f64::from(step) * 0.1;
        let raised = l.in_alarm_region(v, false);
        let held = l.in_alarm_region(v, true);
        assert_eq!(raised, v > 10.0);
        assert!(!raised || held);
    }
    Ok(())
}

#[test]
fn invalid_limits_are_rejected() {
    for bad in [
        limits(None, None, 0.0),
        limits(Some(f64::NAN), None, 0.0),
        limits(Some(1.0), Some(1.0), 0.0),
        limits(Some(1.0), None, -0.1),
        limits(Some(1.0), None, f64::INFINITY),
    ] {
        assert!(matches!(
            bad.validate(),
            Err(CoreError::InvalidAlarmConfig { .. })
        ));
    }
}
