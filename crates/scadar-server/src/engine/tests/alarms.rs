use scadar_core::{AlarmMachine, AlarmState, AuthSession, CoreError, TagId};
use scadar_worm::{HashChain, WormRecord};

use super::support::{LEVEL, TestResult, engine, level, ok_reply, op, records, session};
use crate::engine::{EngineError, EngineInput, OperatorAction, Outputs};

fn alarm_state(e: &crate::engine::Engine) -> Option<AlarmState> {
    e.alarms().machine(TagId(LEVEL)).map(AlarmMachine::state)
}

fn collect(all: &mut Vec<WormRecord>, out: &Outputs) {
    all.extend(records(out).into_iter().cloned());
}

#[test]
fn raise_ack_clear_are_sealed_in_order_with_contiguous_sequences() -> TestResult {
    let mut e = engine("full")?;
    let operator = session("op.amina")?;
    let mut all = Vec::new();
    collect(&mut all, &e.step(1_000, vec![level(2.0, 1_000)]));
    let raised = e.step(1_100, vec![level(5.0, 1_100)]);
    assert_eq!(alarm_state(&e), Some(AlarmState::UnackActive));
    assert_eq!(raised.annunciations.len(), 1);
    collect(&mut all, &raised);
    let ack = e.step(
        1_200,
        vec![op(&operator, 1, OperatorAction::Ack { tag_id: LEVEL })],
    );
    ok_reply(&ack, 1)?;
    assert_eq!(alarm_state(&e), Some(AlarmState::AckActive));
    collect(&mut all, &ack);
    let held = e.step(1_300, vec![level(4.45, 1_300)]);
    assert!(held.annunciations.is_empty());
    collect(&mut all, &held);
    collect(&mut all, &e.step(1_400, vec![level(4.3, 1_400)]));
    assert_eq!(alarm_state(&e), Some(AlarmState::Normal));

    let alarm_types: Vec<&str> = all
        .iter()
        .map(|r| r.event_type.as_str())
        .filter(|t| t.starts_with("alarm."))
        .collect();
    assert_eq!(
        alarm_types,
        vec!["alarm.activate", "alarm.acknowledge", "alarm.clear"]
    );
    for (index, record) in all.iter().enumerate() {
        assert_eq!(usize::try_from(record.sequence)?, index);
    }
    HashChain::verify_slice(&all)?;
    let ack_record = all
        .iter()
        .find(|r| r.event_type == "alarm.acknowledge")
        .ok_or("no ack record")?;
    assert!(ack_record.payload.contains("op.amina"));
    Ok(())
}

#[test]
fn shelve_needs_bypass_permission_and_expires_on_tick() -> TestResult {
    let mut e = engine("full")?;
    let operator = session("op.amina")?;
    let engineer = session("eng.lee")?;
    e.step(1_000, vec![level(5.0, 1_000)]);
    let shelve = |s: &AuthSession, id: u64| {
        op(
            s,
            id,
            OperatorAction::Shelve {
                tag_id: LEVEL,
                duration_ms: 1_000,
                reason: "maintenance".to_owned(),
            },
        )
    };
    let denied = e.step(1_100, vec![shelve(&operator, 1)]);
    assert!(matches!(
        denied.replies.first().map(|r| &r.result),
        Some(Err(EngineError::Core(CoreError::PermissionDenied { .. })))
    ));
    let ok = e.step(1_200, vec![shelve(&engineer, 2)]);
    ok_reply(&ok, 2)?;
    assert_eq!(alarm_state(&e), Some(AlarmState::Shelved));
    e.step(2_100, vec![EngineInput::Tick]);
    assert_eq!(alarm_state(&e), Some(AlarmState::Shelved));
    let expired = e.step(2_200, vec![EngineInput::Tick]);
    assert_eq!(alarm_state(&e), Some(AlarmState::UnackActive));
    assert!(
        records(&expired)
            .iter()
            .any(|r| r.event_type == "alarm.shelve_expired")
    );
    Ok(())
}

#[test]
fn condition_tracks_limits_with_deadband_over_a_pseudo_random_walk() -> TestResult {
    let mut e = engine("full")?;
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut expected = false;
    for step in 0..400_i64 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let value = f64::from(u32::try_from(seed >> 40)? % 600) / 100.0;
        let band = if expected { 0.1 } else { 0.0 };
        expected = value > 4.5 - band || value < 0.5 + band;
        let ts = 1_000 + step * 10;
        let out = e.step(u64::try_from(ts)?, vec![level(value, ts)]);
        assert!(out.faults.is_empty(), "{:?}", out.faults);
        let active = e
            .alarms()
            .machine(TagId(LEVEL))
            .is_some_and(AlarmMachine::is_condition_active);
        assert_eq!(active, expected, "value {value} at step {step}");
    }
    Ok(())
}

#[test]
fn alarm_views_list_only_alarms_needing_attention() -> TestResult {
    let mut e = engine("full")?;
    let operator = session("op.amina")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    assert!(e.alarm_views().is_empty());
    e.step(1_100, vec![level(5.0, 1_100)]);
    let views = e.alarm_views();
    let view = views.first().ok_or("no alarm view")?;
    assert_eq!(views.len(), 1);
    assert_eq!(view.state, AlarmState::UnackActive);
    assert!(view.message.starts_with("Above high limit"));
    let json = serde_json::to_value(view)?;
    assert_eq!(json.get("state"), Some(&serde_json::json!("unack_active")));
    e.step(
        1_200,
        vec![op(&operator, 1, OperatorAction::Ack { tag_id: LEVEL })],
    );
    e.step(1_300, vec![level(4.3, 1_300)]);
    assert!(e.alarm_views().is_empty());
    Ok(())
}
