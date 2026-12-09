use scadar_core::{CoreError, HaRole, SecurityEventKind, TagValue};
use scadar_store::IngestItem;

use super::support::{
    PUMP, TestResult, VALVE, engine, event_types, leading_engine, level, ok_reply, op, readings,
    records, sample, session,
};
use crate::engine::{EngineError, EngineInput, OperatorAction, Outputs, SCADA_READBACK_MISMATCH};

fn set_valve(id: u64, value: f64) -> OperatorAction {
    OperatorAction::Operate {
        tag_id: VALVE,
        command_id: format!("c{id}"),
        value: TagValue::Float(value),
        reason: "SETPOINT".to_owned(),
    }
}

fn write_result(request_id: u64, ok: bool) -> EngineInput {
    EngineInput::WriteResult {
        request_id,
        ok,
        detail: String::new(),
    }
}

fn valve(value: f64, ts: i64) -> EngineInput {
    readings(vec![sample(VALVE, TagValue::Float(value), ts)])
}

fn mismatch_changes(out: &Outputs) -> Vec<bool> {
    out.conditions
        .iter()
        .filter(|c| c.code == SCADA_READBACK_MISMATCH)
        .map(|c| c.active)
        .collect()
}

#[test]
fn grant_is_sealed_before_its_driver_write() -> TestResult {
    let (mut e, _) = leading_engine()?;
    let operator = session("op.amina")?;
    let out = e.step(1_200, vec![op(&operator, 7, set_valve(1, 42.0))]);
    ok_reply(&out, 7)?;
    let [write] = out.driver_writes.as_slice() else {
        return Err("expected one driver write".into());
    };
    assert_eq!(write.tag_id, VALVE);
    assert_eq!(write.fencing_term, e.ha().term());
    let position = out
        .ingest
        .iter()
        .position(|(_, item)| {
            matches!(item, IngestItem::Audit(r)
                if r.sequence == write.grant_sequence && r.event_type == "sbo.direct_write")
        })
        .ok_or("grant record missing from the same step")?;
    let grant = records(&out)
        .into_iter()
        .find(|r| r.sequence == write.grant_sequence)
        .ok_or("grant record")?;
    assert!(
        grant
            .payload
            .contains(&format!("\"request_id\":{}", write.request_id))
    );
    assert!(position < out.ingest.len());
    assert!(e.audit_head().next_sequence() > write.grant_sequence);

    let result = e.step(1_300, vec![write_result(write.request_id, true)]);
    assert_eq!(event_types(&result), vec!["control.result"]);
    let confirmed = e.step(1_400, vec![valve(42.0, 1_400)]);
    assert!(event_types(&confirmed).contains(&"control.readback"));
    assert!(mismatch_changes(&confirmed).is_empty());
    Ok(())
}

#[test]
fn sbo_select_then_operate_and_operate_without_select_is_refused() -> TestResult {
    let (mut e, _) = leading_engine()?;
    let operator = session("op.amina")?;
    let operate = OperatorAction::Operate {
        tag_id: PUMP,
        command_id: "p1".to_owned(),
        value: TagValue::Bool(true),
        reason: "START".to_owned(),
    };
    let refused = e.step(1_200, vec![op(&operator, 1, operate.clone())]);
    assert!(matches!(
        refused.replies.first().map(|r| &r.result),
        Some(Err(EngineError::Core(CoreError::SboNotFound { .. })))
    ));
    assert!(refused.driver_writes.is_empty());
    assert!(event_types(&refused).contains(&"control.refused"));
    assert!(
        refused
            .siem
            .iter()
            .any(|ev| ev.kind == SecurityEventKind::WriteDenied)
    );
    let select = OperatorAction::Select {
        tag_id: PUMP,
        command_id: "p1".to_owned(),
        value: TagValue::Bool(true),
        reason: "START".to_owned(),
    };
    let selected = e.step(1_300, vec![op(&operator, 2, select)]);
    ok_reply(&selected, 2)?;
    assert_eq!(event_types(&selected), vec!["sbo.select"]);
    let operated = e.step(1_400, vec![op(&operator, 3, operate)]);
    ok_reply(&operated, 3)?;
    assert_eq!(event_types(&operated), vec!["sbo.operate"]);
    assert_eq!(operated.driver_writes.len(), 1);
    Ok(())
}

#[test]
fn shadow_mode_refuses_every_write_and_audits_it() -> TestResult {
    let mut e = engine("shadow")?;
    let operator = session("op.amina")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    let out = e.step(1_100, vec![op(&operator, 1, set_valve(1, 1.0))]);
    assert_eq!(e.ha().role(), HaRole::Standby);
    assert!(matches!(
        out.replies.first().map(|r| &r.result),
        Some(Err(EngineError::ShadowMode))
    ));
    assert!(out.driver_writes.is_empty());
    let refusal = records(&out)
        .into_iter()
        .find(|r| r.event_type == "control.refused")
        .ok_or("refusal not sealed")?;
    assert!(refusal.payload.contains("shadow mode"));
    assert!(
        out.siem
            .iter()
            .any(|ev| ev.kind == SecurityEventKind::WriteDenied)
    );
    Ok(())
}

#[test]
fn readback_mismatch_raises_condition_and_later_match_clears_it() -> TestResult {
    let (mut e, _) = leading_engine()?;
    let operator = session("op.amina")?;
    let first = e.step(1_200, vec![op(&operator, 1, set_valve(1, 42.0))]);
    let request = first.driver_writes.first().ok_or("no write")?.request_id;
    e.step(1_300, vec![write_result(request, true), valve(10.0, 1_300)]);
    let quiet = e.step(6_300, vec![EngineInput::Tick]);
    assert!(mismatch_changes(&quiet).is_empty());
    let late = e.step(6_301, vec![EngineInput::Tick]);
    assert_eq!(mismatch_changes(&late), vec![true]);
    assert!(event_types(&late).contains(&"control.readback"));

    let second = e.step(6_400, vec![op(&operator, 2, set_valve(2, 42.0))]);
    let request = second.driver_writes.first().ok_or("no write")?.request_id;
    e.step(6_500, vec![write_result(request, true)]);
    let cleared = e.step(6_600, vec![valve(42.0, 6_600)]);
    assert_eq!(mismatch_changes(&cleared), vec![false]);
    Ok(())
}

#[test]
fn unanswered_write_times_out_and_unknown_result_is_a_fault() -> TestResult {
    let (mut e, _) = leading_engine()?;
    let operator = session("op.amina")?;
    let out = e.step(1_200, vec![op(&operator, 1, set_valve(1, 3.0))]);
    let request = out.driver_writes.first().ok_or("no write")?.request_id;
    let timed_out = e.step(11_201, vec![EngineInput::Tick]);
    let result = records(&timed_out)
        .into_iter()
        .find(|r| r.event_type == "control.result")
        .ok_or("no timeout result")?;
    assert!(result.payload.contains("\"ok\":false"));
    let late = e.step(11_300, vec![write_result(request, true)]);
    assert!(matches!(
        late.faults.as_slice(),
        [EngineError::UnknownWriteRequest { .. }]
    ));
    Ok(())
}
