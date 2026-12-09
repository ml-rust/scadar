use scadar_core::TagValue;
use scadar_worm::{HashChain, WormRecord};

use super::support::{
    PUMP, TestResult, VALVE, engine, event_types, leading_engine, level, ok_reply, op, records,
    session,
};
use crate::engine::lifecycle::SHUTDOWN_CANCEL_REASON;
use crate::engine::{EngineError, EngineInput, OperatorAction, SERVER_START, SERVER_STOP};

fn shutdown() -> EngineInput {
    EngineInput::Shutdown {
        reason: "test stop".to_owned(),
    }
}

fn set_valve(id: u64, value: f64) -> OperatorAction {
    OperatorAction::Operate {
        tag_id: VALVE,
        command_id: format!("c{id}"),
        value: TagValue::Float(value),
        reason: "SETPOINT".to_owned(),
    }
}

#[test]
fn start_and_stop_records_open_and_close_one_chain() -> TestResult {
    let mut e = engine("full")?;
    let mut all: Vec<WormRecord> = Vec::new();
    let first = e.step(1_000, vec![level(2.0, 1_000), EngineInput::Startup]);
    all.extend(records(&first).into_iter().cloned());
    let again = e.step(1_100, vec![EngineInput::Startup, level(2.1, 1_100)]);
    all.extend(records(&again).into_iter().cloned());
    let last = e.step(1_200, vec![EngineInput::Tick, shutdown(), shutdown()]);
    all.extend(records(&last).into_iter().cloned());

    let types: Vec<&str> = all.iter().map(|r| r.event_type.as_str()).collect();
    assert_eq!(types.first().copied(), Some(SERVER_START));
    assert_eq!(types.last().copied(), Some(SERVER_STOP));
    assert_eq!(types.iter().filter(|t| **t == SERVER_START).count(), 1);
    assert_eq!(types.iter().filter(|t| **t == SERVER_STOP).count(), 1);
    for (index, record) in all.iter().enumerate() {
        assert_eq!(usize::try_from(record.sequence)?, index);
    }
    HashChain::verify_slice(&all)?;
    let stop = all.last().ok_or("no stop record")?;
    assert!(stop.payload.contains("test stop"));
    assert!(stop.payload.contains("node-a"));
    assert_eq!(e.audit_head().next_sequence(), u64::try_from(all.len())?);
    Ok(())
}

#[test]
fn shutdown_withdraws_writes_and_refuses_later_control() -> TestResult {
    let (mut e, _) = leading_engine()?;
    let operator = session("op.amina")?;
    let out = e.step(
        1_200,
        vec![
            op(&operator, 1, set_valve(1, 40.0)),
            shutdown(),
            op(&operator, 2, set_valve(2, 41.0)),
        ],
    );
    ok_reply(&out, 1)?;
    assert!(out.driver_writes.is_empty());
    let [withdrawn] = out.abandoned_writes.as_slice() else {
        return Err("expected one withdrawn write".into());
    };
    let refused = out
        .replies
        .iter()
        .find(|r| r.correlation_id == 2)
        .ok_or("missing reply")?;
    assert_eq!(refused.result, Err(EngineError::Stopping));
    let stop = records(&out)
        .into_iter()
        .find(|r| r.event_type == SERVER_STOP)
        .ok_or("no stop record")?;
    assert!(
        stop.payload
            .contains(&format!("\"abandoned_writes\":[{}]", withdrawn.request_id))
    );
    let later = e.step(1_300, vec![op(&operator, 3, set_valve(3, 42.0))]);
    assert!(later.driver_writes.is_empty());
    Ok(())
}

#[test]
fn shutdown_cancels_open_selections_before_stop() -> TestResult {
    let (mut e, warm) = leading_engine()?;
    let operator = session("op.amina")?;
    let select = OperatorAction::Select {
        tag_id: PUMP,
        command_id: "p1".to_owned(),
        value: TagValue::Bool(true),
        reason: "START".to_owned(),
    };
    let selected = e.step(1_200, vec![op(&operator, 1, select)]);
    ok_reply(&selected, 1)?;
    let out = e.step(1_300, vec![shutdown()]);
    assert_eq!(event_types(&out), vec!["sbo.cancel", SERVER_STOP]);
    let mut all: Vec<WormRecord> = Vec::new();
    for step in [&warm, &selected, &out] {
        all.extend(records(step).into_iter().cloned());
    }
    HashChain::verify_slice(&all)?;
    let recs = records(&out);
    let cancel = recs.first().ok_or("no cancel record")?;
    assert!(cancel.payload.contains("\"command_id\":\"p1\""));
    assert!(cancel.payload.contains("\"operator\":\"system\""));
    assert!(cancel.payload.contains(SHUTDOWN_CANCEL_REASON));
    let stop = recs.last().ok_or("no stop record")?;
    assert!(stop.payload.contains("\"cancelled_selections\":[{"));
    assert!(stop.payload.contains("\"command_id\":\"p1\""));
    Ok(())
}
