//! Configuration swaps: alarm state carried over, removed alarms recorded, nothing changed
//! on a refused swap.

use std::error::Error;

use scadar_core::{AlarmMachine, AlarmPriority, AlarmState, TagId};

use super::support::{
    FLOW, LEVEL, TestResult, engine, event_types, level, loaded, ok_reply, op, records, session,
};
use crate::config::{AlarmSpec, ConfigSource, LoadedConfig};
use crate::engine::{
    ConfigAction, ConfigEvent, ConfigSwap, Engine, EngineError, EngineInput, OperatorAction,
    Outputs, ReloadSummary,
};

fn event() -> ConfigEvent {
    ConfigEvent {
        action: ConfigAction::Apply,
        actor: "eng.ada".to_owned(),
        staged_id: Some(1),
        stager: Some("eng.ada".to_owned()),
        approver: Some("eng.bo".to_owned()),
        current_sha: "old".to_owned(),
        new_sha: Some("new".to_owned()),
        new_catalog_sha: Some("cat".to_owned()),
        new_equipment_sha: None,
        sensitive: true,
        changes: 1,
        reason: None,
        route: None,
    }
}

fn swap(
    e: &mut Engine,
    now: u64,
    next: &LoadedConfig,
) -> Result<(Outputs, ReloadSummary), Box<dyn Error>> {
    let swap = ConfigSwap::build(9, u64::MAX, next, event())?;
    let out = e.step(now, vec![EngineInput::ConfigSwap(Box::new(swap))]);
    let outcome = out.reloads.first().ok_or("no reload outcome")?;
    assert_eq!(outcome.correlation_id, 9);
    let summary = outcome.result.clone()?;
    Ok((out, summary))
}

fn state(e: &Engine, tag: u32) -> Option<AlarmState> {
    e.alarms().machine(TagId(tag)).map(AlarmMachine::state)
}

/// Engine with the LEVEL alarm raised and acknowledged.
fn acked_engine() -> Result<Engine, Box<dyn Error>> {
    let mut e = engine("full")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    e.step(1_100, vec![level(5.0, 1_100)]);
    let ack = e.step(
        1_200,
        vec![op(
            &session("op.amina")?,
            1,
            OperatorAction::Ack { tag_id: LEVEL },
        )],
    );
    ok_reply(&ack, 1)?;
    assert_eq!(state(&e, LEVEL), Some(AlarmState::AckActive));
    Ok(e)
}

#[test]
fn kept_alarm_keeps_its_state_and_new_alarm_starts_normal() -> TestResult {
    let mut e = acked_engine()?;
    let mut next = loaded("full")?;
    let first = next.config.alarms.first_mut().ok_or("no alarm")?;
    first.hi = Some(4.8);
    first.priority = AlarmPriority::Critical;
    next.config.alarms.push(AlarmSpec {
        tag: "FLOW".to_owned(),
        hi: Some(10.0),
        lo: None,
        deadband: 0.5,
        priority: AlarmPriority::Low,
        flood_group: None,
    });
    let (out, summary) = swap(&mut e, 1_300, &next)?;
    assert_eq!(summary.alarms_kept, 1);
    assert_eq!(summary.alarms_added, vec!["FLOW".to_owned()]);
    assert!(summary.alarms_removed.is_empty());
    assert_eq!(event_types(&out), vec!["config.apply"]);
    let record = records(&out).into_iter().next().ok_or("no record")?;
    assert_eq!(record.sequence, summary.audit_sequence);
    assert!(record.payload.contains("\"approver\":\"eng.bo\""));
    assert_eq!(state(&e, LEVEL), Some(AlarmState::AckActive));
    let level_machine = e.alarms().machine(TagId(LEVEL)).ok_or("LEVEL alarm gone")?;
    assert_eq!(level_machine.priority(), AlarmPriority::Critical);
    assert_eq!(state(&e, FLOW), Some(AlarmState::Normal));
    // The new limit applies: 4.6 is below 4.8 less the deadband, so the alarm clears.
    e.step(1_400, vec![level(4.6, 1_400)]);
    assert_eq!(state(&e, LEVEL), Some(AlarmState::Normal));
    Ok(())
}

#[test]
fn removed_alarm_is_cleared_and_recorded_with_its_last_state() -> TestResult {
    let mut e = acked_engine()?;
    let mut next = loaded("full")?;
    next.config.alarms.clear();
    let (out, summary) = swap(&mut e, 1_300, &next)?;
    let removed = summary.alarms_removed.first().ok_or("nothing removed")?;
    assert_eq!(removed.tag, "LEVEL");
    assert_eq!(removed.state, AlarmState::AckActive);
    assert!(removed.condition_active);
    assert_eq!(state(&e, LEVEL), None);
    let record = records(&out).into_iter().next().ok_or("no record")?;
    assert!(
        record
            .payload
            .contains("\"alarms_removed\":[{\"tag\":\"LEVEL\"")
    );
    // Readings above the old limit raise nothing now.
    let quiet = e.step(1_400, vec![level(9.0, 1_400)]);
    assert!(quiet.annunciations.is_empty());
    Ok(())
}

#[test]
fn refused_swap_changes_nothing() -> TestResult {
    let mut e = acked_engine()?;
    e.step(
        1_250,
        vec![EngineInput::Shutdown {
            reason: "test".to_owned(),
        }],
    );
    let mut next = loaded("full")?;
    next.config.alarms.clear();
    let swap = ConfigSwap::build(3, u64::MAX, &next, event())?;
    let out = e.step(1_300, vec![EngineInput::ConfigSwap(Box::new(swap))]);
    let outcome = out.reloads.first().ok_or("no reload outcome")?;
    assert!(outcome.result.is_err());
    assert!(event_types(&out).is_empty());
    assert_eq!(state(&e, LEVEL), Some(AlarmState::AckActive));
    Ok(())
}

#[test]
fn swap_received_after_its_deadline_is_refused_and_changes_nothing() -> TestResult {
    let mut e = acked_engine()?;
    let mut next = loaded("full")?;
    next.config.alarms.clear();
    let swap = ConfigSwap::build(4, 1_299, &next, event())?;
    let out = e.step(1_300, vec![EngineInput::ConfigSwap(Box::new(swap))]);
    let outcome = out.reloads.first().ok_or("no reload outcome")?;
    assert_eq!(outcome.correlation_id, 4);
    assert_eq!(
        outcome.result,
        Err(EngineError::SwapExpired { deadline_ms: 1_299 })
    );
    assert_eq!(event_types(&out), vec!["config.refuse"]);
    let record = records(&out).into_iter().next().ok_or("no record")?;
    assert!(record.payload.contains("\"reason\":\"expired\""));
    assert!(record.payload.contains("\"action\":\"refuse\""));
    assert_eq!(state(&e, LEVEL), Some(AlarmState::AckActive));
    // The old LEVEL limit still applies after the refusal.
    e.step(1_400, vec![level(4.6, 1_400)]);
    assert_eq!(state(&e, LEVEL), Some(AlarmState::AckActive));
    Ok(())
}

#[test]
fn swap_received_at_its_deadline_applies() -> TestResult {
    let mut e = acked_engine()?;
    let mut next = loaded("full")?;
    next.config.alarms.clear();
    let swap = ConfigSwap::build(5, 1_300, &next, event())?;
    let out = e.step(1_300, vec![EngineInput::ConfigSwap(Box::new(swap))]);
    let outcome = out.reloads.first().ok_or("no reload outcome")?;
    assert!(outcome.result.is_ok());
    assert_eq!(state(&e, LEVEL), None);
    Ok(())
}

#[test]
fn config_event_is_sealed_under_its_step() -> TestResult {
    let mut e = engine("full")?;
    let mut refuse = event();
    refuse.action = ConfigAction::Refuse;
    refuse.reason = Some("requires restart: other http".to_owned());
    let out = e.step(1_000, vec![EngineInput::Config(refuse)]);
    assert_eq!(event_types(&out), vec!["config.refuse"]);
    Ok(())
}

#[test]
fn apply_record_carries_the_equipment_pack_digest() -> TestResult {
    let mut e = engine("full")?;
    let mut next = loaded("full")?;
    next.source = ConfigSource {
        config_sha: "cfg".to_owned(),
        catalog_sha: "cat".to_owned(),
        equipment_sha: Some("packs".to_owned()),
        ..ConfigSource::default()
    };
    let mut apply = event();
    apply.set_new_source(&next.source);
    let swap = ConfigSwap::build(6, u64::MAX, &next, apply)?;
    let out = e.step(1_000, vec![EngineInput::ConfigSwap(Box::new(swap))]);
    assert_eq!(event_types(&out), vec!["config.apply"]);
    let record = records(&out).into_iter().next().ok_or("no record")?;
    assert!(record.payload.contains("\"new_sha\":\"cfg\""));
    assert!(record.payload.contains("\"new_catalog_sha\":\"cat\""));
    assert!(
        record.payload.contains("\"new_equipment_sha\":\"packs\""),
        "{}",
        record.payload
    );
    Ok(())
}
