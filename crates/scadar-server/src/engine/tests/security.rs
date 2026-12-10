use scadar_core::{
    AlarmPriority, CertEntry, SCADA_STORAGE_DEGRADED, SCADA_TIME_DEGRADED, SecurityEventKind,
    SourceState, SystemCondition, TimeSample,
};

use super::support::{TestResult, engine, event_types};
use crate::engine::EngineInput;

fn failure(actor: &str) -> EngineInput {
    EngineInput::AuthFailure {
        actor: actor.to_owned(),
        peer: Some("10.0.0.9".to_owned()),
        reason: None,
    }
}

#[test]
fn failed_logins_raise_a_burst_and_are_rate_limited() -> TestResult {
    let mut e = engine("full")?;
    let out = e.step(1_000, (0..8).map(|_| failure("mallory")).collect());
    let auth = out
        .siem
        .iter()
        .filter(|ev| ev.kind == SecurityEventKind::Auth)
        .count();
    let bursts = out
        .siem
        .iter()
        .filter(|ev| ev.kind == SecurityEventKind::AuthFailureBurst)
        .count();
    assert_eq!(auth, 5, "aggregator passes max_per_window events");
    assert_eq!(bursts, 1);
    let sealed = event_types(&out)
        .into_iter()
        .filter(|t| t.starts_with("security."))
        .count();
    assert_eq!(sealed, out.siem.len());
    Ok(())
}

#[test]
fn clock_offset_degrades_time_sync_and_raises_condition() -> TestResult {
    let mut e = engine("full")?;
    let out = e.step(
        1_000,
        vec![EngineInput::TimeSample(TimeSample {
            at_ms: 1_000,
            offset_ns: 60_000_000,
            source: SourceState::Locked,
            stratum: Some(1),
            wall_minus_mono_ns: None,
        })],
    );
    assert!(
        out.conditions
            .iter()
            .any(|c| c.code == SCADA_TIME_DEGRADED && c.active)
    );
    assert!(
        out.siem
            .iter()
            .any(|ev| ev.kind == SecurityEventKind::TimeSyncDegraded)
    );
    Ok(())
}

#[test]
fn certificate_and_storage_inputs_are_audited() -> TestResult {
    let mut e = engine("full")?;
    let out = e.step(
        1_000,
        vec![
            EngineInput::Certificates(vec![CertEntry {
                id: "https".to_owned(),
                not_after_ms: 1_000,
            }]),
            EngineInput::Storage(SystemCondition {
                code: SCADA_STORAGE_DEGRADED,
                priority: AlarmPriority::High,
                active: true,
            }),
        ],
    );
    let types = event_types(&out);
    assert!(types.contains(&"security.cert_expiry"));
    assert!(types.contains(&"system.condition"));
    assert!(
        out.conditions
            .iter()
            .any(|c| c.code == SCADA_STORAGE_DEGRADED && c.active)
    );
    Ok(())
}
