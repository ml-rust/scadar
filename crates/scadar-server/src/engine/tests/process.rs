use scadar_core::{IngestTier, Quality, SecurityEventKind, TagId, TagValue};
use scadar_store::IngestItem;

use super::support::{
    DRIVER, FLOW, LEVEL, PUMP, TestResult, VALVE, engine, event_types, level, readings, sample,
};
use crate::engine::{EngineError, EngineInput, SCADA_COMM_LOSS};

#[test]
fn readings_update_cvt_and_route_by_tag_class() -> TestResult {
    let mut e = engine("full")?;
    let out = e.step(
        1_000,
        vec![readings(vec![
            sample(LEVEL, TagValue::Float(2.0), 1_000),
            sample(FLOW, TagValue::Float(7.5), 1_000),
        ])],
    );
    assert_eq!(out.cvt_deltas.len(), 2);
    assert!(out.faults.is_empty());
    let tiers: Vec<(IngestTier, u32)> = out
        .ingest
        .iter()
        .filter_map(|(tier, item)| match item {
            IngestItem::Sample(s) => Some((*tier, s.tag_id.0)),
            IngestItem::Audit(_) => None,
        })
        .collect();
    assert_eq!(
        tiers,
        vec![(IngestTier::Telemetry, LEVEL), (IngestTier::Critical, FLOW)]
    );
    assert_eq!(
        e.cvt().get(TagId(LEVEL)).map(|s| s.value.as_f64()),
        Some(2.0)
    );
    Ok(())
}

#[test]
fn older_and_foreign_readings_are_ignored() -> TestResult {
    let mut e = engine("full")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    let out = e.step(
        1_100,
        vec![
            level(3.0, 900),
            EngineInput::Readings {
                driver_id: "nope".to_owned(),
                readings: vec![],
            },
        ],
    );
    assert!(out.cvt_deltas.is_empty());
    assert!(matches!(
        out.faults.as_slice(),
        [EngineError::UnknownDriver { .. }]
    ));
    Ok(())
}

#[test]
fn comm_loss_marks_every_driver_tag_bad_and_seals_a_record() -> TestResult {
    let mut e = engine("full")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    let out = e.step(
        2_000,
        vec![EngineInput::CommLost {
            driver_id: DRIVER.to_owned(),
        }],
    );
    for tag in [LEVEL, VALVE, PUMP, FLOW] {
        assert_eq!(
            e.cvt().get(TagId(tag)).map(|s| s.quality),
            Some(Quality::BadCommFailure),
            "tag {tag}"
        );
    }
    assert_eq!(out.cvt_deltas.len(), 4);
    let types = event_types(&out);
    let lost = types.iter().position(|t| *t == "comm.lost");
    let quality = types.iter().position(|t| *t == "alarm.quality");
    assert!(lost.is_some() && lost < quality);
    assert!(types.contains(&"security.plc_comms_loss"));
    assert!(types.contains(&"alarm.quality"));
    assert!(
        out.conditions
            .iter()
            .any(|c| c.code == SCADA_COMM_LOSS && c.active)
    );
    assert!(
        out.siem
            .iter()
            .any(|ev| ev.kind == SecurityEventKind::PlcCommsLoss)
    );
    // A repeated loss is idempotent; readings restore and audit the recovery.
    let again = e.step(
        2_100,
        vec![EngineInput::CommLost {
            driver_id: DRIVER.to_owned(),
        }],
    );
    assert!(!event_types(&again).contains(&"comm.lost"));
    assert!(again.cvt_deltas.is_empty());
    let back = e.step(2_200, vec![level(2.5, 2_200)]);
    assert!(event_types(&back).contains(&"comm.restored"));
    assert!(
        back.conditions
            .iter()
            .any(|c| c.code == SCADA_COMM_LOSS && !c.active)
    );
    Ok(())
}

#[test]
fn tick_marks_expired_samples_stale_once() -> TestResult {
    let mut e = engine("full")?;
    e.step(1_000, vec![level(2.0, 1_000)]);
    assert!(e.step(2_000, vec![EngineInput::Tick]).cvt_deltas.is_empty());
    let out = e.step(2_001, vec![EngineInput::Tick]);
    assert_eq!(out.cvt_deltas.len(), 1);
    assert_eq!(
        e.cvt().get(TagId(LEVEL)).map(|s| s.quality),
        Some(Quality::Stale)
    );
    assert!(event_types(&out).contains(&"alarm.quality"));
    assert!(e.step(2_500, vec![EngineInput::Tick]).cvt_deltas.is_empty());
    Ok(())
}
