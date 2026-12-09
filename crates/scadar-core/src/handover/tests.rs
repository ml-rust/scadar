use super::*;
use crate::alarm::{AlarmEvent, AlarmMachine};
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

#[test]
fn alarm_snapshot_captures_states_and_rejects_duplicates() -> CoreResult<()> {
    let mut m1 = AlarmMachine::new(TagId(20));
    m1.apply(AlarmEvent::Activate, 1_000)?;

    let mut m2 = AlarmMachine::new(TagId(10));
    m2.shelve(1_100, 60_000, "test", "op")?;

    let m3 = AlarmMachine::new(TagId(30));

    let summary = AlarmSnapshotSummary::from_machines([&m1, &m2, &m3])?;
    assert_eq!(summary.total_tags, 3);
    assert_eq!(summary.unack_active_count, 1);
    assert_eq!(summary.shelved_count, 1);
    assert_eq!(summary.normal_count, 1);
    let ordered_ids: Vec<TagId> = summary.entries.keys().copied().collect();
    assert_eq!(ordered_ids, vec![TagId(10), TagId(20), TagId(30)]);

    let dup = AlarmSnapshotSummary::from_machines([&m1, &m1]);
    assert!(matches!(dup, Err(CoreError::DuplicateTagId { id: 20 })));
    Ok(())
}

#[test]
fn bypass_validation_rejects_empty_fields_and_inverted_time_range() -> CoreResult<()> {
    assert!(matches!(
        BypassRecord::new(
            TagId(1),
            BypassKind::Interlock,
            "   ",
            "sup.tariq",
            1_000,
            None,
            None,
        ),
        Err(CoreError::EmptyField { field: "reason" })
    ));
    assert!(matches!(
        BypassRecord::new(
            TagId(1),
            BypassKind::Interlock,
            "Pump seal inspection",
            "",
            1_000,
            None,
            None,
        ),
        Err(CoreError::EmptyField {
            field: "authorized_by"
        })
    ));
    assert!(matches!(
        BypassRecord::new(
            TagId(1),
            BypassKind::Maintenance,
            "Valve actuator swap",
            "sup.tariq",
            5_000,
            Some(4_000),
            None,
        ),
        Err(CoreError::InvalidTimeRange {
            start_ms: 5_000,
            end_ms: 4_000,
        })
    ));

    let valid = BypassRecord::new(
        TagId(1),
        BypassKind::SensorOverride,
        "Calibration check",
        "sup.tariq",
        5_000,
        Some(9_000),
        Some("WO-2026-44".to_owned()),
    )?;
    assert_eq!(valid.kind.as_str(), "sensor_override");
    Ok(())
}

#[test]
fn handover_signoff_guards_unsealed_rejection_and_logbook_lifecycle() -> CoreResult<()> {
    let m1 = AlarmMachine::new(TagId(1));
    let snapshot = AlarmSnapshotSummary::from_machines([&m1])?;
    let bypass = BypassRecord::new(
        TagId(1),
        BypassKind::Alarm,
        "Sensor cleaning",
        "sup.tariq",
        10_000,
        Some(20_000),
        None,
    )?;
    let outgoing = OperatorSignOff::new("op.amina", 28_800_000)?.with_notes("Night shift ok");

    let handover = ShiftHandover::create(
        "shift-2026-12-09-night",
        0,
        28_800_000,
        snapshot,
        vec![bypass],
        "Clarifier #2 bypass active until maintenance window.",
        outgoing,
    )?;
    assert_eq!(handover.event_type(), "shift.handover");

    // Unsealed handover cannot be serialized to canonical JSON.
    assert!(matches!(
        handover.to_canonical_json(),
        Err(CoreError::HandoverNotSigned { .. })
    ));

    let mut logbook = ShiftLogbook::new();
    logbook.record_outgoing(handover.clone())?;
    assert_eq!(logbook.len(), 1);

    // Duplicate handover id is rejected.
    assert!(matches!(
        logbook.record_outgoing(handover),
        Err(CoreError::DuplicateHandoverId { .. })
    ));

    // Same operator cannot sign incoming handover.
    let same_op = OperatorSignOff::new("op.amina", 28_805_000)?;
    assert!(matches!(
        logbook.sign_incoming("shift-2026-12-09-night", same_op),
        Err(CoreError::SameOperatorHandover { .. })
    ));

    // Distinct incoming operator signs and seals the handover.
    let incoming = OperatorSignOff::new("op.yusuf", 28_810_000)?.with_notes("Accepted");
    let sealed = logbook.sign_incoming("shift-2026-12-09-night", incoming)?;
    assert!(sealed.incoming_signoff.is_some());
    let json = sealed.to_canonical_json()?;
    assert!(json.contains("\"handover_id\":\"shift-2026-12-09-night\""));

    // Second incoming sign-off is rejected.
    let extra = OperatorSignOff::new("op.zara", 28_820_000)?;
    assert!(matches!(
        logbook.sign_incoming("shift-2026-12-09-night", extra),
        Err(CoreError::HandoverAlreadySigned { .. })
    ));
    Ok(())
}

#[test]
fn canonical_json_is_invariant_to_input_ordering() -> CoreResult<()> {
    let mut m1 = AlarmMachine::new(TagId(1));
    m1.apply(AlarmEvent::Activate, 100)?;
    let m2 = AlarmMachine::new(TagId(2));

    let b1 = BypassRecord::new(
        TagId(1),
        BypassKind::Interlock,
        "Flow switch test",
        "sup.tariq",
        1_000,
        None,
        None,
    )?;
    let b2 = BypassRecord::new(
        TagId(2),
        BypassKind::Maintenance,
        "Valve stroke check",
        "sup.tariq",
        2_000,
        None,
        None,
    )?;

    let mut h1 = ShiftHandover::create(
        "shift-det-01",
        0,
        10_000,
        AlarmSnapshotSummary::from_machines([&m1, &m2])?,
        vec![b1.clone(), b2.clone()],
        "All nominal",
        OperatorSignOff::new("op.amina", 10_000)?,
    )?;
    h1.accept_incoming(OperatorSignOff::new("op.yusuf", 10_100)?)?;

    let mut h2 = ShiftHandover::create(
        "shift-det-01",
        0,
        10_000,
        AlarmSnapshotSummary::from_machines([&m2, &m1])?,
        vec![b2, b1],
        "All nominal",
        OperatorSignOff::new("op.amina", 10_000)?,
    )?;
    h2.accept_incoming(OperatorSignOff::new("op.yusuf", 10_100)?)?;

    assert_eq!(h1.to_canonical_json()?, h2.to_canonical_json()?);
    Ok(())
}
