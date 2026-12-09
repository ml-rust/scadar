use super::*;
use crate::error::{CoreError, CoreResult};
use crate::vtq::{TagId, TagValue};
use crate::write_policy::WritePolicy;

#[test]
fn select_then_operate_releases_lock_and_emits_audit() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig::default())?;
    let select_audit = gate.select(
        TagId(101),
        "cmd-001",
        TagValue::Bool(true),
        "op.amina",
        "START_CLARIFIER_PUMP",
        1_000,
    )?;
    assert_eq!(select_audit.event_type(), "sbo.select");
    assert_eq!(gate.in_flight().len(), 1);

    let receipt = gate.operate(TagId(101), "cmd-001", "op.amina", 6_000)?;
    assert_eq!(receipt.command_id, "cmd-001");
    assert_eq!(receipt.operated_at_ms, 6_000);
    assert_eq!(receipt.audit.event_type(), "sbo.operate");
    assert!(gate.in_flight().is_empty());
    Ok(())
}

#[test]
fn four_eyes_requires_distinct_approver_and_blocks_duplicate() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig {
        ttl_ms: 5_000,
        require_second_approver: true,
    })?;
    gate.select(
        TagId(202),
        "cmd-4eyes",
        TagValue::Float(42.5),
        "op.amina",
        "SETPOINT_DOSE",
        10_000,
    )?;

    // Cannot operate before approval.
    let missing = gate.operate(TagId(202), "cmd-4eyes", "op.amina", 10_500);
    assert!(matches!(
        missing,
        Err(CoreError::SboApprovalRequired { .. })
    ));

    // Requester cannot self-approve.
    let same_op = gate.approve(TagId(202), "cmd-4eyes", "op.amina", 11_000);
    assert!(matches!(
        same_op,
        Err(CoreError::SboSameOperatorApproval { .. })
    ));

    // Second distinct operator approves.
    let approve_audit = gate.approve(TagId(202), "cmd-4eyes", "sup.tariq", 11_500)?;
    assert_eq!(approve_audit.event_type(), "sbo.approve");
    assert_eq!(approve_audit.approver.as_deref(), Some("sup.tariq"));

    // Duplicate approval is rejected.
    let dup = gate.approve(TagId(202), "cmd-4eyes", "sup.zara", 12_000);
    assert!(matches!(dup, Err(CoreError::SboDuplicateApproval { .. })));

    // Requester can now operate; wrong operator is rejected first if tried.
    let wrong_op = gate.operate(TagId(202), "cmd-4eyes", "sup.tariq", 12_500);
    assert!(matches!(
        wrong_op,
        Err(CoreError::SboOperatorMismatch { .. })
    ));

    let receipt = gate.operate(TagId(202), "cmd-4eyes", "op.amina", 13_000)?;
    assert_eq!(receipt.approver.as_deref(), Some("sup.tariq"));
    assert!(gate.in_flight().is_empty());
    Ok(())
}

#[test]
fn ttl_expiry_blocks_operate_and_allows_auto_evict_or_purge() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig {
        ttl_ms: 2_000,
        require_second_approver: false,
    })?;
    gate.select(
        TagId(10),
        "cmd-a",
        TagValue::Int(1),
        "op.amina",
        "VALVE_OPEN",
        1_000,
    )?;

    // Operate past expires_at_ms (3_000) fails with SboExpired.
    let expired = gate.operate(TagId(10), "cmd-a", "op.amina", 3_001);
    assert!(matches!(
        expired,
        Err(CoreError::SboExpired {
            tag_id: 10,
            expires_at_ms: 3_000,
            now_ms: 3_001,
            ..
        })
    ));

    // Selecting a new command on the same tag auto-evicts the expired lock.
    gate.select(
        TagId(10),
        "cmd-b",
        TagValue::Int(2),
        "op.tariq",
        "VALVE_CLOSE",
        3_001,
    )?;
    assert_eq!(
        gate.reservation(TagId(10)).map(|r| r.command_id.as_str()),
        Some("cmd-b")
    );

    // Selecting another tag and purging expired emits deterministic sbo.expire payloads.
    gate.select(
        TagId(5),
        "cmd-c",
        TagValue::Bool(false),
        "op.amina",
        "RESET",
        3_500,
    )?;
    let purged = gate.purge_expired(6_000);
    assert_eq!(purged.len(), 2);
    assert_eq!(purged.first().map(|p| p.tag_id), Some(TagId(5)));
    assert_eq!(purged.get(1).map(|p| p.tag_id), Some(TagId(10)));
    assert_eq!(
        purged.first().map(SboAuditPayload::event_type),
        Some("sbo.expire")
    );
    assert!(gate.in_flight().is_empty());
    Ok(())
}

#[test]
fn rejects_clock_regression_lock_conflict_nan_and_invalid_config() -> CoreResult<()> {
    assert!(matches!(
        SboGate::new(SboConfig {
            ttl_ms: 0,
            require_second_approver: false,
        }),
        Err(CoreError::InvalidSboTtl { ttl_ms: 0, .. })
    ));

    let mut gate = SboGate::new(SboConfig::default())?;
    let nan_err = gate.select(
        TagId(1),
        "cmd-nan",
        TagValue::Float(f64::NAN),
        "op.amina",
        "BAD_VALUE",
        1_000,
    );
    assert!(matches!(
        nan_err,
        Err(CoreError::NonFiniteValue { tag_id: 1 })
    ));

    let empty_reason = gate.select(
        TagId(1),
        "cmd-empty",
        TagValue::Bool(true),
        "op.amina",
        "   ",
        1_000,
    );
    assert!(matches!(
        empty_reason,
        Err(CoreError::EmptyField {
            field: "reason_code"
        })
    ));

    gate.select(
        TagId(1),
        "cmd-1",
        TagValue::Bool(true),
        "op.amina",
        "OPEN",
        5_000,
    )?;

    // Single-in-flight lock conflict on same tag.
    let conflict = gate.select(
        TagId(1),
        "cmd-2",
        TagValue::Bool(false),
        "op.tariq",
        "CLOSE",
        6_000,
    );
    assert!(matches!(conflict, Err(CoreError::SboLockActive { .. })));

    // Clock regression on operate is rejected.
    let regressive = gate.operate(TagId(1), "cmd-1", "op.amina", 4_999);
    assert!(matches!(
        regressive,
        Err(CoreError::NonMonotonicTimestamp {
            previous_ms: 5_000,
            found_ms: 4_999,
        })
    ));

    // Cancel clears lock and emits sbo.cancel.
    let cancelled = gate.cancel(TagId(1), "cmd-1", "sup.tariq", "ABORT_TEST", 5_500)?;
    assert_eq!(cancelled.event_type(), "sbo.cancel");
    assert!(gate.in_flight().is_empty());
    Ok(())
}

#[test]
fn canonical_json_is_deterministic() -> CoreResult<()> {
    let mut gate_a = SboGate::new(SboConfig::default())?;
    let mut gate_b = SboGate::new(SboConfig::default())?;

    let audit_a = gate_a.select(
        TagId(99),
        "cmd-det",
        TagValue::Float(12.25),
        "op.amina",
        "DOSE_TRIM",
        100_000,
    )?;
    let audit_b = gate_b.select(
        TagId(99),
        "cmd-det",
        TagValue::Float(12.25),
        "op.amina",
        "DOSE_TRIM",
        100_000,
    )?;

    let json_a = audit_a.to_canonical_json()?;
    let json_b = audit_b.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\"action\":\"select\""));
    Ok(())
}

#[test]
fn ttl_cap_accepts_bounds_and_rejects_out_of_range() -> CoreResult<()> {
    for ttl_ms in [1, MAX_SBO_TTL_MS] {
        SboGate::new(SboConfig {
            ttl_ms,
            require_second_approver: false,
        })?;
    }
    for ttl_ms in [MAX_SBO_TTL_MS + 1, -1, 0, i64::MAX] {
        let result = SboConfig {
            ttl_ms,
            require_second_approver: false,
        }
        .validate();
        assert!(matches!(
            result,
            Err(CoreError::InvalidSboTtl { ttl_ms: t, max_ms: MAX_SBO_TTL_MS }) if t == ttl_ms
        ));
    }
    Ok(())
}

#[test]
fn operate_at_exact_expiry_succeeds_and_one_ms_later_expires() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig::default())?;
    gate.select(
        TagId(1),
        "cmd-a",
        TagValue::Bool(true),
        "op.amina",
        "OPEN",
        1_000,
    )?;
    let receipt = gate.operate(TagId(1), "cmd-a", "op.amina", 1_000 + MAX_SBO_TTL_MS)?;
    assert_eq!(receipt.operated_at_ms, 6_000);

    gate.select(
        TagId(1),
        "cmd-b",
        TagValue::Bool(false),
        "op.amina",
        "CLOSE",
        10_000,
    )?;
    let late = gate.operate(TagId(1), "cmd-b", "op.amina", 10_000 + MAX_SBO_TTL_MS + 1);
    assert!(matches!(late, Err(CoreError::SboExpired { .. })));
    Ok(())
}

fn request(tag: u32, command_id: &str, policy: WritePolicy, now_ms: i64) -> SboSelect {
    SboSelect {
        tag_id: TagId(tag),
        command_id: command_id.to_owned(),
        target_value: TagValue::Bool(true),
        operator: "op.amina".to_owned(),
        reason_code: "START".to_owned(),
        policy,
        now_ms,
    }
}

#[test]
fn per_tag_four_eyes_only_applies_to_its_reservation() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig::default())?;
    let audit = gate.select_with_policy(request(1, "cmd-4e", WritePolicy::SboFourEyes, 1_000))?;
    assert!(audit.four_eyes);
    gate.select_with_policy(request(2, "cmd-plain", WritePolicy::Sbo, 1_000))?;

    let blocked = gate.operate(TagId(1), "cmd-4e", "op.amina", 1_500);
    assert!(matches!(
        blocked,
        Err(CoreError::SboApprovalRequired { tag_id: 1, .. })
    ));
    let plain = gate.operate(TagId(2), "cmd-plain", "op.amina", 1_500)?;
    assert!(!plain.audit.four_eyes);

    gate.approve(TagId(1), "cmd-4e", "sup.tariq", 2_000)?;
    let receipt = gate.operate(TagId(1), "cmd-4e", "op.amina", 2_500)?;
    assert!(receipt.audit.four_eyes);
    assert_eq!(receipt.approver.as_deref(), Some("sup.tariq"));
    Ok(())
}

#[test]
fn select_with_single_policy_is_rejected() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig::default())?;
    let result = gate.select_with_policy(request(3, "cmd-s", WritePolicy::Single, 1_000));
    assert!(matches!(
        result,
        Err(CoreError::WritePolicyMismatch {
            tag_id: 3,
            policy: "single"
        })
    ));
    assert!(gate.in_flight().is_empty());
    Ok(())
}

#[test]
fn legacy_payload_without_four_eyes_deserializes() -> CoreResult<()> {
    let json = r#"{"action":"select","tag_id":1,"command_id":"c","target_value":{"kind":"Bool","value":true},
        "operator":"op","requester":"op","approver":null,"reason_code":"R",
        "timestamp_ms":1,"expires_at_ms":2}"#;
    let payload: SboAuditPayload =
        serde_json::from_str(json).map_err(|e| CoreError::Serialization(e.to_string()))?;
    assert!(!payload.four_eyes);
    let back = payload.to_canonical_json()?;
    assert!(back.contains("\"four_eyes\":false"));
    Ok(())
}

#[test]
fn cancel_all_clears_every_reservation_in_tag_order() -> CoreResult<()> {
    let mut gate = SboGate::new(SboConfig::default())?;
    for (tag, cmd) in [(7_u32, "c7"), (3, "c3")] {
        gate.select(
            TagId(tag),
            cmd,
            TagValue::Bool(true),
            "op.amina",
            "START",
            1_000,
        )?;
    }
    let cancelled = gate.cancel_all("SHUTDOWN", 2_000);
    let tags: Vec<u32> = cancelled.iter().map(|p| p.tag_id.0).collect();
    assert_eq!(tags, vec![3, 7]);
    assert!(cancelled.iter().all(|p| p.event_type() == "sbo.cancel"
        && p.operator == "system"
        && p.requester == "op.amina"
        && p.reason_code == "SHUTDOWN"
        && p.timestamp_ms == 2_000));
    assert!(gate.in_flight().is_empty());
    assert!(gate.cancel_all("SHUTDOWN", 2_001).is_empty());
    Ok(())
}
