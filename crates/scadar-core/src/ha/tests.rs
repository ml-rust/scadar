use super::*;
use crate::auth::{AuthConfig, CredentialStore, LoginChannel, PasswordHasherPolicy, Role};
use crate::error::{CoreError, CoreResult};

fn node_config(node_id: &str) -> HaConfig {
    HaConfig {
        node_id: node_id.to_owned(),
        ..HaConfig::default()
    }
}

fn test_auth_store() -> CoreResult<CredentialStore> {
    let mut store = CredentialStore::new(AuthConfig {
        hasher: PasswordHasherPolicy::insecure_for_tests(),
        ..AuthConfig::default()
    })?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "op-pass-123",
        b"salt-op-00000001",
    )?;
    store.upsert_user(
        "eng.tariq",
        Role::Engineer,
        "eng-pass-456",
        b"salt-eng-0000001",
    )?;
    Ok(store)
}

#[test]
fn config_validation_rejects_invalid_bounds() {
    assert!(matches!(
        HaConfig {
            node_id: "   ".to_owned(),
            ..HaConfig::default()
        }
        .validate(),
        Err(CoreError::InvalidHaConfig { .. })
    ));
    assert!(matches!(
        HaConfig {
            lease_duration_ms: 0,
            ..HaConfig::default()
        }
        .validate(),
        Err(CoreError::InvalidHaConfig { .. })
    ));
    assert!(matches!(
        HaConfig {
            clock_skew_margin_ms: -1,
            ..HaConfig::default()
        }
        .validate(),
        Err(CoreError::InvalidHaConfig { .. })
    ));
    assert!(matches!(
        HaConfig {
            min_plc_reachability_pct: 0,
            ..HaConfig::default()
        }
        .validate(),
        Err(CoreError::InvalidHaConfig { .. })
    ));
    assert!(matches!(
        HaConfig {
            min_plc_reachability_pct: 101,
            ..HaConfig::default()
        }
        .validate(),
        Err(CoreError::InvalidHaConfig { .. })
    ));
}

#[test]
fn standby_promotes_after_lease_plus_skew_and_rejects_during_skew_window() -> CoreResult<()> {
    let mut node_b = HaController::new(node_config("node-b"))?;
    assert_eq!(node_b.role(), HaRole::Standby);
    assert_eq!(node_b.term(), 0);
    assert!(!node_b.can_open_plc_write_socket(10_000));
    assert!(node_b.fencing_token().is_none());

    node_b.update_connectivity(4, 4, true, 10_000)?;
    node_b.observe_peer_lease("node-a", 1, 20_000, 10_500)?;
    assert_eq!(node_b.term(), 1);

    // Even after peer lease expires at 20_000, clock-skew margin (1_500) keeps promotion blocked.
    let during_skew = node_b.promote(21_499);
    assert!(matches!(
        during_skew,
        Err(CoreError::LeaseNotExpired {
            safe_promote_at_ms: 21_500,
            now_ms: 21_499,
        })
    ));
    assert_eq!(node_b.role(), HaRole::Standby);
    assert!(!node_b.can_open_plc_write_socket(21_499));

    // Exactly at lease + skew (21_500), promotion succeeds and bumps term to 2.
    let promoted = node_b.promote(21_500)?;
    assert_eq!(promoted.kind, HaTransitionKind::Promote);
    assert_eq!(promoted.audit.event_type(), "ha.promote");
    assert_eq!(promoted.from_role, HaRole::Standby);
    assert_eq!(promoted.to_role, HaRole::Active);
    assert_eq!(promoted.term, 2);
    assert_eq!(node_b.role(), HaRole::Active);
    assert_eq!(node_b.term(), 2);
    assert!(node_b.can_open_plc_write_socket(21_500));
    assert!(node_b.can_open_plc_write_socket(31_499));
    // Lease expires at 21_500 + 10_000 = 31_500; write socket closes strictly at expiry.
    assert!(!node_b.can_open_plc_write_socket(31_500));

    // Tick at expiry demotes Active -> Standby.
    let demoted = node_b.tick(31_500)?.ok_or(CoreError::InvalidHaTransition {
        role: "active",
        action: "expected_demote",
    })?;
    assert_eq!(demoted.kind, HaTransitionKind::Demote);
    assert_eq!(demoted.audit.event_type(), "ha.demote");
    assert_eq!(node_b.role(), HaRole::Standby);
    assert!(!node_b.can_open_plc_write_socket(31_500));
    Ok(())
}

#[test]
fn witness_quorum_gates_promotion_when_required() -> CoreResult<()> {
    let mut node = HaController::new(node_config("node-w"))?;
    node.update_connectivity(4, 4, false, 1_000)?;

    let blocked = node.promote(1_000);
    assert!(matches!(
        blocked,
        Err(CoreError::WitnessQuorumUnavailable { .. })
    ));
    assert_eq!(node.role(), HaRole::Standby);

    node.update_connectivity(4, 4, true, 2_000)?;
    let promoted = node.promote(2_000)?;
    assert_eq!(promoted.kind, HaTransitionKind::Promote);
    assert_eq!(node.role(), HaRole::Active);

    // With require_witness = false, promotion succeeds even when witness_reachable = false.
    let mut no_witness_node = HaController::new(HaConfig {
        node_id: "node-no-witness".to_owned(),
        require_witness: false,
        ..HaConfig::default()
    })?;
    no_witness_node.update_connectivity(2, 4, false, 1_000)?;
    let ok = no_witness_node.promote(1_000)?;
    assert_eq!(ok.term, 1);
    Ok(())
}

#[test]
fn deaf_leader_integer_math_triggers_transfer_leadership() -> CoreResult<()> {
    let mut node = HaController::new(node_config("node-a"))?;
    node.update_connectivity(3, 3, true, 1_000)?;
    node.promote(1_000)?;
    assert_eq!(node.role(), HaRole::Active);

    // Renew succeeds while Active and healthy.
    let renewed = node.renew_lease(2_000)?;
    assert_eq!(renewed.kind, HaTransitionKind::RenewLease);
    assert_eq!(renewed.audit.event_type(), "ha.renew_lease");

    // 2 of 3 PLCs (66%) stays >= 50%: remain Active.
    assert!(node.update_connectivity(2, 3, true, 3_000)?.is_none());
    assert_eq!(node.role(), HaRole::Active);

    // 1 of 3 PLCs (33%) < 50% (1*100 < 3*50): deaf leader yields leadership to Standby.
    let transfer =
        node.update_connectivity(1, 3, true, 4_000)?
            .ok_or(CoreError::InvalidHaTransition {
                role: "active",
                action: "expected_transfer_leadership",
            })?;
    assert_eq!(transfer.kind, HaTransitionKind::TransferLeadership);
    assert_eq!(transfer.audit.event_type(), "ha.transfer_leadership");
    assert_eq!(transfer.from_role, HaRole::Active);
    assert_eq!(transfer.to_role, HaRole::Standby);
    assert_eq!(node.role(), HaRole::Standby);
    assert!(!node.can_open_plc_write_socket(4_000));

    // Attempting to promote while reachability stays 1/3 fails after lease+skew.
    let insufficient = node.promote(14_000);
    assert!(matches!(
        insufficient,
        Err(CoreError::InsufficientPlcReachability {
            reachable_plcs: 1,
            total_plcs: 3,
            min_pct: 50,
        })
    ));
    Ok(())
}

#[test]
fn higher_term_peer_lease_fences_active_node_until_cleared() -> CoreResult<()> {
    let mut node_a = HaController::new(node_config("node-a"))?;
    node_a.update_connectivity(4, 4, true, 1_000)?;
    node_a.promote(1_000)?;
    assert_eq!(node_a.term(), 1);
    assert!(node_a.can_open_plc_write_socket(1_500));

    let fence_tx = node_a
        .observe_peer_lease("node-b", 2, 25_000, 2_000)?
        .ok_or(CoreError::InvalidHaTransition {
            role: "active",
            action: "expected_fence",
        })?;
    assert_eq!(fence_tx.kind, HaTransitionKind::Fence);
    assert_eq!(fence_tx.audit.event_type(), "ha.fence");
    assert_eq!(fence_tx.from_role, HaRole::Active);
    assert_eq!(fence_tx.to_role, HaRole::Fenced);
    assert!(node_a.is_fenced());
    assert_eq!(node_a.role(), HaRole::Fenced);
    assert_eq!(node_a.term(), 2);
    assert!(!node_a.can_open_plc_write_socket(2_000));
    assert!(node_a.fencing_token().is_none());

    // Fenced node cannot promote or renew until fence is explicitly cleared.
    assert!(matches!(
        node_a.promote(30_000),
        Err(CoreError::HaNodeFenced { .. })
    ));
    assert!(matches!(
        node_a.renew_lease(30_000),
        Err(CoreError::HaNodeFenced { .. })
    ));

    let cleared = node_a.clear_fence(30_000, "peer term settled")?;
    assert_eq!(cleared.kind, HaTransitionKind::ClearFence);
    assert_eq!(cleared.audit.event_type(), "ha.clear_fence");
    assert_eq!(cleared.from_role, HaRole::Fenced);
    assert_eq!(cleared.to_role, HaRole::Standby);
    assert!(!node_a.is_fenced());
    assert_eq!(node_a.role(), HaRole::Standby);

    let re_promoted = node_a.promote(30_000)?;
    assert_eq!(re_promoted.term, 3);
    assert_eq!(node_a.role(), HaRole::Active);
    Ok(())
}

#[test]
fn force_promote_enforces_rbac_edit_config_and_records_actor_reason() -> CoreResult<()> {
    let mut store = test_auth_store()?;
    let mut op_session =
        store.authenticate("op.amina", "op-pass-123", LoginChannel::LocalConsole, 1_000)?;
    let mut eng_session = store.authenticate(
        "eng.tariq",
        "eng-pass-456",
        LoginChannel::LocalConsole,
        1_000,
    )?;

    let mut node = HaController::new(node_config("node-b"))?;
    node.observe_peer_lease("node-a", 1, 50_000, 1_500)?;

    // Operator lacks Permission::EditConfig and must be denied.
    let denied = node.force_promote(&mut op_session, "Emergency failover", 2_000);
    assert!(matches!(
        denied,
        Err(CoreError::PermissionDenied {
            role: "operator",
            permission: "edit_config",
            ..
        })
    ));
    assert_eq!(node.role(), HaRole::Standby);

    // Engineer holds Permission::EditConfig and overrides lease+skew + witness gates.
    let forced = node.force_promote(
        &mut eng_session,
        "Primary fiber severed; manual operator verification complete",
        2_000,
    )?;
    assert_eq!(forced.kind, HaTransitionKind::ForcePromote);
    assert_eq!(forced.audit.event_type(), "ha.force_promote");
    assert_eq!(forced.term, 2);
    assert_eq!(forced.audit.actor.as_deref(), Some("eng.tariq"));
    assert_eq!(
        forced.audit.reason,
        "Primary fiber severed; manual operator verification complete"
    );
    assert!(node.can_open_plc_write_socket(2_000));
    Ok(())
}

#[test]
fn fencing_guard_rejects_stale_tokens_and_advances_monotonically() -> CoreResult<()> {
    let mut guard = FencingGuard::new();
    assert_eq!(guard.highest_seen_term(), 0);
    guard.observe_term(3);
    assert!(matches!(
        guard.check_write(2),
        Err(CoreError::StaleFencingToken {
            token_term: 2,
            highest_seen_term: 3
        })
    ));
    guard.check_write(4)?;
    assert_eq!(guard.highest_seen_term(), 3);
    let mut guard = FencingGuard::new();

    guard.validate_write(1)?;
    assert_eq!(guard.highest_seen_term(), 1);
    guard.validate_write(1)?;

    guard.validate_write(2)?;
    assert_eq!(guard.highest_seen_term(), 2);

    let stale = guard.validate_write(1);
    assert!(matches!(
        stale,
        Err(CoreError::StaleFencingToken {
            token_term: 1,
            highest_seen_term: 2,
        })
    ));

    guard.observe_term(5);
    assert_eq!(guard.highest_seen_term(), 5);
    assert!(matches!(
        guard.validate_write(4),
        Err(CoreError::StaleFencingToken {
            token_term: 4,
            highest_seen_term: 5,
        })
    ));
    guard.validate_write(5)?;
    Ok(())
}

#[test]
fn ha_audit_payload_canonical_json_is_deterministic() -> CoreResult<()> {
    let mut store_a = test_auth_store()?;
    let mut store_b = test_auth_store()?;
    let mut eng_a = store_a.authenticate(
        "eng.tariq",
        "eng-pass-456",
        LoginChannel::LocalConsole,
        1_000,
    )?;
    let mut eng_b = store_b.authenticate(
        "eng.tariq",
        "eng-pass-456",
        LoginChannel::LocalConsole,
        1_000,
    )?;

    let mut node_a = HaController::new(node_config("node-det"))?;
    let mut node_b = HaController::new(node_config("node-det"))?;
    let tx_a = node_a.force_promote(&mut eng_a, "Planned cutover", 5_000)?;
    let tx_b = node_b.force_promote(&mut eng_b, "Planned cutover", 5_000)?;

    let json_a = tx_a.audit.to_canonical_json()?;
    let json_b = tx_b.audit.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\"actor\":\"eng.tariq\""));
    assert!(json_a.contains("\"reason\":\"Planned cutover\""));
    Ok(())
}
