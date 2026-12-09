use super::*;
use crate::auth::{
    AuthConfig, AuthSession, CredentialStore, LoginChannel, PasswordHasherPolicy, Role,
};
use crate::error::{CoreError, CoreResult};
use crate::ha::{FencingGuard, FencingToken};
use crate::quality::Quality;
use crate::sbo::{SboConfig, SboGate};
use crate::vtq::{TagId, TagValue};
use crate::watchdog::ControlMode;
use crate::write_policy::WritePolicy;

fn store() -> CoreResult<CredentialStore> {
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
        "sup.tariq",
        Role::Operator,
        "sup-pass-456",
        b"salt-sup-0000001",
    )?;
    store.upsert_user(
        "view.zara",
        Role::Viewer,
        "view-pass-789",
        b"salt-view-000001",
    )?;
    store.upsert_user(
        "eng.lee",
        Role::Engineer,
        "eng-pass-000",
        b"salt-eng-0000001",
    )?;
    Ok(store)
}

fn login(store: &mut CredentialStore, user: &str, password: &str) -> CoreResult<AuthSession> {
    store.authenticate(user, password, LoginChannel::LocalConsole, 0)
}

fn operator(store: &mut CredentialStore) -> CoreResult<AuthSession> {
    login(store, "op.amina", "op-pass-123")
}

fn ctx(
    tag: u32,
    policy: WritePolicy,
    command_id: &'static str,
    now_ms: i64,
) -> WriteContext<'static> {
    WriteContext {
        tag_id: TagId(tag),
        policy,
        command_id,
        target_value: TagValue::Bool(true),
        reason_code: "START_PUMP",
        now_ms,
        control_mode: ControlMode::Remote,
        plc_quality: Quality::Good,
    }
}

fn leader(term: u64) -> HaView {
    HaView {
        can_write: true,
        token: Some(FencingToken {
            term,
            leader_id: "node-a".to_owned(),
        }),
    }
}

#[test]
fn single_write_needs_operate_control() -> CoreResult<()> {
    let mut store = store()?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let write = ctx(1, WritePolicy::Single, "cmd-1", 1_000);

    let mut viewer = login(&mut store, "view.zara", "view-pass-789")?;
    let denied = WriteAuthorizer::authorize(&write, &mut viewer, &mut sbo, &leader(1), &mut fence);
    assert!(matches!(denied, Err(CoreError::PermissionDenied { .. })));
    assert_eq!(fence.highest_seen_term(), 0);

    let mut session = operator(&mut store)?;
    let grant = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &leader(1), &mut fence)?;
    assert_eq!(grant.policy, WritePolicy::Single);
    assert_eq!(grant.fencing_term, 1);
    assert!(grant.receipt.is_none());
    assert_eq!(grant.audit.event_type(), "sbo.direct_write");
    assert_eq!(grant.audit.operator, "op.amina");
    assert_eq!(fence.highest_seen_term(), 1);
    assert!(sbo.in_flight().is_empty());
    Ok(())
}

#[test]
fn sbo_write_needs_prior_select() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);

    let write = ctx(2, WritePolicy::Sbo, "cmd-2", 1_000);
    let missing = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
    assert!(matches!(missing, Err(CoreError::SboNotFound { tag_id: 2 })));

    let select = WriteAuthorizer::select(&write, &mut session, &mut sbo, &ha, &fence)?;
    assert_eq!(select.event_type(), "sbo.select");
    assert_eq!(select.requester, "op.amina");

    let grant = WriteAuthorizer::authorize(
        &ctx(2, WritePolicy::Sbo, "cmd-2", 2_000),
        &mut session,
        &mut sbo,
        &ha,
        &mut fence,
    )?;
    assert_eq!(grant.audit.event_type(), "sbo.operate");
    assert!(grant.receipt.is_some());
    assert!(sbo.in_flight().is_empty());
    assert_eq!(fence.highest_seen_term(), 1);
    Ok(())
}

#[test]
fn sbo_write_value_must_match_selection() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);
    WriteAuthorizer::select(
        &ctx(3, WritePolicy::Sbo, "cmd-3", 1_000),
        &mut session,
        &mut sbo,
        &ha,
        &fence,
    )?;

    let mut write = ctx(3, WritePolicy::Sbo, "cmd-3", 1_500);
    write.target_value = TagValue::Bool(false);
    let result = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
    assert!(matches!(
        result,
        Err(CoreError::SboValueMismatch { tag_id: 3 })
    ));
    assert!(sbo.reservation(TagId(3)).is_some());
    assert_eq!(fence.highest_seen_term(), 0);
    Ok(())
}

#[test]
fn four_eyes_needs_distinct_approver_with_permission() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sup = login(&mut store, "sup.tariq", "sup-pass-456")?;
    let mut eng = login(&mut store, "eng.lee", "eng-pass-000")?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);
    let write = ctx(4, WritePolicy::SboFourEyes, "cmd-4", 1_000);

    let select = WriteAuthorizer::select(&write, &mut session, &mut sbo, &ha, &fence)?;
    assert!(select.four_eyes);

    let blocked = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
    assert!(matches!(
        blocked,
        Err(CoreError::SboApprovalRequired { tag_id: 4, .. })
    ));
    assert!(sbo.reservation(TagId(4)).is_some());
    assert_eq!(fence.highest_seen_term(), 0);

    let own = WriteAuthorizer::approve(TagId(4), "cmd-4", 1_100, &mut session, &mut sbo);
    assert!(matches!(
        own,
        Err(CoreError::SboSameOperatorApproval { .. })
    ));
    let no_perm = WriteAuthorizer::approve(TagId(4), "cmd-4", 1_200, &mut eng, &mut sbo);
    assert!(matches!(no_perm, Err(CoreError::PermissionDenied { .. })));

    let approval = WriteAuthorizer::approve(TagId(4), "cmd-4", 1_300, &mut sup, &mut sbo)?;
    assert_eq!(approval.approver.as_deref(), Some("sup.tariq"));

    let grant = WriteAuthorizer::authorize(
        &ctx(4, WritePolicy::SboFourEyes, "cmd-4", 1_400),
        &mut session,
        &mut sbo,
        &ha,
        &mut fence,
    )?;
    assert!(grant.audit.four_eyes);
    assert_eq!(grant.audit.approver.as_deref(), Some("sup.tariq"));
    Ok(())
}

#[test]
fn four_eyes_is_per_tag_unless_gate_forces_it() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);

    let mut sbo = SboGate::new(SboConfig::default())?;
    let strict = ctx(10, WritePolicy::SboFourEyes, "cmd-10", 1_000);
    let plain = ctx(11, WritePolicy::Sbo, "cmd-11", 1_000);
    WriteAuthorizer::select(&strict, &mut session, &mut sbo, &ha, &fence)?;
    WriteAuthorizer::select(&plain, &mut session, &mut sbo, &ha, &fence)?;
    let plain_grant = WriteAuthorizer::authorize(&plain, &mut session, &mut sbo, &ha, &mut fence)?;
    assert!(!plain_grant.audit.four_eyes);
    let strict_result =
        WriteAuthorizer::authorize(&strict, &mut session, &mut sbo, &ha, &mut fence);
    assert!(matches!(
        strict_result,
        Err(CoreError::SboApprovalRequired { tag_id: 10, .. })
    ));

    let mut forced = SboGate::new(SboConfig {
        require_second_approver: true,
        ..SboConfig::default()
    })?;
    let plain = ctx(12, WritePolicy::Sbo, "cmd-12", 2_000);
    let select = WriteAuthorizer::select(&plain, &mut session, &mut forced, &ha, &fence)?;
    assert!(select.four_eyes);
    let result = WriteAuthorizer::authorize(&plain, &mut session, &mut forced, &ha, &mut fence);
    assert!(matches!(
        result,
        Err(CoreError::SboApprovalRequired { tag_id: 12, .. })
    ));

    let single = ctx(13, WritePolicy::Single, "cmd-13", 2_000);
    let result = WriteAuthorizer::authorize(&single, &mut session, &mut forced, &ha, &mut fence);
    assert!(matches!(result, Err(CoreError::SboNotFound { tag_id: 13 })));
    Ok(())
}

#[test]
fn mode_and_quality_matrix_denies_without_side_effects() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);
    let before = session.clone();

    let cases = [
        (ControlMode::LocalAuto, Quality::Good),
        (ControlMode::Advisory, Quality::Good),
        (ControlMode::Remote, Quality::BadCommFailure),
        (ControlMode::Remote, Quality::BadSensorFailure),
        (ControlMode::Remote, Quality::Stale),
        (ControlMode::Remote, Quality::ConfigError),
    ];
    for (mode, quality) in cases {
        let mut write = ctx(20, WritePolicy::Single, "cmd-20", 1_000);
        write.control_mode = mode;
        write.plc_quality = quality;
        let result = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
        assert!(matches!(
            result,
            Err(CoreError::WriteNotPermittedInMode { mode: m, quality: q })
                if m == mode.as_str() && q == quality.as_str()
        ));
        let mut select = ctx(21, WritePolicy::Sbo, "cmd-21", 1_000);
        select.control_mode = mode;
        select.plc_quality = quality;
        let selected = WriteAuthorizer::select(&select, &mut session, &mut sbo, &ha, &fence);
        assert!(matches!(
            selected,
            Err(CoreError::WriteNotPermittedInMode { .. })
        ));
    }
    assert_eq!(fence.highest_seen_term(), 0);
    assert!(sbo.in_flight().is_empty());
    assert_eq!(session, before);
    Ok(())
}

#[test]
fn ha_standby_fenced_or_expired_is_denied() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let before = session.clone();
    let token = Some(FencingToken {
        term: 1,
        leader_id: "node-a".to_owned(),
    });
    let views = [
        HaView::default(),
        HaView {
            can_write: false,
            token: None,
        },
        HaView {
            can_write: false,
            token,
        },
        HaView {
            can_write: true,
            token: None,
        },
    ];
    for ha in views {
        let write = ctx(30, WritePolicy::Single, "cmd-30", 1_000);
        let result = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
        assert!(matches!(result, Err(CoreError::NotActiveLeader)));
        let select = WriteAuthorizer::select(
            &ctx(31, WritePolicy::Sbo, "cmd-31", 1_000),
            &mut session,
            &mut sbo,
            &ha,
            &fence,
        );
        assert!(matches!(select, Err(CoreError::NotActiveLeader)));
    }
    assert!(sbo.in_flight().is_empty());
    assert_eq!(fence.highest_seen_term(), 0);
    assert_eq!(session, before);
    Ok(())
}

#[test]
fn stale_term_is_caught_before_reservation_is_consumed() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let write = ctx(40, WritePolicy::Sbo, "cmd-40", 1_000);
    WriteAuthorizer::select(&write, &mut session, &mut sbo, &leader(1), &fence)?;

    fence.observe_term(2);
    let before = session.clone();
    let later = ctx(40, WritePolicy::Sbo, "cmd-40", 2_000);
    let result = WriteAuthorizer::authorize(&later, &mut session, &mut sbo, &leader(1), &mut fence);
    assert!(matches!(
        result,
        Err(CoreError::StaleFencingToken {
            token_term: 1,
            highest_seen_term: 2
        })
    ));
    assert!(sbo.reservation(TagId(40)).is_some());
    assert_eq!(fence.highest_seen_term(), 2);
    assert_eq!(session, before);

    let grant = WriteAuthorizer::authorize(&later, &mut session, &mut sbo, &leader(2), &mut fence)?;
    assert_eq!(grant.fencing_term, 2);
    Ok(())
}

#[test]
fn mode_flip_between_select_and_operate_is_denied() -> CoreResult<()> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(1);
    WriteAuthorizer::select(
        &ctx(50, WritePolicy::Sbo, "cmd-50", 1_000),
        &mut session,
        &mut sbo,
        &ha,
        &fence,
    )?;

    let mut write = ctx(50, WritePolicy::Sbo, "cmd-50", 1_500);
    write.control_mode = ControlMode::LocalAuto;
    let result = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence);
    assert!(matches!(
        result,
        Err(CoreError::WriteNotPermittedInMode {
            mode: "LocalAuto",
            ..
        })
    ));
    assert!(sbo.reservation(TagId(50)).is_some());
    assert_eq!(fence.highest_seen_term(), 0);
    Ok(())
}

fn scripted_run() -> CoreResult<Vec<String>> {
    let mut store = store()?;
    let mut session = operator(&mut store)?;
    let mut sbo = SboGate::new(SboConfig::default())?;
    let mut fence = FencingGuard::new();
    let ha = leader(3);
    let mut out = Vec::new();
    let single = WriteAuthorizer::authorize(
        &ctx(60, WritePolicy::Single, "cmd-60", 1_000),
        &mut session,
        &mut sbo,
        &ha,
        &mut fence,
    )?;
    out.push(single.audit.to_canonical_json()?);
    let write = ctx(61, WritePolicy::Sbo, "cmd-61", 1_100);
    out.push(
        WriteAuthorizer::select(&write, &mut session, &mut sbo, &ha, &fence)?
            .to_canonical_json()?,
    );
    let grant = WriteAuthorizer::authorize(&write, &mut session, &mut sbo, &ha, &mut fence)?;
    out.push(grant.audit.to_canonical_json()?);
    Ok(out)
}

#[test]
fn identical_inputs_give_identical_audit() -> CoreResult<()> {
    let first = scripted_run()?;
    assert_eq!(first, scripted_run()?);
    assert_eq!(first.len(), 3);
    Ok(())
}
