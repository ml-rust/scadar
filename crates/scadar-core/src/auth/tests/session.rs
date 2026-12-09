use super::common::test_auth_config;
use crate::auth::{CredentialStore, LoginChannel, Permission, Role};
use crate::error::{CoreError, CoreResult};

#[test]
fn idle_downgrade_keeps_view_telemetry_and_reauth_restores_operator() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.upsert_user(
        "op.amina",
        Role::Operator,
        "shift-pass-2026",
        b"salt-op-amina-003",
    )?;

    let mut session = store.authenticate(
        "op.amina",
        "shift-pass-2026",
        LoginChannel::LocalConsole,
        1_000,
    )?;

    // Passive ViewTelemetry polling must NOT extend last_activity_ms.
    session.authorize(Permission::ViewTelemetry, 500_000)?;
    assert_eq!(session.last_activity_ms(), 1_000);
    assert!(!session.is_idle_downgraded());

    // Active OperateControl DOES extend last_activity_ms.
    session.authorize(Permission::OperateControl, 600_000)?;
    assert_eq!(session.last_activity_ms(), 600_000);

    // ViewTelemetry polling past idle_timeout_ms (600_000 + 900_000) triggers downgrade,
    // yet ViewTelemetry itself remains permitted.
    session.authorize(Permission::ViewTelemetry, 1_500_000)?;
    assert!(session.is_idle_downgraded());
    assert_eq!(session.effective_role(), Role::Viewer);

    // OperateControl is blocked once idle-downgraded.
    assert!(matches!(
        session.authorize(Permission::OperateControl, 1_500_100),
        Err(CoreError::PermissionDenied {
            role: "viewer",
            permission: "operate_control",
            ..
        })
    ));

    // record_activity is a no-op while idle_downgraded.
    session.record_activity(1_500_200)?;
    assert!(session.is_idle_downgraded());
    assert_eq!(session.effective_role(), Role::Viewer);
    assert_eq!(session.last_activity_ms(), 600_000);

    // Wrong password leaves session downgraded.
    assert!(matches!(
        session.reauthenticate(&mut store, "wrong-pass", 1_500_300),
        Err(CoreError::InvalidCredentials)
    ));
    assert!(session.is_idle_downgraded());
    assert_eq!(session.effective_role(), Role::Viewer);

    // Valid password restores Operator authority and refreshes activity timestamp.
    session.reauthenticate(&mut store, "shift-pass-2026", 1_500_400)?;
    assert!(!session.is_idle_downgraded());
    assert_eq!(session.effective_role(), Role::Operator);
    assert_eq!(session.last_activity_ms(), 1_500_400);
    session.authorize(Permission::OperateControl, 1_500_500)?;
    Ok(())
}
