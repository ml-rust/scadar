use super::common::test_auth_config;
use crate::auth::{
    BreakGlassRequest, CredentialStore, DEFAULT_BREAK_GLASS_TTL_MS, Permission, Role,
};
use crate::error::{CoreError, CoreResult};
use crate::siem::{SecurityEventKind, SecuritySeverity, format_cef, format_rfc5424};

#[test]
fn break_glass_activation_siem_worm_duplicate_and_auto_expiry() -> CoreResult<()> {
    let mut store = CredentialStore::new(test_auth_config())?;
    store.register_break_glass_token(
        "bg-envelope-01",
        Role::Operator,
        "break-glass-9911",
        b"bg-salt-000000001",
    )?;

    // Unknown or wrong break-glass secret is rejected.
    assert!(matches!(
        store.activate_break_glass(BreakGlassRequest {
            token_id: "bg-envelope-01",
            token_secret: "wrong-secret",
            actor: "op.tariq",
            reason: "PLC cabinet outage",
            hostname: "edge-wwtp-01",
            app_name: "scadar-shadow",
            now_ms: 10_000,
        }),
        Err(CoreError::UnknownBreakGlassToken)
    ));

    let mut outcome = store.activate_break_glass(BreakGlassRequest {
        token_id: "bg-envelope-01",
        token_secret: "break-glass-9911",
        actor: "op.tariq",
        reason: "Emergency clarifier valve manual trip",
        hostname: "edge-wwtp-01",
        app_name: "scadar-shadow",
        now_ms: 10_000,
    })?;

    // SIEM event is Critical Auth with valid RFC 5424 & CEF formatting.
    assert_eq!(outcome.security_event.kind, SecurityEventKind::Auth);
    assert_eq!(outcome.security_event.severity, SecuritySeverity::Critical);
    let syslog = format_rfc5424(&outcome.security_event);
    assert!(syslog.starts_with("<82>1 "));
    let cef = format_cef(&outcome.security_event);
    assert!(cef.contains("|AUTH|Authentication Event|8|"));

    // WORM audit payload exposes canonical JSON `"auth.break_glass_activate"`.
    assert_eq!(
        outcome.audit_payload.event_type(),
        "auth.break_glass_activate"
    );
    let audit_json = outcome.audit_payload.to_canonical_json()?;
    assert!(audit_json.contains("\"auth.break_glass_activate\""));

    // Duplicate break-glass activation while active fails with BreakGlassAlreadyActive.
    assert!(matches!(
        store.activate_break_glass(BreakGlassRequest {
            token_id: "bg-envelope-01",
            token_secret: "break-glass-9911",
            actor: "op.amina",
            reason: "Second override",
            hostname: "edge-wwtp-01",
            app_name: "scadar-shadow",
            now_ms: 20_000,
        }),
        Err(CoreError::BreakGlassAlreadyActive)
    ));

    // Break-glass session grants Operator before TTL, cannot reauthenticate, and auto-expires.
    assert!(outcome.session.is_break_glass());
    outcome
        .session
        .authorize(Permission::OperateControl, 500_000)?;
    assert!(matches!(
        outcome
            .session
            .reauthenticate(&mut store, "break-glass-9911", 500_100),
        Err(CoreError::BreakGlassCannotReauthenticate)
    ));

    let expires_at = 10_000 + DEFAULT_BREAK_GLASS_TTL_MS;
    outcome.session.tick(expires_at)?;
    assert!(outcome.session.is_break_glass_expired());
    assert_eq!(outcome.session.effective_role(), Role::Viewer);
    assert!(matches!(
        outcome
            .session
            .authorize(Permission::OperateControl, expires_at),
        Err(CoreError::PermissionDenied { .. })
    ));
    outcome
        .session
        .authorize(Permission::ViewTelemetry, expires_at)?;

    // Once expired, a new break-glass session may be activated if still needed.
    let renewed = store.activate_break_glass(BreakGlassRequest {
        token_id: "bg-envelope-01",
        token_secret: "break-glass-9911",
        actor: "op.amina",
        reason: "Extended emergency recovery",
        hostname: "edge-wwtp-01",
        app_name: "scadar-shadow",
        now_ms: expires_at,
    })?;
    assert_eq!(renewed.session.effective_role(), Role::Operator);
    Ok(())
}
