use crate::auth::{Permission, Role};

#[test]
fn rbac_enforces_separation_of_duties() {
    let all_permissions = [
        Permission::ViewTelemetry,
        Permission::AckAlarm,
        Permission::OperateControl,
        Permission::ApproveSecondControl,
        Permission::ManageBypass,
        Permission::EditConfig,
        Permission::ManageUsers,
        Permission::ExportAudit,
    ];

    // Viewer: read-only telemetry.
    assert_eq!(Role::Viewer.permissions(), &[Permission::ViewTelemetry]);

    // Operator: live process operation without config, bypass, user admin, or audit export.
    assert!(Role::Operator.has_permission(Permission::OperateControl));
    assert!(Role::Operator.has_permission(Permission::ApproveSecondControl));
    assert!(Role::Operator.has_permission(Permission::AckAlarm));
    assert!(!Role::Operator.has_permission(Permission::ManageBypass));
    assert!(!Role::Operator.has_permission(Permission::EditConfig));
    assert!(!Role::Operator.has_permission(Permission::ManageUsers));
    assert!(!Role::Operator.has_permission(Permission::ExportAudit));

    // Engineer: configuration and bypasses without live actuation, user admin, or audit export.
    assert!(Role::Engineer.has_permission(Permission::EditConfig));
    assert!(Role::Engineer.has_permission(Permission::ManageBypass));
    assert!(!Role::Engineer.has_permission(Permission::OperateControl));
    assert!(!Role::Engineer.has_permission(Permission::ApproveSecondControl));
    assert!(!Role::Engineer.has_permission(Permission::ManageUsers));

    // Admin: separation of duties blocks control actuation, bypasses, config, and audit export.
    assert!(Role::Admin.has_permission(Permission::ManageUsers));
    assert!(Role::Admin.has_permission(Permission::ViewTelemetry));
    assert!(!Role::Admin.has_permission(Permission::OperateControl));
    assert!(!Role::Admin.has_permission(Permission::ApproveSecondControl));
    assert!(!Role::Admin.has_permission(Permission::ManageBypass));
    assert!(!Role::Admin.has_permission(Permission::EditConfig));
    assert!(!Role::Admin.has_permission(Permission::ExportAudit));

    // Auditor: telemetry and audit export only.
    assert!(Role::Auditor.has_permission(Permission::ExportAudit));
    assert!(Role::Auditor.has_permission(Permission::ViewTelemetry));
    assert!(!Role::Auditor.has_permission(Permission::OperateControl));
    assert!(!Role::Auditor.has_permission(Permission::ManageUsers));

    // Every role's `has_permission` matches its `permissions()` slice.
    for role in [
        Role::Viewer,
        Role::Operator,
        Role::Engineer,
        Role::Admin,
        Role::Auditor,
    ] {
        for perm in all_permissions {
            assert_eq!(
                role.has_permission(perm),
                role.permissions().contains(&perm)
            );
        }
        assert!(role.has_permission(Permission::ViewTelemetry));
    }
}
