use serde::{Deserialize, Serialize};

/// IEC 62443-4-2 RBAC role enforcing separation of duties across runtime operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read-only HMI telemetry observer (also used as idle-downgrade fallback).
    Viewer,
    /// Plant control operator authorized for alarms and supervisory control actions.
    Operator,
    /// Controls and automation engineer authorized for config and operational bypasses.
    Engineer,
    /// Security and account administrator separated from live process control.
    Admin,
    /// Compliance auditor restricted to telemetry viewing and audit archive export.
    Auditor,
}

impl Role {
    /// Return the static canonical label for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Engineer => "engineer",
            Self::Admin => "admin",
            Self::Auditor => "auditor",
        }
    }

    /// Return the static ordered slice of permissions granted to this role.
    #[must_use]
    pub const fn permissions(self) -> &'static [Permission] {
        match self {
            Self::Viewer => &[Permission::ViewTelemetry],
            Self::Operator => &[
                Permission::ViewTelemetry,
                Permission::AckAlarm,
                Permission::OperateControl,
                Permission::ApproveSecondControl,
            ],
            Self::Engineer => &[
                Permission::ViewTelemetry,
                Permission::AckAlarm,
                Permission::ManageBypass,
                Permission::EditConfig,
            ],
            Self::Admin => &[Permission::ViewTelemetry, Permission::ManageUsers],
            Self::Auditor => &[Permission::ViewTelemetry, Permission::ExportAudit],
        }
    }

    /// Return `true` when this role grants `permission`.
    #[must_use]
    pub fn has_permission(self, permission: Permission) -> bool {
        self.permissions().contains(&permission)
    }
}

/// Fine-grained operational and administrative permissions governed by RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Read live or historical process telemetry without changing state.
    ViewTelemetry,
    /// Acknowledge active ISA-18.2 alarms.
    AckAlarm,
    /// Select, operate, or cancel supervisory control outputs.
    OperateControl,
    /// Issue second-person approval on a four-eyes SBO control reservation.
    ApproveSecondControl,
    /// Apply or clear operational alarm, interlock, or maintenance bypasses.
    ManageBypass,
    /// Modify tag catalog, alarm limits, or PLC runtime configuration.
    EditConfig,
    /// Provision, enable, disable, or change roles on local user accounts.
    ManageUsers,
    /// Export sealed WORM audit records and compliance archives.
    ExportAudit,
}

impl Permission {
    /// Return the static canonical label for this permission.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewTelemetry => "view_telemetry",
            Self::AckAlarm => "ack_alarm",
            Self::OperateControl => "operate_control",
            Self::ApproveSecondControl => "approve_second_control",
            Self::ManageBypass => "manage_bypass",
            Self::EditConfig => "edit_config",
            Self::ManageUsers => "manage_users",
            Self::ExportAudit => "export_audit",
        }
    }
}

/// Network origin channel used during authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginChannel {
    /// Physical local operator console; exempt from remote brute-force lockouts.
    LocalConsole,
    /// Networked remote session subject to exponential backoff lockouts.
    Remote,
}

impl LoginChannel {
    /// Return the static canonical label for this login channel.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalConsole => "local_console",
            Self::Remote => "remote",
        }
    }
}
