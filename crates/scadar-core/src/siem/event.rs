use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// RFC 5424 severity level with deterministic mapping to CEF (`0..=10`) severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecuritySeverity {
    /// System is unusable (RFC 5424 severity `0`, CEF `10`).
    Emergency,
    /// Action must be taken immediately (RFC 5424 severity `1`, CEF `9`).
    Alert,
    /// Critical conditions (RFC 5424 severity `2`, CEF `8`).
    Critical,
    /// Error conditions (RFC 5424 severity `3`, CEF `7`).
    Error,
    /// Warning conditions (RFC 5424 severity `4`, CEF `5`).
    Warning,
    /// Normal but significant condition (RFC 5424 severity `5`, CEF `4`).
    Notice,
    /// Informational messages (RFC 5424 severity `6`, CEF `2`).
    Informational,
    /// Debug-level messages (RFC 5424 severity `7`, CEF `1`).
    Debug,
}

impl SecuritySeverity {
    /// Return the RFC 5424 numeric severity code (`0..=7`).
    #[must_use]
    pub const fn syslog_code(self) -> u8 {
        match self {
            Self::Emergency => 0,
            Self::Alert => 1,
            Self::Critical => 2,
            Self::Error => 3,
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Informational => 6,
            Self::Debug => 7,
        }
    }

    /// Return the CEF numeric severity score (`0..=10`).
    #[must_use]
    pub const fn cef_code(self) -> u8 {
        match self {
            Self::Emergency => 10,
            Self::Alert => 9,
            Self::Critical => 8,
            Self::Error => 7,
            Self::Warning => 5,
            Self::Notice => 4,
            Self::Informational => 2,
            Self::Debug => 1,
        }
    }
}

/// Security and operational audit event categories exported to SIEM receivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    /// Operator or service authentication / authorization decision.
    Auth,
    /// Tag catalog or runtime configuration reload.
    ConfigReload,
    /// Field PLC communications loss or timeout.
    PlcCommsLoss,
    /// Cryptographic WORM archive or compliance report seal.
    WormSeal,
    /// Manual laboratory sample entry or bitemporal revision.
    ManualLabEntry,
    /// Burst of failed authentication attempts by one actor.
    AuthFailureBurst,
    /// Break-glass emergency override used.
    BreakGlassUse,
    /// Control write refused by the write gate.
    WriteDenied,
    /// Runtime or catalog configuration changed.
    ConfigChange,
    /// Modbus request from a peer not seen before.
    NewModbusPeer,
    /// Modbus request with a function code outside the allowed set.
    UnexpectedFunctionCode,
    /// Wall clock stepped abruptly.
    ClockStep,
    /// Time synchronisation degraded or lost.
    TimeSyncDegraded,
    /// Certificate approaching or past expiry.
    CertExpiry,
    /// Audit hash chain failed verification.
    AuditChainFailure,
}

impl SecurityEventKind {
    /// Return the canonical RFC 5424 `MSGID` / CEF `Device Event Class ID`.
    #[must_use]
    pub const fn event_id(self) -> &'static str {
        match self {
            Self::Auth => "AUTH",
            Self::ConfigReload => "CONFIG_RELOAD",
            Self::PlcCommsLoss => "PLC_COMMS_LOSS",
            Self::WormSeal => "WORM_SEAL",
            Self::ManualLabEntry => "MANUAL_LAB_ENTRY",
            Self::AuthFailureBurst => "AUTH_FAIL_BURST",
            Self::BreakGlassUse => "BREAK_GLASS",
            Self::WriteDenied => "WRITE_DENIED",
            Self::ConfigChange => "CONFIG_CHANGE",
            Self::NewModbusPeer => "MODBUS_NEW_PEER",
            Self::UnexpectedFunctionCode => "MODBUS_UNEXPECTED_FC",
            Self::ClockStep => "CLOCK_STEP",
            Self::TimeSyncDegraded => "TIME_SYNC",
            Self::CertExpiry => "CERT_EXPIRY",
            Self::AuditChainFailure => "AUDIT_CHAIN_FAIL",
        }
    }

    /// Return the dotted event type, `security.<snake_case>`.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Auth => "security.auth",
            Self::ConfigReload => "security.config_reload",
            Self::PlcCommsLoss => "security.plc_comms_loss",
            Self::WormSeal => "security.worm_seal",
            Self::ManualLabEntry => "security.manual_lab_entry",
            Self::AuthFailureBurst => "security.auth_failure_burst",
            Self::BreakGlassUse => "security.break_glass_use",
            Self::WriteDenied => "security.write_denied",
            Self::ConfigChange => "security.config_change",
            Self::NewModbusPeer => "security.new_modbus_peer",
            Self::UnexpectedFunctionCode => "security.unexpected_function_code",
            Self::ClockStep => "security.clock_step",
            Self::TimeSyncDegraded => "security.time_sync_degraded",
            Self::CertExpiry => "security.cert_expiry",
            Self::AuditChainFailure => "security.audit_chain_failure",
        }
    }

    /// Return the default severity for events of this kind.
    #[must_use]
    pub const fn default_severity(self) -> SecuritySeverity {
        match self {
            Self::Auth | Self::WormSeal | Self::ConfigChange => SecuritySeverity::Notice,
            Self::ConfigReload | Self::ManualLabEntry => SecuritySeverity::Informational,
            Self::PlcCommsLoss | Self::AuditChainFailure => SecuritySeverity::Critical,
            Self::BreakGlassUse => SecuritySeverity::Alert,
            Self::ClockStep => SecuritySeverity::Error,
            Self::AuthFailureBurst
            | Self::WriteDenied
            | Self::NewModbusPeer
            | Self::UnexpectedFunctionCode
            | Self::TimeSyncDegraded
            | Self::CertExpiry => SecuritySeverity::Warning,
        }
    }

    /// True for kinds that rate limiting must never suppress.
    #[must_use]
    pub const fn is_unsuppressible(self) -> bool {
        matches!(
            self,
            Self::BreakGlassUse | Self::AuditChainFailure | Self::ClockStep
        )
    }

    /// Return the human-readable CEF event name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Auth => "Authentication Event",
            Self::ConfigReload => "Configuration Reload",
            Self::PlcCommsLoss => "PLC Communications Loss",
            Self::WormSeal => "WORM Archive Seal",
            Self::ManualLabEntry => "Manual Lab Entry",
            Self::AuthFailureBurst => "Authentication Failure Burst",
            Self::BreakGlassUse => "Break-Glass Use",
            Self::WriteDenied => "Write Denied",
            Self::ConfigChange => "Configuration Change",
            Self::NewModbusPeer => "New Modbus Peer",
            Self::UnexpectedFunctionCode => "Unexpected Modbus Function Code",
            Self::ClockStep => "Clock Step",
            Self::TimeSyncDegraded => "Time Sync Degraded",
            Self::CertExpiry => "Certificate Expiry",
            Self::AuditChainFailure => "Audit Chain Failure",
        }
    }
}

/// Structured security audit event formatted for RFC 5424 Syslog or CEF SIEM ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Event category.
    pub kind: SecurityEventKind,
    /// Event severity.
    pub severity: SecuritySeverity,
    /// Event timestamp in Unix milliseconds (UTC).
    pub timestamp_ms: i64,
    /// Originating host or edge node name.
    pub hostname: String,
    /// Emitting application or daemon name.
    pub app_name: String,
    /// Operator, service account, or device identifier associated with the event.
    pub actor: String,
    /// Human-readable event summary.
    pub message: String,
    /// Deterministic ordered key-value attributes attached to the event.
    #[serde(default)]
    pub details: BTreeMap<String, String>,
}

impl SecurityEvent {
    /// Create a new [`SecurityEvent`] with empty details.
    #[must_use]
    pub fn new(
        kind: SecurityEventKind,
        severity: SecuritySeverity,
        timestamp_ms: i64,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
        actor: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            severity,
            timestamp_ms,
            hostname: hostname.into(),
            app_name: app_name.into(),
            actor: actor.into(),
            message: message.into(),
            details: BTreeMap::new(),
        }
    }

    /// Attach a key-value detail attribute and return `self` for builder-style chaining.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}
