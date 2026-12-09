//! Deterministic SCADA runtime core: VTQ Current Value Table, versioned tag catalog,
//! ISA-18.2 alarm state machine, two-tier bounded ingest policy, Select-Before-Operate control
//! gate, PLC heartbeat watchdog, shift handover logbook, and IEC 62443-4-2 RBAC authentication.

mod alarm;
mod auth;
mod config;
mod error;
mod handover;
mod ingest;
mod quality;
mod sbo;
mod siem;
mod vtq;
mod watchdog;

pub use alarm::{AlarmEvent, AlarmMachine, AlarmState, AlarmTransition};
pub use auth::{
    AuthConfig, AuthSession, BREAK_GLASS_EVENT_TYPE, BreakGlassAuditPayload, BreakGlassOutcome,
    BreakGlassRequest, BreakGlassToken, CredentialStore, DEFAULT_BREAK_GLASS_TTL_MS,
    DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_PBKDF2_ITERATIONS, DEFAULT_REMOTE_BASE_BACKOFF_MS,
    DEFAULT_REMOTE_GRACE_ATTEMPTS, DEFAULT_REMOTE_MAX_BACKOFF_MS, LoginChannel,
    MIN_PASSWORD_SALT_BYTES, MIN_PBKDF2_ITERATIONS, Permission, Role, UserRecord, constant_time_eq,
    derive_pbkdf2_hmac_sha256, hmac_sha256,
};
pub use config::{TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagDataType, TagDefinition};
pub use error::{CoreError, CoreResult};
pub use handover::{
    AlarmSnapshotEntry, AlarmSnapshotSummary, BypassKind, BypassRecord, OperatorSignOff,
    ShiftHandover, ShiftLogbook,
};
pub use ingest::{IngestAction, IngestStats, IngestTier, TwoTierIngestPolicy};
pub use quality::Quality;
pub use sbo::{
    DEFAULT_SBO_TTL_MS, SboAction, SboAuditPayload, SboConfig, SboGate, SboOperateReceipt,
    SboReservation,
};
pub use siem::{
    SYSLOG_FACILITY_AUTHPRIV, SecurityEvent, SecurityEventKind, SecuritySeverity, format_cef,
    format_rfc5424,
};
pub use vtq::{Cvt, TagId, TagValue, VtqSample};
pub use watchdog::{
    ControlMode, DEFAULT_WATCHDOG_TIMEOUT_MS, PlcHealth, PlcWatchdog, WatchdogConfig,
    WatchdogReason, WatchdogTransition,
};
