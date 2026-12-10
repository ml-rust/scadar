//! Deterministic SCADA runtime core: VTQ Current Value Table, versioned tag catalog,
//! ISA-18.2 alarm state machine, two-tier bounded ingest policy, Select-Before-Operate control
//! gate, per-tag write policy and control write authorizer, equipment run-hour totalizer, PLC
//! heartbeat watchdog, shift handover logbook, IEC 62443-4-2 RBAC authentication with Argon2id
//! password hashing, and lease-fenced Active-Standby HA state machine.

mod alarm;
mod auth;
mod config;
mod error;
mod ha;
mod handover;
mod historian_settings;
mod ingest;
mod quality;
mod runtime;
mod sbo;
mod security;
mod siem;
mod tag_class;
mod vtq;
mod watchdog;
mod write_gate;
mod write_policy;

pub use alarm::{
    AlarmEvent, AlarmLimits, AlarmMachine, AlarmManager, AlarmOutcome, AlarmPolicy, AlarmPriority,
    AlarmState, AlarmTransition, BypassBanner, BypassCategory, BypassEntry, BypassLimits,
    FloodChange, FloodConfig, FloodDetector, FloodReport, FloodSuppression, MAX_CALIBRATION_MS,
    MAX_MAINTENANCE_MS, MAX_OUT_OF_SERVICE_MS, MAX_SHELVE_MS, OosKind, QualityAlarmKind,
    RemoveFromServiceRequest, SuppressionGroup, SuppressionReason,
};
pub use auth::{
    AuthConfig, AuthOutcome, AuthSession, BREAK_GLASS_EVENT_TYPE, BreakGlassAuditPayload,
    BreakGlassOutcome, BreakGlassRequest, BreakGlassToken, CredentialRecord, CredentialStore,
    DEFAULT_BREAK_GLASS_TTL_MS, DEFAULT_DIRECTORY_THROTTLE_CAPACITY, DEFAULT_IDLE_TIMEOUT_MS,
    DEFAULT_PBKDF2_ITERATIONS, DEFAULT_REMOTE_BASE_BACKOFF_MS, DEFAULT_REMOTE_GRACE_ATTEMPTS,
    DEFAULT_REMOTE_MAX_BACKOFF_MS, DIRECTORY_USER_PREFIX, DirectoryThrottle, KdfKind,
    LDAP_USER_PREFIX, LoginChannel, MAX_ARGON2_M_COST_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST,
    MAX_PASSWORD_SALT_BYTES, MAX_PBKDF2_ITERATIONS, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_P_COST,
    MIN_ARGON2_T_COST, MIN_FIPS_PBKDF2_ITERATIONS, MIN_PASSWORD_SALT_BYTES, MIN_PBKDF2_ITERATIONS,
    PasswordHasherPolicy, Permission, RESERVED_USER_PREFIXES, Role, SecondFactor, UserRecord,
    VerifyOutcome, constant_time_eq, derive_pbkdf2_hmac_sha256, hmac_sha256, is_reserved_username,
};
pub use config::{TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagDataType, TagDefinition};
pub use error::{CoreError, CoreResult};
pub use ha::{
    DEFAULT_CLOCK_SKEW_MARGIN_MS, DEFAULT_LEASE_DURATION_MS, DEFAULT_MIN_PLC_REACHABILITY_PCT,
    FencingGuard, FencingToken, HaAuditPayload, HaConfig, HaController, HaRole, HaTransition,
    HaTransitionKind, TermSlot,
};
pub use handover::{
    AlarmSnapshotEntry, AlarmSnapshotSummary, BypassKind, BypassRecord, OperatorSignOff,
    ShiftHandover, ShiftLogbook,
};
pub use historian_settings::HistorianSettings;
pub use ingest::{
    Claim, CriticalBatch, CriticalRejected, CriticalSpill, DegradedMonitor, IngestAction,
    IngestStats, IngestTier, MAX_CLAIM_BATCH, NoSpill, SCADA_STORAGE_DEGRADED, SpillFlush,
    SystemCondition, TwoTierIngestPolicy,
};
pub use quality::Quality;
pub use runtime::{
    RUNTIME_STATE_SCHEMA_VERSION, RuntimeDelta, RuntimeSnapshot, RuntimeState, RuntimeTotalizer,
    RuntimeUpdate,
};
pub use sbo::{
    DEFAULT_SBO_TTL_MS, MAX_SBO_TTL_MS, SboAction, SboAuditPayload, SboConfig, SboGate,
    SboOperateReceipt, SboReservation, SboSelect,
};
pub use security::{
    AggregateOutcome, AggregatorConfig, BurstConfig, CertEntry, CertExpiryEvent, CertTier,
    CertWatcher, ClockStepEvent, FailureBurstDetector, SCADA_TIME_DEGRADED, SCADA_TIME_UNSYNCED,
    SecurityAggregator, SourceState, TimeSample, TimeSyncConfig, TimeSyncMonitor, TimeSyncState,
    TimeSyncTransition, TimeSyncUpdate,
};
pub use siem::{
    SYSLOG_FACILITY_AUTHPRIV, SecurityEvent, SecurityEventKind, SecuritySeverity, format_cef,
    format_rfc5424,
};
pub use tag_class::TagClass;
pub use vtq::{Cvt, TagId, TagValue, VtqSample};
pub use watchdog::{
    ControlMode, DEFAULT_WATCHDOG_TIMEOUT_MS, PlcHealth, PlcWatchdog, WatchdogConfig,
    WatchdogReason, WatchdogTransition,
};
pub use write_gate::{
    HaView, ReadbackMonitor, ReadbackOutcome, WriteAuthorizer, WriteContext, WriteGrant,
};
pub use write_policy::WritePolicy;
