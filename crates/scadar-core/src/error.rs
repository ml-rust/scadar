use thiserror::Error;

/// Result alias for `scadar-core` operations.
pub type CoreResult<T> = Result<T, CoreError>;

/// Typed errors returned by `scadar-core`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Tag catalog declared an unsupported `schema_version`.
    #[error("unsupported tag catalog schema_version {found}; expected {expected}")]
    UnsupportedSchemaVersion {
        /// Supported schema version.
        expected: u32,
        /// Observed schema version.
        found: u32,
    },

    /// Duplicate numeric tag id in a tag catalog.
    #[error("duplicate tag id {id} in tag catalog")]
    DuplicateTagId {
        /// Conflicting numeric tag id.
        id: u32,
    },

    /// Duplicate symbolic tag name in a tag catalog.
    #[error("duplicate tag name '{name}' in tag catalog")]
    DuplicateTagName {
        /// Conflicting symbolic tag name.
        name: String,
    },

    /// Tag name is empty or contains invalid whitespace.
    #[error("invalid tag name '{name}': must be non-empty without whitespace")]
    InvalidTagName {
        /// Invalid tag name.
        name: String,
    },

    /// Floating-point sample value is NaN or infinite.
    #[error("non-finite float value rejected for tag {tag_id}")]
    NonFiniteValue {
        /// Target tag identifier.
        tag_id: u32,
    },

    /// Unknown quality wire code encountered during decoding.
    #[error("invalid quality byte code: {code}")]
    InvalidQualityCode {
        /// Wire byte code.
        code: u8,
    },

    /// Invalid ISA-18.2 alarm transition requested for the current state.
    #[error("invalid ISA-18.2 alarm transition: cannot apply {event} in state {state}")]
    InvalidAlarmTransition {
        /// Current alarm state.
        state: &'static str,
        /// Rejected event name.
        event: &'static str,
    },

    /// Bounded critical ingest queue is full; caller must apply backpressure.
    #[error("critical ingest queue full (capacity {capacity}); refusing to drop critical event")]
    CriticalQueueFull {
        /// Configured critical tier capacity.
        capacity: usize,
    },

    /// Ingest queue capacity was configured as zero.
    #[error("ingest tier capacity must be greater than zero")]
    ZeroCapacity,

    /// Configuration parse error (YAML or JSON).
    #[error("config parse error: {0}")]
    ConfigParse(String),

    /// Canonical JSON serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// SBO time-to-live must be greater than zero milliseconds.
    #[error("invalid SBO TTL {ttl_ms} ms; must be greater than zero")]
    InvalidSboTtl {
        /// Configured TTL in milliseconds.
        ttl_ms: i64,
    },

    /// An active non-expired SBO reservation already holds the target tag.
    #[error(
        "SBO lock already active for tag {tag_id} (command '{command_id}', expires at {expires_at_ms} ms)"
    )]
    SboLockActive {
        /// Locked numeric tag identifier.
        tag_id: u32,
        /// Existing reservation command identifier.
        command_id: String,
        /// Expiration timestamp of the active lock in Unix milliseconds.
        expires_at_ms: i64,
    },

    /// No SBO reservation exists for the target tag.
    #[error("no active SBO reservation found for tag {tag_id}")]
    SboNotFound {
        /// Target numeric tag identifier.
        tag_id: u32,
    },

    /// Provided SBO command identifier does not match the active reservation.
    #[error("SBO command mismatch for tag {tag_id}: expected '{expected}', found '{found}'")]
    SboCommandMismatch {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Command identifier bound to the active reservation.
        expected: String,
        /// Command identifier supplied by the caller.
        found: String,
    },

    /// SBO reservation expired before approval, operation, or cancellation.
    #[error(
        "SBO reservation expired for tag {tag_id} (command '{command_id}', expired at {expires_at_ms} ms, now {now_ms} ms)"
    )]
    SboExpired {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Reservation command identifier.
        command_id: String,
        /// Expiration timestamp in Unix milliseconds.
        expires_at_ms: i64,
        /// Current timestamp in Unix milliseconds.
        now_ms: i64,
    },

    /// Two-person approval is required before operating this SBO reservation.
    #[error(
        "SBO reservation for tag {tag_id} (command '{command_id}') requires second-operator approval before operate"
    )]
    SboApprovalRequired {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Reservation command identifier.
        command_id: String,
    },

    /// SBO reservation already received second-operator approval.
    #[error(
        "SBO reservation for tag {tag_id} (command '{command_id}') is already approved by '{approver}'"
    )]
    SboDuplicateApproval {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Reservation command identifier.
        command_id: String,
        /// Existing approver identifier.
        approver: String,
    },

    /// Four-eyes rule forbids the requester from approving their own SBO reservation.
    #[error(
        "SBO four-eyes violation for tag {tag_id}: operator '{operator}' cannot approve own reservation"
    )]
    SboSameOperatorApproval {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Conflicting operator identifier.
        operator: String,
    },

    /// Operate caller does not match the operator who selected the SBO reservation.
    #[error("SBO operator mismatch for tag {tag_id}: expected '{expected}', found '{found}'")]
    SboOperatorMismatch {
        /// Target numeric tag identifier.
        tag_id: u32,
        /// Operator who created the reservation.
        expected: String,
        /// Operator attempting to execute the command.
        found: String,
    },

    /// Invalid PLC watchdog configuration parameter.
    #[error("invalid PLC watchdog config: {reason}")]
    InvalidWatchdogConfig {
        /// Description of the invalid configuration value.
        reason: String,
    },

    /// Requested control mode transition is disallowed while PLC health is not Good.
    #[error("cannot transition PLC watchdog to {target_mode} while quality is {quality}")]
    WatchdogNotHealthy {
        /// Requested control mode.
        target_mode: &'static str,
        /// Current PLC quality classification.
        quality: &'static str,
    },

    /// Timestamp regressed relative to a previously recorded monotonic timestamp.
    #[error("non-monotonic timestamp {found_ms} ms precedes previous timestamp {previous_ms} ms")]
    NonMonotonicTimestamp {
        /// Previously recorded timestamp in Unix milliseconds.
        previous_ms: i64,
        /// Regressive timestamp supplied in Unix milliseconds.
        found_ms: i64,
    },

    /// Required string field was empty or whitespace-only.
    #[error("required field '{field}' must not be empty")]
    EmptyField {
        /// Name of the empty field.
        field: &'static str,
    },

    /// Time range end precedes start.
    #[error("invalid time range: start {start_ms} ms exceeds end {end_ms} ms")]
    InvalidTimeRange {
        /// Range start timestamp in Unix milliseconds.
        start_ms: i64,
        /// Range end timestamp in Unix milliseconds.
        end_ms: i64,
    },

    /// Shift handover identifier already exists in the logbook.
    #[error("duplicate shift handover id '{handover_id}'")]
    DuplicateHandoverId {
        /// Conflicting shift handover identifier.
        handover_id: String,
    },

    /// Shift handover identifier was not found in the logbook.
    #[error("shift handover '{handover_id}' not found")]
    HandoverNotFound {
        /// Missing shift handover identifier.
        handover_id: String,
    },

    /// Shift handover already has an incoming operator sign-off.
    #[error("shift handover '{handover_id}' already has an incoming operator sign-off")]
    HandoverAlreadySigned {
        /// Shift handover identifier.
        handover_id: String,
    },

    /// Shift handover lacks an incoming operator sign-off required for sealing.
    #[error("shift handover '{handover_id}' requires incoming sign-off before serialization")]
    HandoverNotSigned {
        /// Shift handover identifier.
        handover_id: String,
    },

    /// Outgoing and incoming handover operators must be distinct individuals.
    #[error(
        "shift handover '{handover_id}' incoming operator '{operator}' matches outgoing operator"
    )]
    SameOperatorHandover {
        /// Shift handover identifier.
        handover_id: String,
        /// Conflicting operator identifier.
        operator: String,
    },

    /// Invalid authentication configuration parameter.
    #[error("invalid auth config: {reason}")]
    InvalidAuthConfig {
        /// Description of the invalid configuration value.
        reason: String,
    },

    /// Password or break-glass salt length is below the required minimum.
    #[error("invalid password salt length {found_len} bytes; minimum is {min_len} bytes")]
    InvalidPasswordSalt {
        /// Minimum required salt length in bytes.
        min_len: usize,
        /// Actual salt length supplied in bytes.
        found_len: usize,
    },

    /// Supplied username, password, or account status failed authentication.
    #[error("invalid username or password")]
    InvalidCredentials,

    /// Remote login is temporarily locked due to consecutive failed authentication attempts.
    #[error(
        "remote login locked for user '{username}' until {locked_until_ms} ms (retry after {retry_after_ms} ms)"
    )]
    RemoteAccountLocked {
        /// Target username subject to remote exponential backoff.
        username: String,
        /// Unix millisecond timestamp when remote authentication may resume.
        locked_until_ms: i64,
        /// Remaining backoff wait time in milliseconds.
        retry_after_ms: i64,
    },

    /// Active session lacks the RBAC permission required for the requested operation.
    #[error("permission '{permission}' denied for actor '{actor}' with effective role '{role}'")]
    PermissionDenied {
        /// Authenticated actor or break-glass identity.
        actor: String,
        /// Effective RBAC role at evaluation time.
        role: &'static str,
        /// Required RBAC permission name.
        permission: &'static str,
    },

    /// Emergency break-glass token identifier or secret is unknown, disabled, or invalid.
    #[error("unknown or invalid break-glass emergency token")]
    UnknownBreakGlassToken,

    /// An emergency break-glass override session is already active.
    #[error("break-glass emergency override is already active")]
    BreakGlassAlreadyActive,

    /// Break-glass emergency sessions cannot extend lifetime via password reauthentication.
    #[error("break-glass session cannot reauthenticate; start a standard user session")]
    BreakGlassCannotReauthenticate,
}
