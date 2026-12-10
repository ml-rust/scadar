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

    /// Critical spill storage failed to persist, read, or acknowledge an item.
    #[error("critical spill failed: {reason}")]
    CriticalSpillFailed {
        /// Description of the spill failure.
        reason: String,
    },

    /// Degraded-monitor thresholds violate `0 < clear < raise <= 100`.
    #[error("invalid degraded thresholds: raise {raise_pct}%, clear {clear_pct}%")]
    InvalidDegradedThresholds {
        /// Raise threshold percentage.
        raise_pct: u8,
        /// Clear threshold percentage.
        clear_pct: u8,
    },

    /// Ingest queue capacity was configured as zero.
    #[error("ingest tier capacity must be greater than zero")]
    ZeroCapacity,

    /// A critical ingest claim is still open; commit or requeue it first.
    #[error("critical ingest claim still open; commit or requeue it first")]
    IngestClaimOpen,

    /// A spilled claim was committed out of delivery order; it stays in the spill.
    #[error("spilled ingest claim committed out of delivery order; it stays in the spill")]
    IngestClaimOutOfOrder,

    /// Configuration parse error (YAML or JSON).
    #[error("config parse error: {0}")]
    ConfigParse(String),

    /// Canonical JSON serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// SBO time-to-live is not positive or exceeds the hard cap.
    #[error("invalid SBO TTL {ttl_ms} ms; allowed range is 1..={max_ms} ms")]
    InvalidSboTtl {
        /// Configured TTL in milliseconds.
        ttl_ms: i64,
        /// Maximum allowed TTL in milliseconds.
        max_ms: i64,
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

    /// Local username uses a reserved directory sign-in prefix, `oidc:` or `ldap:`.
    #[error(
        "username '{username}' uses a prefix reserved for directory sign-in ('oidc:', 'ldap:')"
    )]
    ReservedUsername {
        /// Refused username.
        username: String,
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

    /// Password or break-glass salt length is above the permitted maximum.
    #[error("invalid password salt length {found_len} bytes; maximum is {max_len} bytes")]
    PasswordSaltTooLong {
        /// Maximum permitted salt length in bytes.
        max_len: usize,
        /// Actual salt length supplied in bytes.
        found_len: usize,
    },

    /// Stored credential is malformed, exceeds cost caps, or hashing failed.
    #[error("credential hash error: {reason}")]
    CredentialHash {
        /// Failure description; never contains secret material.
        reason: String,
    },

    /// Supplied username, password, or account status failed authentication.
    #[error("invalid username or password")]
    InvalidCredentials,

    /// The password matched but the account needs a second factor that was not presented.
    #[error("second authentication factor required")]
    SecondFactorRequired,

    /// The password matched but the second factor presented is wrong, reused, or malformed.
    #[error("second authentication factor rejected")]
    SecondFactorRejected,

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

    /// Invalid Active-Standby HA configuration parameter.
    #[error("invalid HA config: {reason}")]
    InvalidHaConfig {
        /// Description of the invalid configuration value.
        reason: String,
    },

    /// Requested HA state machine operation is invalid in the current role.
    #[error("invalid HA transition: cannot perform '{action}' while role is '{role}'")]
    InvalidHaTransition {
        /// Current HA node role.
        role: &'static str,
        /// Rejected HA operation or action name.
        action: &'static str,
    },

    /// HA node is fenced and blocked from PLC write authority or promotion until cleared.
    #[error("HA node '{node_id}' is fenced at term {term}: {reason}")]
    HaNodeFenced {
        /// Fenced local node identifier.
        node_id: String,
        /// Leadership term at which fencing occurred.
        term: u64,
        /// Diagnostic fencing reason.
        reason: String,
    },

    /// Standby promotion rejected because the prior peer lease and clock-skew window remain active.
    #[error(
        "HA lease and clock-skew margin not expired (safe promote at {safe_promote_at_ms} ms, now {now_ms} ms)"
    )]
    LeaseNotExpired {
        /// Earliest Unix millisecond timestamp at which promotion becomes eligible.
        safe_promote_at_ms: i64,
        /// Current evaluation timestamp in Unix milliseconds.
        now_ms: i64,
    },

    /// Standby promotion rejected because required witness quorum is unavailable.
    #[error("witness quorum unavailable for HA node '{node_id}'")]
    WitnessQuorumUnavailable {
        /// Candidate node identifier attempting promotion.
        node_id: String,
    },

    /// HA operation rejected because reachable PLC fraction is below the configured minimum.
    #[error(
        "insufficient PLC reachability: {reachable_plcs}/{total_plcs} reachable (minimum {min_pct}%)"
    )]
    InsufficientPlcReachability {
        /// Number of currently reachable PLCs.
        reachable_plcs: usize,
        /// Total number of supervised PLCs.
        total_plcs: usize,
        /// Minimum required PLC reachability percentage (`1..=100`).
        min_pct: u8,
    },

    /// PLC write rejected because the presented fencing token term lags behind the highest seen term.
    #[error("stale fencing token term {token_term}; highest seen term is {highest_seen_term}")]
    StaleFencingToken {
        /// Rejected fencing token term.
        token_term: u64,
        /// Highest monotonic term observed by the fencing guard.
        highest_seen_term: u64,
    },

    /// Shelve or remove-from-service requested without an explicit bounded duration.
    #[error("event {event} requires an explicit bounded duration")]
    DurationRequired {
        /// Rejected event name.
        event: &'static str,
    },

    /// Bypass duration is not positive or exceeds the configured maximum.
    #[error("invalid bypass duration {duration_ms} ms; allowed range is 1..={max_ms} ms")]
    InvalidDuration {
        /// Requested duration in milliseconds.
        duration_ms: i64,
        /// Maximum allowed duration in milliseconds.
        max_ms: i64,
    },

    /// Alarm management configuration failed validation.
    #[error("invalid alarm configuration: {reason}")]
    InvalidAlarmConfig {
        /// Static description of the violated rule.
        reason: &'static str,
    },

    /// Alarm machine already registered for the tag.
    #[error("alarm for tag {tag_id} already registered")]
    DuplicateAlarmTag {
        /// Conflicting tag identifier.
        tag_id: u32,
    },

    /// No alarm machine is registered for the tag.
    #[error("no alarm registered for tag {tag_id}")]
    AlarmTagNotFound {
        /// Missing tag identifier.
        tag_id: u32,
    },

    /// Suppression group identifier already registered.
    #[error("duplicate suppression group '{id}'")]
    DuplicateSuppressionGroup {
        /// Conflicting group identifier.
        id: String,
    },

    /// Tag staleness limit is not positive.
    #[error("invalid max_age_ms {max_age_ms} for tag {tag_id}: must be greater than zero")]
    InvalidMaxAge {
        /// Tag identifier.
        tag_id: u32,
        /// Rejected limit.
        max_age_ms: i64,
    },

    /// Per-tag historian SDT deviation is negative or not finite.
    #[error(
        "invalid historian sdt_deviation {sdt_deviation} for tag {tag_id}: must be finite and >= 0"
    )]
    InvalidHistorianDeviation {
        /// Tag identifier.
        tag_id: u32,
        /// Rejected deviation, formatted (keeps `CoreError: Eq`).
        sdt_deviation: String,
    },

    /// Per-tag historian heartbeat interval is zero.
    #[error("invalid historian max_interval_ms for tag {tag_id}: must be greater than zero")]
    InvalidHistorianInterval {
        /// Tag identifier.
        tag_id: u32,
    },

    /// Compliance or SOE tag sets an SDT deviation although it is stored raw.
    #[error("tag {tag_id} class {class:?} is stored raw; historian sdt_deviation is not allowed")]
    HistorianDeviationOnRawTag {
        /// Tag identifier.
        tag_id: u32,
        /// Declared tag class.
        class: crate::TagClass,
    },

    /// Control write rejected because the PLC is not in remote mode with usable quality.
    #[error("control write not permitted in mode {mode} with PLC quality {quality}")]
    WriteNotPermittedInMode {
        /// Current control mode.
        mode: &'static str,
        /// Current PLC quality.
        quality: &'static str,
    },

    /// Control write rejected because this node is not the unfenced Active leader.
    #[error("control write rejected: node is not the active HA leader")]
    NotActiveLeader,

    /// Tag write policy does not use Select-Before-Operate.
    #[error("tag {tag_id} write policy '{policy}' does not use select-before-operate")]
    WritePolicyMismatch {
        /// Target tag identifier.
        tag_id: u32,
        /// Effective write policy.
        policy: &'static str,
    },

    /// Write value differs from the value bound to the SBO reservation.
    #[error("write value for tag {tag_id} differs from the selected SBO value")]
    SboValueMismatch {
        /// Target tag identifier.
        tag_id: u32,
    },

    /// Runtime state declared an unsupported `schema_version`.
    #[error("unsupported runtime state schema_version {found}; expected {expected}")]
    UnsupportedRuntimeSchemaVersion {
        /// Supported schema version.
        expected: u32,
        /// Observed schema version.
        found: u32,
    },

    /// Runtime snapshots belong to different tags.
    #[error("runtime snapshot tag mismatch: expected {expected}, found {found}")]
    RuntimeTagMismatch {
        /// Tag of the earlier snapshot.
        expected: u32,
        /// Tag of the later snapshot.
        found: u32,
    },

    /// A monotonic counter went down between two snapshots.
    #[error("counter {counter} regressed from {earlier} to {later}")]
    CounterRegression {
        /// Counter name.
        counter: &'static str,
        /// Value in the earlier snapshot.
        earlier: u64,
        /// Value in the later snapshot.
        later: u64,
    },

    /// Invalid time synchronisation monitor configuration.
    #[error("invalid time sync config: {reason}")]
    InvalidTimeSyncConfig {
        /// Description of the invalid configuration value.
        reason: String,
    },

    /// Invalid security event aggregator, burst detector, or certificate watcher configuration.
    #[error("invalid security config: {reason}")]
    InvalidSecurityConfig {
        /// Description of the invalid configuration value.
        reason: String,
    },

    /// Readback tolerance is negative or not finite.
    #[error("readback tolerance must be finite and at least zero")]
    InvalidReadbackTolerance,

    /// Readback timeout is not positive.
    #[error("readback timeout {timeout_ms} ms must be greater than zero")]
    InvalidReadbackTimeout {
        /// Rejected timeout in milliseconds.
        timeout_ms: i64,
    },
}
